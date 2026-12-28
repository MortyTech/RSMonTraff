//! TC programs that count bytes per user IP. Packets are only observed.
#![no_std]
#![no_main]

use core::mem::size_of;

use aya_ebpf::{
    EbpfContext as _,
    bindings::{__sk_buff, BPF_NOEXIST, TC_ACT_UNSPEC},
    macros::{classifier, map},
    maps::{LpmTrie, PerCpuArray, PerCpuHashMap, lpm_trie::Key},
    programs::TcContext,
};
use rsmontraff_common::{Addr, Stats, addr_from_v4, wire_bytes};

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88A8;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const ETH_HLEN: usize = 14;
const VLAN_HLEN: usize = 4;
const IPV6_HLEN: usize = 40;
const UDP_HLEN: usize = 8;

/// Cumulative per-CPU totals; user space turns them into per-scrape deltas.
/// The size is replaced by `MAX_IPS` when the program is loaded.
#[map(name = "traffic_map")]
static TRAFFIC: PerCpuHashMap<Addr, Stats> = PerCpuHashMap::with_max_entries(65536, 0);

#[map(name = "monitored_subnets")]
static MONITORED: LpmTrie<Addr, u32> = LpmTrie::with_max_entries(1024, 0);

/// Peers inside these subnets are internal/switched traffic and are not counted.
#[map(name = "excluded_subnets")]
static EXCLUDED: LpmTrie<Addr, u32> = LpmTrie::with_max_entries(1024, 0);

/// Packets not counted because `traffic_map` was full.
#[map(name = "dropped_packets")]
static DROPPED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct Ipv4Hdr {
    version_ihl: u8,
    tos: u8,
    tot_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    protocol: u8,
    check: u16,
    saddr: u32,
    daddr: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ipv6Hdr {
    version_class_flow: u32,
    payload_len: u16,
    next_header: u8,
    hop_limit: u8,
    saddr: Addr,
    daddr: Addr,
}

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    Ingress,
    Egress,
}

#[classifier]
fn count_ingress(ctx: TcContext) -> i32 {
    count(&ctx, Direction::Ingress);
    // Pass the packet on to the next TC filter instead of ending the chain.
    TC_ACT_UNSPEC
}

#[classifier]
fn count_egress(ctx: TcContext) -> i32 {
    count(&ctx, Direction::Egress);
    TC_ACT_UNSPEC
}

/// Returns a pointer to a `T` at `offset`, if it lies inside the packet.
/// It may be unaligned: read it with `read_unaligned`.
#[inline(always)]
fn ptr_at<T>(ctx: &TcContext, offset: usize) -> Option<*const T> {
    let ptr = ctx.data() + offset;
    if ptr + size_of::<T>() > ctx.data_end() {
        return None;
    }
    Some(ptr as *const T)
}

#[inline(always)]
fn load<T: Copy>(ctx: &TcContext, offset: usize) -> Option<T> {
    // SAFETY: `ptr_at` checked the bounds, and packet bytes are always initialised.
    ptr_at(ctx, offset).map(|ptr: *const T| unsafe { ptr.read_unaligned() })
}

/// Returns `None` for packets that are not counted.
#[inline(always)]
fn count(ctx: &TcContext, direction: Direction) -> Option<()> {
    let mut eth_proto = u16::from_be(load(ctx, ETH_HLEN - 2)?);
    let mut l3 = ETH_HLEN;

    // VLAN / QinQ tags that are still inside the packet bytes.
    for _ in 0..2 {
        if eth_proto != ETH_P_8021Q && eth_proto != ETH_P_8021AD {
            break;
        }
        eth_proto = u16::from_be(load(ctx, l3 + 2)?);
        l3 += VLAN_HLEN;
    }

    let (src, dst, l4, l4_proto) = match eth_proto {
        ETH_P_IP => {
            let ip: Ipv4Hdr = load(ctx, l3)?;
            let ihl = (ip.version_ihl & 0x0f) as usize;
            if ihl < 5 {
                return None;
            }
            (
                addr_from_v4(ip.saddr),
                addr_from_v4(ip.daddr),
                l3 + ihl * 4,
                ip.protocol,
            )
        }
        ETH_P_IPV6 => {
            let ip: Ipv6Hdr = load(ctx, l3)?;
            (ip.saddr, ip.daddr, l3 + IPV6_HLEN, ip.next_header)
        }
        _ => return None,
    };

    let (user, peer) = match direction {
        Direction::Ingress => (dst, src),
        Direction::Egress => (src, dst),
    };
    if !in_subnets(&MONITORED, &user) || in_subnets(&EXCLUDED, &peer) {
        return None;
    }

    account(&user, packet_bytes(ctx, l4, l4_proto), direction);
    Some(())
}

#[inline(always)]
fn in_subnets(trie: &LpmTrie<Addr, u32>, addr: &Addr) -> bool {
    trie.get(&Key::new(128, *addr)).is_some()
}

/// Bytes on the wire, including the headers of every GSO/GRO segment.
#[inline(always)]
fn packet_bytes(ctx: &TcContext, l4: usize, l4_proto: u8) -> u64 {
    let len = ctx.len();
    // SAFETY: the kernel passes a valid `__sk_buff`.
    let (gso_size, gso_segs) = unsafe {
        let skb = ctx.as_ptr().cast::<__sk_buff>();
        ((*skb).gso_size, (*skb).gso_segs)
    };
    if gso_size == 0 {
        return len as u64;
    }

    let l4_len = match l4_proto {
        // The upper four bits of byte 12 are the header length in words.
        IPPROTO_TCP => match load::<[u8; 20]>(ctx, l4) {
            Some(tcp) => (tcp[12] >> 4) as usize * 4,
            None => return len as u64,
        },
        IPPROTO_UDP => UDP_HLEN,
        _ => return len as u64,
    };
    wire_bytes(len, (l4 + l4_len) as u32, gso_size, gso_segs)
}

#[inline(always)]
fn account(user: &Addr, bytes: u64, direction: Direction) {
    let stats = TRAFFIC.get_ptr_mut(user).or_else(|| {
        // Another CPU may create the entry first; the second lookup finds it.
        let _ = TRAFFIC.insert(user, &Stats::default(), BPF_NOEXIST as u64);
        TRAFFIC.get_ptr_mut(user)
    });

    // SAFETY: both maps are per-CPU, so no other CPU writes to these values.
    unsafe {
        match stats {
            Some(stats) if direction == Direction::Egress => (*stats).tx_bytes += bytes,
            Some(stats) => (*stats).rx_bytes += bytes,
            None => {
                if let Some(dropped) = DROPPED.get_ptr_mut(0) {
                    *dropped += 1;
                }
            }
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
