//! Types and arithmetic shared by the eBPF programs and user space.
#![no_std]

/// An IPv6 address as it lies in memory (network byte order).
///
/// IPv4 addresses are stored as IPv4-mapped IPv6 (`::ffff:a.b.c.d`), so one set
/// of maps serves both families.
pub type Addr = [u32; 4];

/// Builds the IPv4-mapped form of an address that is in network byte order.
#[inline(always)]
pub const fn addr_from_v4(v4: u32) -> Addr {
    [0, 0, 0xffff_u32.to_be(), v4]
}

/// Cumulative byte totals of one user IP on one CPU.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

// SAFETY: `Stats` is `repr(C)`, has no padding and is valid for any bit pattern.
#[cfg(feature = "user")]
unsafe impl aya::Pod for Stats {}

/// Bytes on the wire for one skb.
///
/// With GSO/GRO one skb stands for `segs` packets, but its length holds the
/// headers only once, so the headers of the other segments are added back.
#[inline(always)]
pub fn wire_bytes(len: u32, hdr_len: u32, gso_size: u32, mut segs: u32) -> u64 {
    if gso_size == 0 {
        return len as u64;
    }
    // Packets from a VM (virtio) arrive with gso_segs == 0: derive the count.
    if segs == 0 && len > hdr_len {
        segs = (len - hdr_len).div_ceil(gso_size);
    }
    len as u64 + segs.saturating_sub(1) as u64 * hdr_len as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_packet_is_its_length() {
        assert_eq!(wire_bytes(1514, 54, 0, 0), 1514);
        assert_eq!(wire_bytes(1514, 54, 0, 7), 1514);
    }

    #[test]
    fn gso_adds_the_header_of_every_other_segment() {
        assert_eq!(wire_bytes(54 + 3000, 54, 1000, 3), 3054 + 2 * 54);
        assert_eq!(wire_bytes(54 + 1000, 54, 1000, 1), 1054);
    }

    #[test]
    fn missing_segment_count_is_derived() {
        assert_eq!(wire_bytes(54 + 3000, 54, 1000, 0), 3054 + 2 * 54);
        assert_eq!(wire_bytes(54 + 3001, 54, 1000, 0), 3055 + 3 * 54);
        assert_eq!(wire_bytes(54, 54, 1000, 0), 54);
        assert_eq!(wire_bytes(40, 54, 1000, 0), 40);
    }

    #[test]
    fn v4_is_stored_as_mapped_v6() {
        let v4 = u32::from_ne_bytes([10, 1, 2, 3]);
        let mut bytes = [0u8; 16];
        for (chunk, word) in bytes.chunks_mut(4).zip(addr_from_v4(v4)) {
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        assert_eq!(
            bytes,
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 1, 2, 3]
        );
    }
}
