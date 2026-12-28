//! Loads the eBPF programs and attaches them to the interface.

use std::{ffi::CString, io};

use anyhow::{Context as _, Result, anyhow};
use aya::{
    Ebpf, EbpfLoader, include_bytes_aligned,
    maps::{LpmTrie, MapData, PerCpuArray, PerCpuHashMap, lpm_trie::Key},
    programs::{
        ProgramError, SchedClassifier, TcAttach, TcAttachType,
        tc::{NlOptions, SchedClassifierLink, TcError, TcHandle, qdisc_add_clsact},
    },
    util::KernelVersion,
};
use rsmontraff_common::{Addr, Stats};

use crate::config::{Config, Subnet};

/// Fixed handle ("rm"), so a restart after a crash replaces our filters instead
/// of stacking new ones. It differs from GoMonTraff's, so both can run at once.
const FILTER_HANDLE: TcHandle = TcHandle::new(0, 0x726d);
const FILTER_PRIORITY: u16 = 1;

static PROGRAMS: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/rsmontraff-ebpf"));

/// The loaded eBPF object. Dropping it also removes the filters.
pub struct Kernel {
    ebpf: Ebpf,
    links: Vec<(&'static str, SchedClassifierLink)>,
}

impl Kernel {
    pub fn load(config: &Config) -> Result<Self> {
        remove_memlock_limit();

        let mut ebpf = EbpfLoader::new()
            .map_max_entries("traffic_map", config.max_ips)
            .load(PROGRAMS)
            .context("load eBPF objects")?;
        fill_subnets(&mut ebpf, "monitored_subnets", &config.monitored)?;
        fill_subnets(&mut ebpf, "excluded_subnets", &config.excluded)?;
        Ok(Self {
            ebpf,
            links: Vec::new(),
        })
    }

    pub fn traffic(&mut self) -> Result<PerCpuHashMap<MapData, Addr, Stats>> {
        let map = self
            .ebpf
            .take_map("traffic_map")
            .context("no traffic_map")?;
        Ok(PerCpuHashMap::try_from(map)?)
    }

    pub fn dropped(&mut self) -> Result<PerCpuArray<MapData, u64>> {
        let map = self
            .ebpf
            .take_map("dropped_packets")
            .context("no dropped_packets")?;
        Ok(PerCpuArray::try_from(map)?)
    }

    /// Adds (or replaces) our two filters.
    pub fn attach(&mut self, interface: &str) -> Result<()> {
        let name = CString::new(interface).context("MONITOR_INTERFACE")?;
        match qdisc_add_clsact(name.as_c_str()) {
            Err(err) if !already_exists(&err) => {
                return Err(anyhow!(err).context(format!("create clsact qdisc on {interface}")));
            }
            _ => {}
        }

        for (program, direction) in [
            ("count_ingress", TcAttachType::Ingress),
            ("count_egress", TcAttachType::Egress),
        ] {
            let link = self
                .attach_filter(&name, program, direction.into())
                .with_context(|| format!("add {program} filter to {interface}"))?;
            self.links.push((program, link));
        }
        Ok(())
    }

    fn attach_filter(
        &mut self,
        interface: &CString,
        program: &str,
        parent: TcHandle,
    ) -> Result<SchedClassifierLink> {
        let program: &mut SchedClassifier = self
            .ebpf
            .program_mut(program)
            .context("no such program")?
            .try_into()?;
        program.load()?;

        let options = NlOptions {
            priority: FILTER_PRIORITY,
            handle: FILTER_HANDLE,
            classid: None,
        };
        let id = match program.attach(interface.as_c_str(), TcAttach::Netlink { parent, options }) {
            // Left behind by a process that was killed.
            Err(ProgramError::TcError(err)) if already_exists(&err) => {
                program.attach_to_link(SchedClassifierLink::attached(
                    interface.as_c_str(),
                    parent,
                    FILTER_PRIORITY,
                    FILTER_HANDLE,
                    None,
                )?)?
            }
            result => result?,
        };
        Ok(program.take_link(id)?)
    }

    /// Removes only our filters; the clsact qdisc stays, because other tools
    /// may be using it.
    pub fn detach(&mut self) {
        use aya::programs::links::Link as _;

        for (program, link) in self.links.drain(..) {
            if let Err(err) = link.detach() {
                eprintln!("Failed to remove filter {program}: {err}");
            }
        }
    }
}

fn fill_subnets(ebpf: &mut Ebpf, name: &str, subnets: &[Subnet]) -> Result<()> {
    let map = ebpf.map_mut(name).with_context(|| format!("no {name}"))?;
    let mut trie: LpmTrie<_, Addr, u32> = LpmTrie::try_from(map)?;
    for subnet in subnets {
        trie.insert(&Key::new(subnet.prefix_len, subnet.addr), &1, 0)
            .with_context(|| format!("populate {name}"))?;
    }
    Ok(())
}

fn already_exists(err: &TcError) -> bool {
    match err {
        TcError::NetlinkError(err) => err.raw_os_error() == Some(libc::EEXIST),
        TcError::AlreadyAttached => true,
        _ => false,
    }
}

/// Kernels older than 5.11 charge eBPF maps to the memlock limit.
fn remove_memlock_limit() {
    if KernelVersion::current().is_ok_and(|v| v >= KernelVersion::new(5, 11, 0)) {
        return;
    }
    let limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: `limit` is a valid rlimit that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) } != 0 {
        eprintln!(
            "Warning: could not remove memlock limit: {}",
            io::Error::last_os_error()
        );
    }
}
