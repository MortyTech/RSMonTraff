use aya_build::{Package, Toolchain};

/// eBPF needs a nightly compiler. It is pinned, so that builds are repeatable.
/// Keep it in step with the Dockerfile and the README.
const TOOLCHAIN: &str = "nightly-2026-12-28";

fn main() -> anyhow::Result<()> {
    let ebpf = Package {
        name: "rsmontraff-ebpf",
        root_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/../rsmontraff-ebpf"),
        ..Default::default()
    };
    aya_build::build_ebpf([ebpf], Toolchain::Custom(TOOLCHAIN))
}
