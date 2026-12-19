//! Build the kernel crate to the BPF target and hand the object to the loader.
//!
//! aya-build compiles `corebytes-ebpf-ebpf` for `bpfel-unknown-none` with
//! bpf-linker on nightly and drops the ELF in OUT_DIR, where `main.rs` pulls it
//! in with `include_bytes_aligned!`. The kernel crate lives next to this one in
//! the workspace; we point aya-build at it by path (CARGO_MANIFEST_DIR is this
//! userspace crate's dir) rather than via cargo_metadata, so there is no extra
//! build dependency.

use std::path::PathBuf;

use aya_build::{Package, Toolchain};

fn main() -> anyhow::Result<()> {
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is always set by cargo");
    let ebpf_root = PathBuf::from(&manifest_dir)
        .parent()
        .expect("the userspace crate has a workspace parent")
        .join("corebytes-ebpf-ebpf");

    // Rebuild the object when the kernel crate's sources change.
    println!("cargo:rerun-if-changed={}/src", ebpf_root.display());
    println!("cargo:rerun-if-changed={}/Cargo.toml", ebpf_root.display());

    let root_dir = ebpf_root
        .to_str()
        .expect("the kernel crate path is valid UTF-8")
        .to_string();

    aya_build::build_ebpf(
        [Package {
            name: "corebytes-ebpf-ebpf",
            root_dir: &root_dir,
            no_default_features: false,
            features: &[],
        }],
        // The eBPF subtree is pinned to nightly by its rust-toolchain.toml.
        Toolchain::Nightly,
    )
}
