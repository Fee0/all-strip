// Fixture: a WebAssembly plugin with rdep's modules. build-wasm.sh remaps their paths as
// build.sh does for rdep (a registry crate, a git checkout and a build script's OUT_DIR in
// alice's Cargo home and project) and builds it with debug information, so it carries DWARF,
// the name and producers sections and the panic locations in its data segment. It also carries
// cargo-auditable's dependency list as a custom section. Checked structurally only. Without
// std, to stay small.
#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[path = "rdep/util/lib.rs"]
mod util;
#[path = "rdep/billing/lib.rs"]
mod billing;
#[path = "rdep/out/generated.rs"]
mod generated;

#[unsafe(link_section = ".dep-v0")]
#[used]
static DEP_V0: [u8; include_bytes!("rdep.dep-v0").len()] = *include_bytes!("rdep.dep-v0");

/// Sums the `i`th elements; panics (traps) past the end, with a location in each module.
#[unsafe(no_mangle)]
pub extern "C" fn plugin_nth(i: usize) -> u32 {
    let v = [4u32, 5, 6, 7];
    util::nth(&v, i) + billing::nth(&v, i) + generated::nth(&v, i)
}
