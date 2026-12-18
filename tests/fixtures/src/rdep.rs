// Fixture: a Rust program with the traces of a Cargo build. build.sh remaps the paths of its
// modules (--remap-path-prefix) to where Cargo keeps a registry crate, a git checkout and a
// build script's OUT_DIR, so their panic locations name those directories. It also carries a
// cargo-auditable dependency list (.dep-v0, zlib-compressed JSON): build.sh adds it to the
// ELF file as an unloaded section, the static below puts it into PE and Mach-O.
// stdout and the exit code must stay identical after stripping.
use std::panic;

#[path = "rdep/util/lib.rs"]
mod util;
#[path = "rdep/billing/lib.rs"]
mod billing;
#[path = "rdep/out/generated.rs"]
mod generated;

#[cfg(not(target_os = "linux"))]
#[used]
#[cfg_attr(target_os = "macos", link_section = "__DATA,.dep-v0")]
#[cfg_attr(not(target_os = "macos"), link_section = ".dep-v0")]
static DEP_V0: [u8; include_bytes!("rdep.dep-v0").len()] = *include_bytes!("rdep.dep-v0");

fn main() {
    panic::set_hook(Box::new(|info| {
        // To stderr: diagnostic passes may change it.
        if let Some(loc) = info.location() {
            eprintln!("panic at {} (file name length {})", loc.file(), loc.file().len());
        }
    }));
    // Referenced so that the linker keeps it; its content never reaches the output.
    #[cfg(not(target_os = "linux"))]
    std::hint::black_box(DEP_V0.as_ptr());
    let v: Vec<u32> = std::env::args()
        .skip(1)
        .map(|a| a.len() as u32)
        .chain([4, 5, 6, 7])
        .collect();
    let fs: [fn(&[u32], usize) -> u32; 3] = [util::nth, billing::nth, generated::nth];
    for f in fs {
        let r = panic::catch_unwind(|| f(&v, 99));
        println!("caught panic: {}", r.is_err());
    }
    println!("sum={}", util::nth(&v, 1) + billing::nth(&v, 2) + generated::nth(&v, 3));
    std::process::exit(3);
}
