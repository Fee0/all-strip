// Fixture: rdep's modules built the way GitHub Actions runners build them. build.sh remaps
// their paths to a runner's Cargo home and checkout: /github/home and /__w/<repo>/<repo> in a
// Linux container job, C:\Users\runneradmin and D:\a\<repo>\<repo> on Windows, /Users/runner
// and /Users/runner/work/<repo>/<repo> on macOS. WORKSPACE_DIR is the checkout, compiled in as
// a program does that finds its assets in the repository (env!("CARGO_MANIFEST_DIR")).
// stdout and the exit code must stay identical after stripping.
use std::panic;

#[path = "rdep/util/lib.rs"]
mod util;
#[path = "rdep/billing/lib.rs"]
mod billing;
#[path = "rdep/out/generated.rs"]
mod generated;

const ASSETS: &str = concat!(env!("WORKSPACE_DIR"), "/assets");

fn main() {
    panic::set_hook(Box::new(|info| {
        // To stderr: diagnostic passes may change it.
        if let Some(loc) = info.location() {
            eprintln!("panic at {} (file name length {})", loc.file(), loc.file().len());
        }
    }));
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
    // Only its length is printed: scrubbing keeps it.
    println!("assets path length {}", std::hint::black_box(ASSETS).len());
    std::process::exit(3);
}
