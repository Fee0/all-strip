// Fixture: Rust program that panics and catches it. The panic message goes to stderr with a
// source location; stdout and the exit code must stay identical after stripping.
use std::panic;

#[inline(never)]
fn risky(v: &[u32], i: usize) -> u32 {
    v[i]
}

fn main() {
    panic::set_hook(Box::new(|info| {
        // Print the location to stderr: diagnostic passes may change it.
        if let Some(loc) = info.location() {
            eprintln!("panic at {}:{} (file name length {})", loc.file(), loc.line(), loc.file().len());
        }
    }));
    let v = vec![1u32, 2, 3];
    let r = panic::catch_unwind(|| risky(&v, 7));
    println!("caught panic: {}", r.is_err());
    let s: u32 = (0..10).map(|i| risky(&v, i % 3)).sum();
    println!("sum={s}");
    let loc = panic::Location::caller();
    println!("location line={} file_len={}", loc.line(), loc.file().len());
    std::process::exit(5);
}
