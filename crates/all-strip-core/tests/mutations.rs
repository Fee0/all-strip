//! Corrupted inputs: a few bytes of each fixture changed, mostly in the headers and tables at
//! the start. all-strip must return an output or an error for every one, never panic. An output
//! has passed validation, which refuses an edit to machine code: on corrupted headers, that is
//! what keeps a pass that trusts a bad field from damaging the code.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};

use all_strip_core::Preset;
use common::*;

/// A small deterministic generator (SplitMix64), so a failure can be reproduced.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn fixtures() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![fixtures_dir()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn corrupted_inputs_give_an_output_or_an_error() {
    let cfg = preset(Preset::Max);
    let paths = fixtures();
    let inputs: Vec<Vec<u8>> = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();
    // The corruptions, drawn in order from one generator so that each stays the same: (input,
    // number, the bytes set). A byte changed twice is changed from its new value.
    type Edits = Vec<(usize, u8)>;
    let mut rng = Rng(7);
    let mut jobs: Vec<(usize, usize, Edits)> = Vec::new();
    for (i, input) in inputs.iter().enumerate() {
        for k in 0..24 {
            let mut edits: Edits = Vec::new();
            for _ in 0..1 + rng.below(4) {
                let at = if rng.below(5) < 4 {
                    rng.below(input.len().min(4096))
                } else {
                    rng.below(input.len())
                };
                let old = edits
                    .iter()
                    .rev()
                    .find(|e| e.0 == at)
                    .map_or(input[at], |e| e.1);
                let new = match rng.below(4) {
                    0 => 0,
                    1 => 0xff,
                    2 => rng.below(256) as u8,
                    _ => old ^ (1 << rng.below(8)),
                };
                edits.push((at, new));
            }
            jobs.push((i, k, edits));
        }
    }
    // Stripped on all CPUs.
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let results: Vec<(usize, usize, Vec<String>)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let (mut stripped, mut refused, mut panics) = (0, 0, Vec::new());
                    while let Some((i, k, edits)) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let mut d = inputs[*i].clone();
                        for &(at, b) in edits {
                            d[at] = b;
                        }
                        match catch_unwind(AssertUnwindSafe(|| all_strip_core::strip(&d, &cfg))) {
                            Ok(Ok(_)) => stripped += 1,
                            Ok(Err(_)) => refused += 1,
                            Err(_) => panics.push(format!("{} mutation {k}", paths[*i].display())),
                        }
                    }
                    (stripped, refused, panics)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let stripped: usize = results.iter().map(|r| r.0).sum();
    let refused: usize = results.iter().map(|r| r.1).sum();
    let mut panics: Vec<&String> = results.iter().flat_map(|r| &r.2).collect();
    panics.sort();
    assert!(
        panics.is_empty(),
        "panicked:
{panics:#?}"
    );
    assert!(stripped > refused, "{stripped} stripped, {refused} refused");
}
