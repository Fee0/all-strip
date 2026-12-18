//! Corrupted inputs: a few bytes of each fixture changed, mostly in the headers and tables at
//! the start. all-strip must return an output or an error for every one, never panic. An output
//! has passed validation, which refuses an edit to machine code: on corrupted headers, that is
//! what keeps a pass that trusts a bad field from damaging the code.

mod common;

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
    let mut rng = Rng(7);
    let (mut stripped, mut refused) = (0, 0);
    for path in fixtures() {
        let input = std::fs::read(&path).unwrap();
        for k in 0..24 {
            let mut d = input.clone();
            for _ in 0..1 + rng.below(4) {
                let at = if rng.below(5) < 4 {
                    rng.below(d.len().min(4096))
                } else {
                    rng.below(d.len())
                };
                d[at] = match rng.below(4) {
                    0 => 0,
                    1 => 0xff,
                    2 => rng.below(256) as u8,
                    _ => d[at] ^ (1 << rng.below(8)),
                };
            }
            let r = std::panic::catch_unwind(|| all_strip_core::strip(&d, &cfg));
            match r {
                Ok(Ok(_)) => stripped += 1,
                Ok(Err(_)) => refused += 1,
                Err(_) => panic!("{} mutation {k} panicked", path.display()),
            }
        }
    }
    assert!(stripped > refused, "{stripped} stripped, {refused} refused");
}
