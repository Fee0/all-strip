//! The `random` modes of `elf.build-id` and `macho.uuid`. Their output differs per run, so the
//! golden, loader-matrix and fixed-point tests leave them out. Here every run must draw a new ID
//! and change nothing but the ID, plus the Mach-O code signature that is refreshed after it. The
//! file must also stay the size the `hash` mode makes it.
//!
//! The ID and signature locations come from this test's own small parsers, not all-strip's.

use std::ops::Range;

mod common;

use all_strip_core::Config;
use common::{inputs, u32le};

/// The descriptors of the ELF build-id notes (`GNU` notes of type 3) found anywhere in `d`.
fn elf_ids(d: &[u8]) -> Vec<Range<usize>> {
    let be = d.get(5) == Some(&2);
    let u32at = |at: usize| {
        let b: [u8; 4] = d[at..at + 4].try_into().unwrap();
        if be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let mut v = Vec::new();
    for at in 12..d.len().saturating_sub(4) {
        if &d[at..at + 4] == b"GNU\0" && u32at(at - 12) == 4 && u32at(at - 4) == 3 {
            let start = at + 4;
            let end = start + u32at(at - 8) as usize;
            if end <= d.len() {
                v.push(start..end);
            }
        }
    }
    v
}

/// The LC_UUID field and the code signature data of the thin little-endian Mach-O at `base`.
fn macho_thin(d: &[u8], base: usize) -> (Vec<Range<usize>>, Vec<Range<usize>>) {
    let hdr = if u32le(d, base) == 0xfeed_facf {
        32
    } else {
        28
    };
    let (mut ids, mut sigs) = (Vec::new(), Vec::new());
    let mut at = base + hdr;
    for _ in 0..u32le(d, base + 16) {
        match u32le(d, at) {
            // LC_UUID
            0x1b => ids.push(at + 8..at + 24),
            // LC_CODE_SIGNATURE: dataoff, datasize.
            0x1d => {
                let off = base + u32le(d, at + 8) as usize;
                sigs.push(off..off + u32le(d, at + 12) as usize);
            }
            _ => {}
        }
        at += u32le(d, at + 4) as usize;
    }
    (ids, sigs)
}

/// The LC_UUID fields and the code signatures of a thin or fat Mach-O file.
fn macho_ids(d: &[u8]) -> (Vec<Range<usize>>, Vec<Range<usize>>) {
    if d[..4] != [0xca, 0xfe, 0xba, 0xbe] {
        return macho_thin(d, 0);
    }
    let be = |at: usize| u32::from_be_bytes(d[at..at + 4].try_into().unwrap()) as usize;
    let (mut ids, mut sigs) = (Vec::new(), Vec::new());
    for k in 0..be(4) {
        let (i, s) = macho_thin(d, be(8 + 20 * k + 8));
        ids.extend(i);
        sigs.extend(s);
    }
    (ids, sigs)
}

/// The pass whose random mode applies to `d`, from its magic number.
fn id_pass(d: &[u8]) -> Option<&'static str> {
    match d.get(..4)? {
        b"\x7fELF" => Some("elf.build-id"),
        [0xcf | 0xce, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe] => Some("macho.uuid"),
        _ => None,
    }
}

/// The ID fields of `d`, and the ranges a refreshed code signature may also change.
fn id_ranges(pass: &str, d: &[u8]) -> (Vec<Range<usize>>, Vec<Range<usize>>) {
    if pass == "elf.build-id" {
        (elf_ids(d), Vec::new())
    } else {
        macho_ids(d)
    }
}

/// The offsets where `a` and `b` differ that lie outside every range in `allowed`.
fn outside(a: &[u8], b: &[u8], allowed: &[Range<usize>]) -> Vec<usize> {
    (0..a.len())
        .filter(|&i| a[i] != b[i] && !allowed.iter().any(|r| r.contains(&i)))
        .collect()
}

fn config(pass: &str, mode: &str) -> Config {
    let mut c = Config::empty();
    c.force(pass).unwrap();
    c.set_mode(pass, mode).unwrap();
    // As the CLI's end-to-end runs do: keep the ad-hoc signature valid after the edit.
    if pass == "macho.uuid" {
        c.enable("macho.adhoc-signature").unwrap();
    }
    c
}

#[test]
fn random_ids_change_only_the_id() {
    let mut applied = std::collections::BTreeMap::new();
    let mut fat = 0;
    let mut problems = Vec::new();
    for (name, input) in inputs() {
        let Some(pass) = id_pass(&input) else {
            continue;
        };
        let random = config(pass, "random");
        let Ok((a, report)) = all_strip_core::strip(&input, &random) else {
            continue;
        };
        if !report.changes.iter().any(|c| c.pass.as_str() == pass) {
            continue;
        }
        let (b, _) = all_strip_core::strip(&input, &random).unwrap();
        let (h, _) = all_strip_core::strip(&input, &config(pass, "hash")).unwrap();
        *applied.entry(pass).or_insert(0) += 1;
        fat += usize::from(input[..4] == [0xca, 0xfe, 0xba, 0xbe]);

        let mut p = Vec::new();
        if a.len() != input.len() || b.len() != a.len() || h.len() != a.len() {
            p.push(format!(
                "sizes differ: input {}, random {} and {}, hash {}",
                input.len(),
                a.len(),
                b.len(),
                h.len()
            ));
        } else {
            let (ids, sigs) = id_ranges(pass, &a);
            if ids.is_empty() {
                p.push("the test finds no ID in the output".to_string());
            }
            if id_ranges(pass, &input).0 != ids {
                p.push("the ID moved".to_string());
            }
            let allowed: Vec<_> = ids.iter().chain(&sigs).cloned().collect();
            for (what, other) in [("the input", &input), ("a second random run", &b)] {
                let off = outside(&a, other, &allowed);
                if !off.is_empty() {
                    p.push(format!(
                        "{} bytes outside the ID differ from {what}, the first at {:#x}",
                        off.len(),
                        off[0]
                    ));
                }
            }
            for r in &ids {
                if a[r.clone()] == b[r.clone()] {
                    p.push(format!("two runs drew the same ID at {r:x?}"));
                }
                if a[r.clone()] == input[r.clone()] || a[r.clone()] == h[r.clone()] {
                    p.push(format!(
                        "the ID at {r:x?} equals the input's or the hash mode's"
                    ));
                }
            }
        }
        problems.extend(
            p.into_iter()
                .map(|p| format!("{name} [{pass}=random]: {p}")),
        );
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for pass in ["elf.build-id", "macho.uuid"] {
        assert!(
            applied.get(pass).copied().unwrap_or(0) >= 3,
            "{pass}=random applied to too few inputs: {applied:?}"
        );
    }
    assert!(fat > 0, "no universal file was checked");
}
