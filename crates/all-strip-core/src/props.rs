//! Property tests of the building blocks every pass relies on: the recording [`Patcher`], its
//! machine-code check, and the Mach-O export trie, which is parsed and rebuilt. Path scrubbing
//! has its own in `scrub_props.rs`.
//!
//! Each property runs 256 cases, or `PROPTEST_CASES` (for a long run). Failures are kept as
//! example tests, not in a regression file.

#![allow(clippy::single_range_in_vec_init)]

use std::ops::Range;

use proptest::prelude::*;

use crate::bytes::Endian;
use crate::macho::trie;
use crate::patcher::Patcher;

/// The configuration of the property tests: `cases` cases, or `PROPTEST_CASES`.
pub(crate) fn config(cases: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(cases);
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// An edit through the patcher.
#[derive(Clone, Debug)]
enum Edit {
    Overwrite(usize, Vec<u8>),
    Fill(Range<usize>, u8),
}

fn edits(len: usize) -> impl Strategy<Value = Vec<Edit>> {
    let edit = prop_oneof![
        (0..len + 4, prop::collection::vec(any::<u8>(), 0..8))
            .prop_map(|(at, b)| Edit::Overwrite(at, b)),
        (
            0..len + 4,
            0..len + 4,
            prop::sample::select(vec![0u8, 0x2f, 0xff])
        )
            .prop_map(|(a, b, v)| Edit::Fill(a.min(b)..a.max(b), v)),
    ];
    prop::collection::vec(edit, 0..12)
}

/// Ranges in `0..len`, overlapping or not.
fn ranges(len: usize) -> impl Strategy<Value = Vec<Range<usize>>> {
    prop::collection::vec((0..len, 0..len).prop_map(|(a, b)| a.min(b)..a.max(b)), 0..4)
}

/// Export trie entries: distinct names without NUL, each with a terminal payload.
fn trie_entries() -> impl Strategy<Value = Vec<(Vec<u8>, Vec<u8>)>> {
    let name = prop::collection::vec(
        prop_oneof![4 => prop::sample::select(b"_abm".to_vec()), 1 => 1u8..=255],
        1..12,
    );
    prop::collection::btree_map(name, prop::collection::vec(any::<u8>(), 1..6), 0..40)
        .prop_map(|m| m.into_iter().collect())
}

proptest! {
    #![proptest_config(config(256))]

    /// The output differs from the input only inside the recorded ranges, and each edit reports
    /// how many bytes it changed.
    #[test]
    fn patcher_records_every_change(
        (data, edits) in prop::collection::vec(any::<u8>(), 1..64).prop_flat_map(|d| {
            let n = d.len();
            (Just(d), edits(n))
        })
    ) {
        let mut p = Patcher::new(data.clone(), Endian::Little);
        for e in &edits {
            let before = p.bytes().to_vec();
            let r = match e {
                Edit::Overwrite(at, b) => p.overwrite(*at, b),
                Edit::Fill(r, v) => p.fill(r.clone(), *v),
            };
            let changed = before.iter().zip(p.bytes()).filter(|(a, b)| a != b).count();
            match r {
                Ok(n) => prop_assert_eq!(n, changed),
                // Out of bounds: nothing written.
                Err(_) => prop_assert_eq!(changed, 0),
            }
        }
        for (i, (a, b)) in data.iter().zip(p.bytes()).enumerate() {
            if a != b {
                prop_assert!(p.allowed().iter().any(|r| r.contains(&i)), "byte {} unrecorded", i);
            }
        }
    }

    /// The machine-code check finds an edited byte of code exactly when one lies outside the
    /// data declared in it, and the byte it names is one.
    #[test]
    fn code_edits_are_found(
        (len, code, data, edits) in (8usize..80).prop_flat_map(|n| (Just(n), ranges(n), ranges(n), edits(n)))
    ) {
        let mut p = Patcher::new(vec![0x90; len], Endian::Little);
        p.protect_code(code.clone());
        for r in &data {
            p.data_in_code(r.clone());
        }
        for e in &edits {
            let _ = match e {
                Edit::Overwrite(at, b) => p.overwrite(*at, b),
                Edit::Fill(r, v) => p.fill(r.clone(), *v),
            };
        }
        let bad = |i: usize| {
            code.iter().any(|c| c.contains(&i))
                && p.allowed().iter().any(|r| r.contains(&i))
                && !data.iter().any(|d| d.contains(&i))
        };
        match p.code_edit() {
            Some(at) => prop_assert!(bad(at), "{} is no edited code", at),
            None => prop_assert!(!(0..len).any(bad)),
        }
    }

    /// A trie built from entries parses back to them.
    #[test]
    fn tries_round_trip(entries in trie_entries()) {
        let mut back = trie::parse(&trie::build(&entries)).expect("a built trie parses");
        back.sort();
        prop_assert_eq!(back, entries);
    }

    /// Any bytes: parsing ends, and what it accepts builds into a trie with the same entries.
    #[test]
    fn any_bytes_parse_or_are_refused(
        d in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..64),
            // A real trie with some bytes changed, to get past the first node.
            (trie_entries(), prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4))
                .prop_map(|(e, changes)| {
                    let mut t = trie::build(&e);
                    if !t.is_empty() {
                        for (i, b) in changes {
                            let at = i.index(t.len());
                            t[at] = b;
                        }
                    }
                    t
                }),
        ]
    ) {
        if let Some(mut entries) = trie::parse(&d) {
            entries.sort();
            let mut again = trie::parse(&trie::build(&entries)).expect("a built trie parses");
            again.sort();
            prop_assert_eq!(again, entries);
        }
    }
}
