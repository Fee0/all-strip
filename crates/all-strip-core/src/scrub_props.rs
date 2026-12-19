//! Property tests for path scrubbing (`scrub.paths` and `scrub.crate-dirs` under `max`).
//!
//! The generators build the paths a build leaves, of every kind the passes know (Cargo's
//! registry and git checkouts, path dependencies, build script output, C sources of -sys crates,
//! plain home directories) and of kinds they must leave alone, each with the output the model
//! expects: what stays, and what is filled with the path's separator. Strings are packed with
//! junk between them, as in read-only data. The properties compare `scrub::run` with the model,
//! and check that it changes nothing more on a second run, and that the UTF-16 form of a string
//! comes out as the UTF-16 form of its 8-bit result.

#![allow(clippy::single_range_in_vec_init)]

use proptest::prelude::*;

use super::*;
use crate::Preset;
use crate::bytes::Endian;
use crate::config::Config;
use crate::detect::Format;
use crate::report::Report;

/// A generated string: its parts, each kept or filled with `sep`.
#[derive(Clone, Debug)]
struct Item {
    parts: Vec<(Vec<u8>, bool)>,
    sep: u8,
}

impl Item {
    fn input(&self) -> Vec<u8> {
        self.parts.iter().flat_map(|(b, _)| b.clone()).collect()
    }

    fn expected(&self) -> Vec<u8> {
        self.parts
            .iter()
            .flat_map(|(b, fill)| {
                if *fill {
                    vec![self.sep; b.len()]
                } else {
                    b.clone()
                }
            })
            .collect()
    }
}

/// Builds an item from `(text, filled)` parts.
fn item(sep: u8, parts: &[(&str, bool)]) -> Item {
    Item {
        parts: parts
            .iter()
            .map(|(s, f)| (s.as_bytes().to_vec(), *f))
            .collect(),
        sep,
    }
}

/// Names the passes give a meaning to, or that CI runners and Cargo use: not generated as
/// ordinary directory names.
const RESERVED: &[&str] = &[
    "src",
    "target",
    "build",
    "out",
    "cargo",
    "registry",
    "git",
    "checkouts",
    "deps",
    "rust",
    "rustc",
    "library",
    "rustlib",
    "lib",
    "work",
    "home",
    "users",
    "debug",
    "release",
    "github",
    "toolchains",
    "rustup",
    "runner",
    "shared",
    "public",
    "a",
    "w",
];

fn name() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_-]{1,9}".prop_filter("reserved", |s| !RESERVED.contains(&s.as_str()))
}

fn user() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9.]{2,9}".prop_filter("reserved", |s| {
        // A path ends at its first `.rs` (packed Rust strings have no terminator), so a
        // component with `.rs` in it reads as the end of one: an ambiguity left as it is.
        !RESERVED.contains(&s.as_str()) && !s.ends_with('.') && !s.contains(".rs")
    })
}

fn hex(n: usize) -> impl Strategy<Value = String> {
    proptest::string::string_regex(&format!("[0-9a-f]{{{n}}}")).unwrap()
}

fn version() -> impl Strategy<Value = String> {
    (0u8..20, 0u8..40, 0u8..60).prop_map(|(a, b, c)| format!("{a}.{b}.{c}"))
}

/// Directory names, each followed by `sep`.
fn dirs(sep: char, max: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(name(), 0..=max)
        .prop_map(move |v| v.iter().map(|d| format!("{d}{sep}")).collect())
}

fn c_ext() -> impl Strategy<Value = String> {
    (0..C_SOURCES.len(), any::<bool>()).prop_map(|(i, upper)| {
        let e = String::from_utf8(C_SOURCES[i].to_vec()).unwrap();
        if upper { e.to_uppercase() } else { e }
    })
}

/// A home directory: (kept in front, the directory with its trailing separator, separator).
fn home() -> impl Strategy<Value = (String, String, char)> {
    (user(), 0..4).prop_map(|(u, kind)| match kind {
        0 => (String::new(), format!("/home/{u}/"), '/'),
        1 => (String::new(), format!("/Users/{u}/"), '/'),
        2 => ("C:".into(), format!("\\Users\\{u}\\"), '\\'),
        _ => ("C:".into(), format!("/Users/{u}/"), '/'),
    })
}

/// What a Rust path ends with: the file, and whether a NUL ends the string.
fn rust_file() -> impl Strategy<Value = String> {
    name().prop_map(|n| format!("{n}.rs"))
}

/// A source file and its terminator: Rust (no terminator needed) or C (a NUL right after).
fn source(rust: bool) -> BoxedStrategy<(String, String)> {
    if rust {
        (
            rust_file(),
            prop_oneof![Just(String::new()), Just("\0".to_string())],
        )
            .boxed()
    } else {
        (name(), c_ext())
            .prop_map(|(n, e)| (format!("{n}.{e}"), "\0".to_string()))
            .boxed()
    }
}

/// A crate in Cargo's registry, in a home directory.
fn registry(rust: bool) -> impl Strategy<Value = Item> {
    (
        home(),
        name(),
        hex(16),
        name(),
        version(),
        any::<bool>(),
        source(rust),
    )
        .prop_flat_map(move |(h, idx, hash, krate, ver, has_src, src)| {
            let sep = h.2;
            dirs(sep, 3).prop_map(move |mods| {
                let s = sep;
                let gone = format!("{}.cargo{s}registry{s}src{s}{idx}.io-{hash}{s}", h.1);
                let krate = format!("{krate}-{ver}{s}");
                let src_dir = if has_src || !rust {
                    format!("src{s}")
                } else {
                    String::new()
                };
                let rest = format!("{src_dir}{mods}{}", src.0);
                item(
                    sep as u8,
                    &[
                        (&h.0, false),
                        (&gone, true),
                        (&krate, true),
                        (&rest, false),
                        (&src.1, false),
                    ],
                )
            })
        })
}

/// A crate in Cargo's registry outside a home directory (a container's /usr/local/cargo):
/// only Cargo's directories from the anchor on go.
fn registry_no_home(rust: bool) -> impl Strategy<Value = Item> {
    (
        name(),
        hex(16),
        name(),
        version(),
        dirs('/', 3),
        source(rust),
    )
        .prop_map(|(idx, hash, krate, ver, mods, src)| {
            let gone = format!("/registry/src/{idx}.io-{hash}/");
            let krate = format!("{krate}-{ver}/");
            let rest = format!("src/{mods}{}", src.0);
            item(
                b'/',
                &[
                    ("/usr/local/cargo", false),
                    (&gone, true),
                    (&krate, true),
                    (&rest, false),
                    (&src.1, false),
                ],
            )
        })
}

/// A crate in a git checkout, in a home directory: at the checkout's root (Rust only) or in a
/// directory of the repository.
fn checkout(rust: bool) -> impl Strategy<Value = Item> {
    (
        home(),
        name(),
        hex(16),
        hex(7),
        name(),
        any::<bool>(),
        source(rust),
    )
        .prop_flat_map(move |(h, repo, hash, rev, krate, at_root, src)| {
            let sep = h.2;
            dirs(sep, 2).prop_map(move |mods| {
                let s = sep;
                let gone = format!("{}.cargo{s}git{s}checkouts{s}{repo}-{hash}{s}{rev}{s}", h.1);
                let krate = if at_root && rust {
                    String::new()
                } else {
                    format!("{krate}{s}")
                };
                let rest = format!("src{s}{mods}{}", src.0);
                item(
                    sep as u8,
                    &[
                        (&h.0, false),
                        (&gone, true),
                        (&krate, true),
                        (&rest, false),
                        (&src.1, false),
                    ],
                )
            })
        })
}

/// A path dependency or workspace member in a home directory (Rust): the crate is the
/// directory holding `src`.
fn path_dependency() -> impl Strategy<Value = Item> {
    (home(), name(), source(true)).prop_flat_map(|(h, krate, src)| {
        let sep = h.2;
        (dirs(sep, 3), dirs(sep, 2)).prop_map(move |(up, mods)| {
            let s = sep;
            let gone = format!("{}{up}", h.1);
            let krate = format!("{krate}{s}");
            let rest = format!("src{s}{mods}{}", src.0);
            item(
                sep as u8,
                &[
                    (&h.0, false),
                    (&gone, true),
                    (&krate, true),
                    (&rest, false),
                    (&src.1, false),
                ],
            )
        })
    })
}

/// A build script's output in a home directory. Rust: everything up to the file goes. C: the
/// directory right after `out` is the crate's (a vendored library).
fn out_dir(rust: bool) -> impl Strategy<Value = Item> {
    (
        home(),
        name(),
        hex(16),
        prop_oneof![Just("debug"), Just("release")],
        any::<bool>(),
        source(rust),
    )
        .prop_flat_map(move |(h, krate, hash, profile, triple, src)| {
            let sep = h.2;
            (dirs(sep, 2), dirs(sep, 3)).prop_map(move |(up, sub)| {
                let s = sep;
                let triple = if triple {
                    format!("x86_64-unknown-linux-gnu{s}")
                } else {
                    String::new()
                };
                let gone = format!(
                    "{}{up}target{s}{triple}{profile}{s}build{s}{krate}-{hash}{s}out{s}",
                    h.1
                );
                let parts: Vec<&str> = sub.split_inclusive(s).collect();
                let (krate, rest) = if rust || parts.is_empty() {
                    (sub.clone(), src.0.clone())
                } else {
                    (
                        parts[0].to_string(),
                        format!("{}{}", parts[1..].concat(), src.0),
                    )
                };
                item(
                    sep as u8,
                    &[
                        (&h.0, false),
                        (&gone, true),
                        (&krate, true),
                        (&rest, false),
                        (&src.1, false),
                    ],
                )
            })
        })
}

/// A file in a home directory that is no source: only the home directory goes.
fn home_file() -> impl Strategy<Value = Item> {
    (home(), name()).prop_flat_map(|(h, file)| {
        let sep = h.2;
        dirs(sep, 3).prop_map(move |d| {
            let rest = format!("{d}{file}.txt");
            item(
                sep as u8,
                &[(&h.0, false), (&h.1, true), (&rest, false), ("\0", false)],
            )
        })
    })
}

/// Strings that must stay: no home directory, no Cargo directory, no CI runner; or a C source
/// that is no C string (no NUL right after it).
fn untouched() -> impl Strategy<Value = Item> {
    prop_oneof![
        (dirs('/', 3), source(true)).prop_map(|(d, s)| item(
            b'/',
            &[(&format!("/opt/{d}src/{}", s.0), false), (&s.1, false)]
        )),
        (dirs('/', 3), source(true))
            .prop_map(|(d, s)| item(b'/', &[(&format!("{d}src/{}", s.0), false), (&s.1, false)])),
        (name(), hex(16), name(), version(), source(false)).prop_map(|(idx, hash, k, v, s)| {
            let p = format!(
                "/usr/local/cargo/registry/src/{idx}.io-{hash}/{k}-{v}/src/{} is gone\0",
                s.0
            );
            item(b'/', &[(&p, false)])
        }),
    ]
}

/// Any item.
fn any_item() -> impl Strategy<Value = Item> {
    prop_oneof![
        registry(true),
        registry(false),
        registry_no_home(true),
        registry_no_home(false),
        checkout(true),
        checkout(false),
        path_dependency(),
        out_dir(true),
        out_dir(false),
        home_file(),
        untouched(),
    ]
}

/// Bytes between strings that cannot be part of a path, ending with a NUL or not.
fn junk() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(prop_oneof![1u8..0x20, 0x80u8..=0xff], 0..6).prop_map(|mut v| {
        v.push(0);
        v
    })
}

/// Several items with junk around them: (input, expected).
fn packed() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    prop::collection::vec((junk(), any_item()), 1..5).prop_flat_map(|items| {
        junk().prop_map(move |tail| {
            let (mut input, mut want) = (Vec::new(), Vec::new());
            for (j, it) in &items {
                input.extend(j);
                want.extend(j);
                input.extend(it.input());
                want.extend(it.expected());
            }
            input.extend(&tail);
            want.extend(&tail);
            (input, want)
        })
    })
}

/// `d` after the scrubbing passes of `max` in a Rust binary, all of it read-only data (or the
/// strings of writable data).
fn scrub(d: &[u8], writable: bool) -> Vec<u8> {
    let cfg = Config::preset(Preset::Max);
    let mut ctx = Ctx::new(&cfg, Report::new(Format::Elf, d.len()));
    ctx.toolchain(Toolchain::Rust);
    let mut p = Patcher::new(d.to_vec(), Endian::Little);
    let all = [0..d.len()];
    let (ro, rw): (&[Range<usize>], &[Range<usize>]) =
        if writable { (&[], &all) } else { (&all, &[]) };
    run(&mut p, &mut ctx, ro, rw, &[]).unwrap();
    p.into_bytes()
}

/// Pieces of the paths the passes look for, to put together at random.
const KEYWORDS: &[&[u8]] = &[
    b"/home/",
    b"/Users/",
    br"C:\Users\",
    b"C:/Users/",
    b".cargo/registry/src/",
    br"\.cargo\git\checkouts\",
    b"/git/checkouts/",
    b"target/release/build/",
    b"/out/",
    b".rs",
    b".c\0",
    b".H\0",
    b"/__w/",
    br"D:\a\",
    b"/github/home/",
    b"/rust/deps/",
    b"src/",
    b"lib.rs",
    b"index.crates.io-0123456789abcdef/",
];

fn show(d: &[u8]) -> String {
    String::from_utf8_lossy(d).replace('\0', "␀")
}

proptest! {
    // Failures are kept as example tests in `scrub.rs`.
    #![proptest_config(crate::props::config(512))]

    /// Every string comes out as the model says, and a second run changes nothing.
    #[test]
    fn paths_are_scrubbed_as_modelled((input, want) in packed()) {
        let got = scrub(&input, false);
        prop_assert_eq!(show(&got), show(&want));
        prop_assert_eq!(show(&scrub(&got, false)), show(&got));
    }

    /// One item: the model's result, also among the strings of writable data (NUL-terminated).
    #[test]
    fn writable_strings_are_scrubbed_alike(it in any_item(), j in junk()) {
        let mut input = j.clone();
        input.extend(it.input());
        input.push(0);
        let mut want = j;
        want.extend(it.expected());
        want.push(0);
        prop_assert_eq!(show(&scrub(&input, true)), show(&want));
    }

    /// A string's UTF-16 form (MSVC's wide `__FILE__`) comes out as its 8-bit result, widened.
    #[test]
    fn utf16_strings_match_8_bit_ones(it in any_item()) {
        let mut input = vec![0];
        input.extend(it.input());
        input.push(0);
        let narrow = scrub(&input, false);
        let wide = scrub(&widen(&input, 2), false);
        prop_assert_eq!(wide, widen(&narrow, 2), "{}", show(&input));
    }

    /// Whatever the bytes, scrubbing keeps the length, writes only separators and is idempotent.
    #[test]
    fn arbitrary_text_keeps_its_shape(d in prop::collection::vec(
        prop_oneof![
            4 => prop::sample::select(b"/\\.:-_ 0abcCsrhotumeU".to_vec()).prop_map(|b| vec![b]),
            1 => any::<u8>().prop_map(|b| vec![b]),
            2 => prop::sample::select(KEYWORDS).prop_map(|k| k.to_vec()),
        ],
        0..120,
    ).prop_map(|t| t.concat())) {
        let got = scrub(&d, false);
        prop_assert_eq!(got.len(), d.len());
        for (i, (a, b)) in d.iter().zip(&got).enumerate() {
            prop_assert!(a == b || *b == b'/' || *b == b'\\', "byte {} {:?} -> {:?} in {}", i, *a as char, *b as char, show(&d));
        }
        prop_assert_eq!(scrub(&got, false), got);
    }
}
