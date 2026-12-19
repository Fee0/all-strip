//! Malformed input must give an error or an output, never a panic.
//!
//! Every fixture is truncated at several lengths, and has the file offsets and sizes in its
//! headers set to values past the end of the file or to the largest value the field holds.
//! Each case is stripped with the default and the max preset.
//!
//! `ALL_STRIP_MALFORMED_DUMP=<path>` writes the result of every case to `path` instead of
//! asserting, to compare behaviour before and after a change.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};

mod common;

use all_strip_core::{Config, Preset};
use common::fixture_files;
use sha2::{Digest, Sha256};

/// A header field: its offset and width in bytes.
type Field = (usize, usize);

struct Hdr<'a> {
    d: &'a [u8],
    be: bool,
}

impl Hdr<'_> {
    fn get(&self, at: usize, w: usize) -> u64 {
        let b = &self.d[at..at + w];
        let mut v = 0u64;
        for k in 0..w {
            let byte = if self.be { b[k] } else { b[w - 1 - k] };
            v = (v << 8) | u64::from(byte);
        }
        v
    }
    fn fits(&self, at: usize, w: usize) -> bool {
        at.checked_add(w).is_some_and(|e| e <= self.d.len())
    }
}

/// Offset and size fields of ELF program and section headers.
fn elf_fields(d: &[u8]) -> Vec<Field> {
    let h = Hdr { d, be: d[5] == 2 };
    let wide = d[4] == 2;
    let (w, ph_at, sh_at, eh) = if wide {
        (8, 32, 40, 52)
    } else {
        (4, 28, 32, 40)
    };
    let (phoff, shoff) = (h.get(ph_at, w) as usize, h.get(sh_at, w) as usize);
    let (phent, phnum) = (h.get(eh + 2, 2) as usize, h.get(eh + 4, 2) as usize);
    let (shent, shnum) = (h.get(eh + 6, 2) as usize, h.get(eh + 8, 2) as usize);
    let mut v = Vec::new();
    // p_offset, p_filesz
    let ph: [usize; 2] = if wide { [8, 32] } else { [4, 16] };
    for i in 0..phnum {
        for f in ph {
            v.push((phoff + i * phent + f, w));
        }
    }
    // sh_offset, sh_size
    let sh: [usize; 2] = if wide { [24, 32] } else { [16, 20] };
    if shoff != 0 {
        for i in 0..shnum {
            for f in sh {
                v.push((shoff + i * shent + f, w));
            }
        }
    }
    v
}

/// Raw data fields of PE sections, and the certificate and debug directories.
fn pe_fields(d: &[u8]) -> Vec<Field> {
    let h = Hdr { d, be: false };
    let coff = h.get(0x3c, 4) as usize + 4;
    let nsect = h.get(coff + 2, 2) as usize;
    let opt = coff + 20;
    let table = opt + h.get(coff + 16, 2) as usize;
    let dirs = opt + if h.get(opt, 2) == 0x20b { 112 } else { 96 };
    // The certificate table, the debug directory size, and the COFF symbol table pointer and
    // count.
    let mut v = vec![
        (dirs + 4 * 8, 4),
        (dirs + 4 * 8 + 4, 4),
        (dirs + 6 * 8 + 4, 4),
        (coff + 8, 4),
        (coff + 12, 4),
    ];
    for i in 0..nsect {
        v.push((table + 40 * i + 16, 4));
        v.push((table + 40 * i + 20, 4));
    }
    v
}

/// File offsets and sizes in the load commands of a thin Mach-O.
fn macho_fields(d: &[u8]) -> Vec<Field> {
    let be = matches!(d[..4], [0xfe, 0xed, 0xfa, _]);
    let h = Hdr { d, be };
    let wide = h.get(0, 4) & 1 == 1;
    let ncmds = h.get(16, 4) as usize;
    let mut at = if wide { 32 } else { 28 };
    let mut v = Vec::new();
    for _ in 0..ncmds {
        if !h.fits(at, 8) {
            break;
        }
        let (cmd, size) = (h.get(at, 4) as u32, h.get(at + 4, 4) as usize);
        match cmd {
            // LC_SEGMENT_64: fileoff, filesize, then each section's size and offset.
            0x19 => {
                v.extend([(at + 40, 8), (at + 48, 8)]);
                for s in 0..h.get(at + 64, 4) as usize {
                    let sec = at + 72 + 80 * s;
                    v.extend([(sec + 40, 8), (sec + 48, 4)]);
                }
            }
            // LC_SEGMENT
            0x1 => {
                v.extend([(at + 32, 4), (at + 36, 4)]);
                for s in 0..h.get(at + 48, 4) as usize {
                    let sec = at + 56 + 68 * s;
                    v.extend([(sec + 36, 4), (sec + 40, 4)]);
                }
            }
            // LC_SYMTAB: symoff, nsyms, stroff, strsize.
            0x2 => v.extend((0..4).map(|k| (at + 8 + 4 * k, 4))),
            // LC_DYSYMTAB: the table offsets and counts from tocoff on.
            0xb => v.extend((6..18).map(|k| (at + 8 + 4 * k, 4))),
            // LC_DYLD_INFO(_ONLY): five offset/size pairs.
            0x22 | 0x8000_0022 => v.extend((0..10).map(|k| (at + 8 + 4 * k, 4))),
            // linkedit_data_command: dataoff, datasize.
            0x1d | 0x1e | 0x26 | 0x29 | 0x2b | 0x2e | 0x8000_0033 | 0x8000_0034 => {
                v.extend([(at + 8, 4), (at + 12, 4)]);
            }
            _ => {}
        }
        at += size.max(8);
    }
    v
}

/// Offset and size of every slice of a fat file.
fn fat_fields(d: &[u8]) -> Vec<Field> {
    let h = Hdr { d, be: true };
    let wide = h.get(0, 4) == 0xcafe_babf;
    let (entry, w) = if wide { (32, 8) } else { (20, 4) };
    (0..h.get(4, 4) as usize)
        .flat_map(|k| [(8 + k * entry + 8, w), (8 + k * entry + 8 + w, w)])
        .collect()
}

fn fields(d: &[u8]) -> Vec<Field> {
    let h = Hdr { d, be: false };
    let mut v = match d.get(..4) {
        Some(b"\x7fELF") => elf_fields(d),
        Some([b'M', b'Z', ..]) => pe_fields(d),
        Some([0xca, 0xfe, 0xba, 0xbe | 0xbf]) => fat_fields(d),
        Some(_) => macho_fields(d),
        None => Vec::new(),
    };
    v.retain(|&(o, w)| h.fits(o, w));
    v
}

fn set(d: &mut [u8], (at, w): Field, v: u64, be: bool) {
    for k in 0..w {
        let shift = 8 * if be { w - 1 - k } else { k };
        d[at + k] = (v >> shift) as u8;
    }
}

fn big_endian(d: &[u8]) -> bool {
    match d.get(..4) {
        Some(b"\x7fELF") => d[5] == 2,
        Some([0xca, 0xfe, 0xba, _]) | Some([0xfe, 0xed, 0xfa, _]) => true,
        _ => false,
    }
}

/// One corruption of a fixture.
enum Case {
    /// The file cut to this length.
    Cut(usize),
    /// A header field set to a value.
    Set(&'static str, Field, u64),
}

impl Case {
    fn name(&self) -> String {
        match self {
            Case::Cut(at) => format!("cut@{at:#x}"),
            Case::Set(tag, f, _) => format!("{tag}@{:#x}", f.0),
        }
    }

    fn apply(&self, d: &[u8]) -> Vec<u8> {
        match *self {
            Case::Cut(at) => d[..at].to_vec(),
            Case::Set(_, f, v) => {
                let mut c = d.to_vec();
                set(&mut c, f, v, big_endian(d));
                c
            }
        }
    }
}

/// Every corruption of `d`; [`Case::apply`] makes the input, so that only the cases being
/// stripped are in memory.
fn cases(d: &[u8]) -> Vec<Case> {
    let len = d.len();
    let mut v: Vec<Case> = (1..8).map(|k| Case::Cut(len * k / 8)).collect();
    v.push(Case::Cut(len - 1));
    for f in fields(d) {
        let max = if f.1 == 8 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        for (tag, val) in [("past", len as u64 + 0x100), ("max", max)] {
            v.push(Case::Set(tag, f, val));
        }
    }
    v
}

fn short(d: impl AsRef<[u8]>) -> String {
    Sha256::digest(d.as_ref())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

thread_local! {
    /// Where the last panic on this thread happened.
    static PANIC_AT: RefCell<String> = const { RefCell::new(String::new()) };
}

fn outcome(input: &[u8], cfg: &Config) -> String {
    match catch_unwind(AssertUnwindSafe(|| all_strip_core::strip(input, cfg))) {
        Ok(Ok((data, report))) => format!("ok {} {}", short(&data), short(format!("{report:?}"))),
        Ok(Err(e)) => format!("err {e}"),
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            let at = PANIC_AT.with(|a| a.take());
            format!("PANIC {msg} at {at}")
        }
    }
}

#[test]
fn malformed_offsets_and_sizes_never_panic() {
    std::panic::set_hook(Box::new(|info| {
        let at = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        PANIC_AT.with(|a| *a.borrow_mut() = at);
    }));
    let configs = [
        ("default", Config::preset(Preset::Default)),
        ("max", Config::preset(Preset::Max)),
    ];
    let fixtures = fixture_files();
    // Every (fixture, case) on its own, shared out to all CPUs: a fixture with many fields
    // would otherwise keep one thread busy long after the others are done.
    let jobs: Vec<(usize, Case)> = fixtures
        .iter()
        .enumerate()
        .flat_map(|(i, (_, d))| cases(d).into_iter().map(move |c| (i, c)))
        .collect();
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut done: Vec<(usize, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let j = next.fetch_add(1, Ordering::Relaxed);
                        let Some((i, case)) = jobs.get(j) else {
                            return out;
                        };
                        let (name, d) = &fixtures[*i];
                        let input = case.apply(d);
                        let mut lines = String::new();
                        for (cname, cfg) in &configs {
                            let r = outcome(&input, cfg);
                            writeln!(lines, "{name} {} {cname} {r}", case.name()).unwrap();
                        }
                        out.push((j, lines));
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    done.sort_by_key(|(j, _)| *j);
    let text: String = done.into_iter().map(|(_, l)| l).collect();
    let _ = std::panic::take_hook();
    if let Some(path) = std::env::var_os("ALL_STRIP_MALFORMED_DUMP") {
        std::fs::write(path, &text).unwrap();
        return;
    }
    let panics: Vec<&str> = text.lines().filter(|l| l.contains(" PANIC ")).collect();
    assert!(
        panics.is_empty(),
        "{} of {} cases panicked:\n{}",
        panics.len(),
        text.lines().count(),
        panics[..panics.len().min(40)].join("\n")
    );
}
