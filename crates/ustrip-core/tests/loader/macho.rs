//! What dyld (and the kernel) read from a Mach-O file, per slice of a fat file.

use sha2::{Digest, Sha256};

use super::{Rd, View};

const LC_SEGMENT: u64 = 0x1;
const LC_SEGMENT_64: u64 = 0x19;
const LC_SYMTAB: u64 = 0x2;
const LC_DYSYMTAB: u64 = 0xb;
const LC_ID_DYLIB: u64 = 0xd;
const LC_RPATH: u64 = 0x8000_001c;
const DYLIB_LOADS: [u64; 5] = [0xc, 0x8000_0018, 0x8000_001f, 0x20, 0x8000_0023];
/// Commands whose content passes rewrite (or the loader ignores): only whether they are there is
/// a fact. The code signature's content is checked by `signature_valid`.
const PRESENCE: [(u64, &str); 5] = [
    (0x1b, "uuid"),
    (0x1d, "code-signature"),
    (0x2a, "source-version"),
    (0x26, "function-starts"),
    (0x29, "data-in-code"),
];
/// linkedit_data_command payloads compared by content: split info, code-sign DRs, linker
/// optimisation hints, atom info, the exports trie and chained fixups.
const LINKEDIT_DATA: [u64; 6] = [0x1e, 0x2b, 0x2e, 0x36, 0x8000_0033, 0x8000_0034];

/// One view per slice; a thin file is one slice named "".
pub fn views(d: &[u8]) -> Option<Vec<(String, View<'_>)>> {
    let fat = Rd { d, be: true };
    match fat.u32(0)? {
        m @ (0xcafe_babe | 0xcafe_babf) => {
            let wide = m == 0xcafe_babf;
            let n = fat.u32(4)?;
            if n > 64 {
                return None;
            }
            let mut out = Vec::new();
            for i in 0..n {
                let (cpu, sub, off, size) = if wide {
                    let at = 8 + 32 * i;
                    (
                        fat.u32(at)?,
                        fat.u32(at + 4)?,
                        fat.u64(at + 8)?,
                        fat.u64(at + 16)?,
                    )
                } else {
                    let at = 8 + 20 * i;
                    (
                        fat.u32(at)?,
                        fat.u32(at + 4)?,
                        fat.u32(at + 8)?,
                        fat.u32(at + 12)?,
                    )
                };
                let slice = fat.bytes(off, size)?;
                out.push((
                    format!("slice {cpu:x}:{:x} ", sub & 0xff_ffff),
                    thin(slice)?,
                ));
            }
            Some(out)
        }
        _ => Some(vec![(String::new(), thin(d)?)]),
    }
}

fn short(d: &[u8]) -> String {
    // Opcode streams and tries end in zero padding that may legitimately change.
    let end = d.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let h = Sha256::digest(&d[..end]);
    format!(
        "{} bytes {:02x}{:02x}{:02x}{:02x}",
        end, h[0], h[1], h[2], h[3]
    )
}

fn thin(d: &[u8]) -> Option<View<'_>> {
    let (be, wide) = match (Rd { d, be: false }).u32(0)? {
        0xfeed_facf => (false, true),
        0xfeed_face => (false, false),
        0xcffa_edfe => (true, true),
        0xcefa_edfe => (true, false),
        _ => return None,
    };
    let r = Rd { d, be };
    let mut v = View::default();
    v.fact(
        "header",
        format!(
            "cpu {:#x}:{:#x} filetype {} flags {:#x}",
            r.u32(4)?,
            r.u32(8)?,
            r.u32(12)?,
            r.u32(24)?
        ),
    );
    let (ncmds, sizeofcmds) = (r.u32(16)?, r.u32(20)?);
    let hdr = if wide { 32 } else { 28 };
    let name_at = |at: u64| r.u32(at + 8).and_then(|o| r.cstr(at + o));
    let mut symtab = None;
    let mut dysymtab = None;
    let mut at = hdr;
    let mut first_section = u64::MAX;
    let mut text = None;
    for _ in 0..ncmds {
        let (cmd, size) = (r.u32(at)?, r.u32(at + 4)?);
        if size < 8 {
            return None;
        }
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                let seg = String::from_utf8_lossy(r.bytes(at + 8, 16)?.split(|&c| c == 0).next()?)
                    .into_owned();
                let w = if wide { 8 } else { 4 };
                let f = |i: u64| r.word(at + 24 + i * w, wide);
                let (vmaddr, vmsize, fileoff, filesize) = (f(0)?, f(1)?, f(2)?, f(3)?);
                let p = at + 24 + 4 * w;
                let (maxprot, initprot, nsects, flags) =
                    (r.u32(p)?, r.u32(p + 4)?, r.u32(p + 8)?, r.u32(p + 12)?);
                if seg == "__LINKEDIT" {
                    v.fact(
                        "seg __LINKEDIT",
                        format!("vmaddr {vmaddr:#x} prot {maxprot}/{initprot}"),
                    );
                } else {
                    v.fact(
                        format!("seg {seg}"),
                        format!(
                            "vmaddr {vmaddr:#x} vmsize {vmsize:#x} fileoff {fileoff:#x} \
                             filesize {filesize:#x} prot {maxprot}/{initprot} nsects {nsects} \
                             flags {flags:#x}"
                        ),
                    );
                    if filesize > 0 {
                        v.image.push((vmaddr, r.bytes(fileoff, filesize)?));
                    }
                    if fileoff == 0 && filesize > 0 {
                        text = Some(vmaddr);
                    }
                }
                let (sect_size, first) = if wide { (80, p + 16) } else { (68, p + 16) };
                for i in 0..nsects {
                    let s = first + i * sect_size;
                    let name = String::from_utf8_lossy(r.bytes(s, 16)?.split(|&c| c == 0).next()?)
                        .into_owned();
                    let (addr, size) = (r.word(s + 32, wide)?, r.word(s + 32 + w, wide)?);
                    let q = s + 32 + 2 * w;
                    let (offset, align, flags) = (r.u32(q)?, r.u32(q + 4)?, r.u32(q + 16)?);
                    v.fact(
                        format!("sect {seg},{name}"),
                        format!(
                            "addr {addr:#x} size {size:#x} offset {offset:#x} align {align} \
                             flags {flags:#x}"
                        ),
                    );
                    v.region(format!("section {seg},{name}"), addr..addr + size);
                    if fileoff == 0 && offset != 0 && flags & 0xff != 1 {
                        first_section = first_section.min(offset);
                    }
                }
            }
            LC_SYMTAB => symtab = Some(at),
            LC_DYSYMTAB => dysymtab = Some(at),
            LC_ID_DYLIB => {
                let ver = format!("{:#x} {:#x}", r.u32(at + 16)?, r.u32(at + 20)?);
                v.fact("id-dylib", format!("{} {ver}", name_at(at)?));
            }
            c if DYLIB_LOADS.contains(&c) => {
                // The timestamp at +12 is not compared.
                let ver = format!("{:#x} {:#x}", r.u32(at + 16)?, r.u32(at + 20)?);
                v.nth(format!("dylib {c:#x}"), format!("{} {ver}", name_at(at)?));
            }
            LC_RPATH => v.nth("rpath", name_at(at)?),
            0xe => v.fact("dylinker", name_at(at)?),
            0x8000_0028 => v.fact(
                "main",
                format!("{:#x} {:#x}", r.u64(at + 8)?, r.u64(at + 16)?),
            ),
            // LC_BUILD_VERSION without its tool entries.
            0x32 => v.fact(
                "build-version",
                format!(
                    "{} {:#x} {:#x}",
                    r.u32(at + 8)?,
                    r.u32(at + 12)?,
                    r.u32(at + 16)?
                ),
            ),
            // LC_DYLD_INFO(_ONLY): rebase, bind, weak bind, lazy bind, export.
            0x22 | 0x8000_0022 => {
                for (i, kind) in ["rebase", "bind", "weak-bind", "lazy-bind", "export"]
                    .iter()
                    .enumerate()
                {
                    let o = at + 8 + 8 * i as u64;
                    v.fact(
                        format!("dyld-info {kind}"),
                        short(r.bytes(r.u32(o)?, r.u32(o + 4)?)?),
                    );
                }
            }
            c if LINKEDIT_DATA.contains(&c) => v.nth(
                format!("linkedit {c:#x}"),
                short(r.bytes(r.u32(at + 8)?, r.u32(at + 12)?)?),
            ),
            c if PRESENCE.iter().any(|p| p.0 == c) => {
                let name = PRESENCE
                    .iter()
                    .find(|p| p.0 == c)
                    .map(|p| p.1)
                    .unwrap_or("");
                v.nth(format!("lc {name}"), "present");
                if c == 0x1d {
                    v.signed = Some(signature_valid(d, r.u32(at + 8)?, r.u32(at + 12)?));
                }
            }
            c => v.nth(format!("lc {c:#x}"), short(r.bytes(at + 8, size - 8)?)),
        }
        at += size;
    }
    // The header, the load commands and the padding after them are facts.
    if let Some(t) = text {
        let end = (hdr + sizeofcmds).max(if first_section == u64::MAX {
            0
        } else {
            first_section
        });
        v.masked.push(t..t + end);
    }
    let mut v = v.finish();
    if let (Some(st), Some(dy)) = (symtab, dysymtab) {
        symbols(&mut v, r, wide, st, dy)?;
    }
    Some(v)
}

/// The external symbols the image defines and needs, and the symbol each indirect-symbol slot
/// (stubs, GOT, lazy pointers) names.
fn symbols(v: &mut View, r: Rd, wide: bool, st: u64, dy: u64) -> Option<()> {
    let (symoff, nsyms, stroff) = (r.u32(st + 8)?, r.u32(st + 12)?, r.u32(st + 16)?);
    let ent = if wide { 16 } else { 12 };
    let sym = |i: u64| -> Option<(String, String)> {
        if i >= nsyms {
            return None;
        }
        let at = symoff + i * ent;
        let name = r.cstr(stroff + r.u32(at)?)?;
        let detail = format!(
            "type {:#x} sect {} desc {:#x} value {:#x}",
            r.bytes(at + 4, 1)?[0],
            r.bytes(at + 5, 1)?[0],
            r.u16(at + 6)?,
            r.word(at + 8, wide)?
        );
        Some((name, detail))
    };
    let f = |o: u64| r.u32(dy + o);
    for (kind, first, count) in [("extdef", f(16)?, f(20)?), ("undef", f(24)?, f(28)?)] {
        for i in first..first + count {
            let (name, detail) = sym(i)?;
            v.fact(format!("{kind} {name}"), detail);
        }
    }
    let (indirect, n) = (f(56)?, f(60)?);
    for i in 0..n {
        let s = r.u32(indirect + 4 * i)?;
        let name = match s {
            0x8000_0000 => "LOCAL".to_string(),
            0x4000_0000 | 0xc000_0000 => "ABS".to_string(),
            s => sym(s).map_or("(bad index)".to_string(), |(n, _)| n),
        };
        v.fact(format!("indirect {i}"), name);
    }
    Some(())
}

/// Whether the code hashes of every code directory in the embedded signature at `off` match the
/// file, as the kernel checks them page by page.
fn signature_valid(d: &[u8], off: u64, size: u64) -> bool {
    let be = Rd { d, be: true };
    let Some(blob) = be.bytes(off, size) else {
        return false;
    };
    let sb = Rd { d: blob, be: true };
    if sb.u32(0) != Some(0xfade_0cc0) {
        return false;
    }
    let count = sb.u32(8).unwrap_or(0);
    let mut directories = 0;
    for i in 0..count {
        let (Some(kind), Some(at)) = (sb.u32(12 + 8 * i), sb.u32(16 + 8 * i)) else {
            return false;
        };
        if kind != 0 && !(0x1000..=0x1004).contains(&kind) {
            continue;
        }
        if sb.u32(at) != Some(0xfade_0c02) {
            return false;
        }
        directories += 1;
        let f = |o: u64| sb.u32(at + o);
        let (Some(hash_off), Some(n), Some(limit)) = (f(16), f(28), f(32)) else {
            return false;
        };
        let (Some(hash_size), Some(hash_type), Some(page_log)) = (
            sb.bytes(at + 36, 1).map(|b| u64::from(b[0])),
            sb.bytes(at + 37, 1).map(|b| b[0]),
            sb.bytes(at + 39, 1).map(|b| b[0]),
        ) else {
            return false;
        };
        let page = if page_log == 0 {
            limit
        } else {
            1u64 << page_log
        };
        for slot in 0..n {
            let start = slot * page;
            let end = (start + page).min(limit);
            let (Some(data), Some(want)) = (
                be.bytes(start, end - start),
                sb.bytes(at + hash_off + slot * hash_size, hash_size),
            ) else {
                return false;
            };
            let got: Vec<u8> = match hash_type {
                1 => sha1::Sha1::digest(data).to_vec(),
                2 | 3 => Sha256::digest(data).to_vec(),
                _ => return false,
            };
            if got.get(..want.len()) != Some(want) {
                return false;
            }
        }
    }
    directories > 0
}
