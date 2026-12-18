//! What the Windows loader reads from a PE file. Addresses are RVAs.

use super::{Rd, View};

const DIRS: [&str; 16] = [
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "ARCH",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "CLR",
    "RESERVED",
];

pub fn view(d: &[u8]) -> Option<View<'_>> {
    let r = Rd { d, be: false };
    let coff = r.u32(0x3c)? + 4;
    if r.bytes(coff - 4, 4)? != b"PE\0\0" {
        return None;
    }
    let mut v = View::default();
    let nsect = r.u16(coff + 2)?;
    let opt_size = r.u16(coff + 16)?;
    let opt = coff + 20;
    let plus = r.u16(opt)? == 0x20b;
    let (stack_heap, dirs_at) = if plus {
        (
            [
                r.u64(opt + 72)?,
                r.u64(opt + 80)?,
                r.u64(opt + 88)?,
                r.u64(opt + 96)?,
            ],
            opt + 112,
        )
    } else {
        (
            [
                r.u32(opt + 72)?,
                r.u32(opt + 76)?,
                r.u32(opt + 80)?,
                r.u32(opt + 84)?,
            ],
            opt + 96,
        )
    };
    v.fact(
        "header",
        format!(
            "machine {:#x} characteristics {:#x} magic {:#x} entry {:#x} \
             alignment {:#x}/{:#x} os {}.{} subsystem {} {}.{} dll {:#x} stack/heap {stack_heap:x?}",
            r.u16(coff)?,
            // Without the bits that only say what was stripped (line numbers, local symbols,
            // debug information), which no loader reads.
            r.u16(coff + 18)? & !0x020c,
            r.u16(opt)?,
            r.u32(opt + 16)?,
            r.u32(opt + 32)?,
            r.u32(opt + 36)?,
            r.u16(opt + 40)?,
            r.u16(opt + 42)?,
            r.u16(opt + 68)?,
            r.u16(opt + 48)?,
            r.u16(opt + 50)?,
            r.u16(opt + 70)?,
        ),
    );
    v.base = if plus {
        r.u64(opt + 24)?
    } else {
        r.u32(opt + 28)?
    };
    v.fact("image-base", format!("{:#x}", v.base));
    v.fact("size-of-image", format!("{:#x}", r.u32(opt + 56)?));
    let ndirs = r.u32(dirs_at - 4)?.min(16);
    let mut dirs = [(0u64, 0u64); 16];
    for (i, dir) in dirs.iter_mut().enumerate().take(ndirs as usize) {
        let at = dirs_at + 8 * i as u64;
        *dir = (r.u32(at)?, r.u32(at + 4)?);
        v.fact(
            format!("dir {}", DIRS[i]),
            format!("{:#x} {:#x}", dir.0, dir.1),
        );
    }

    let table = opt + opt_size;
    let file_alignment = r.u32(opt + 36)?;
    for i in 0..nsect {
        let at = table + 40 * i;
        let raw_name = r.bytes(at, 8)?;
        let mut name = String::from_utf8_lossy(raw_name.split(|&c| c == 0).next()?).into_owned();
        // A long name, "/<offset>", is in the COFF string table after the symbols.
        if let Some(off) = name.strip_prefix('/').and_then(|o| o.parse::<u64>().ok()) {
            let strings = r.u32(coff + 8)? + 18 * r.u32(coff + 12)?;
            if let Some(long) = r.cstr(strings + off).filter(|_| strings > 0) {
                name = long;
            }
        }
        let (vsize, rva, raw_size, raw_ptr, chars) = (
            r.u32(at + 8)?,
            r.u32(at + 12)?,
            r.u32(at + 16)?,
            r.u32(at + 20)?,
            r.u32(at + 36)?,
        );
        // The loader ignores section names.
        v.fact(
            format!("section {rva:#x}"),
            format!("size {vsize:#x} characteristics {chars:#x}"),
        );
        // Windows reads a section from PointerToRawData rounded down to 0x200 (unless the file
        // alignment is lower), up to the declared end (rounded up to the file alignment, which
        // the view leaves out).
        let from = if file_alignment >= 0x200 {
            raw_ptr & !0x1ff
        } else {
            raw_ptr
        };
        let declared = if raw_size == 0 {
            0
        } else {
            raw_size + raw_ptr - from
        };
        let len = if vsize == 0 {
            declared
        } else {
            declared.min(vsize)
        };
        let end = (from + len).min(d.len() as u64);
        if let Some(data) = d.get(from as usize..end as usize) {
            v.image.push((rva, data));
        }
        v.region(format!("section {name}"), rva..rva + vsize.max(raw_size));
    }
    let mut v = v.finish();

    let u32at = |v: &View, a: u64| v.read_uint(a, 4, false);
    // Debug directory: the table and the payloads it points to.
    let (rva, size) = dirs[6];
    v.region("debug", rva..rva + size);
    for e in (rva..rva + size).step_by(28) {
        v.region("timestamp", e + 4..e + 8);
        if let (Some(len), Some(data)) = (u32at(&v, e + 16), u32at(&v, e + 20)) {
            if data != 0 {
                v.region("debug", data..data + len);
            }
        }
    }
    // Timestamps in the export, load-config, delay-import and resource directories.
    for dir in [0, 10] {
        if dirs[dir].0 != 0 {
            v.region("timestamp", dirs[dir].0 + 4..dirs[dir].0 + 8);
        }
    }
    let (rva, _) = dirs[13];
    if rva != 0 {
        let mut at = rva;
        while (0..32)
            .step_by(4)
            .any(|o| u32at(&v, at + o).is_some_and(|x| x != 0))
        {
            v.region("timestamp", at + 28..at + 32);
            at += 32;
        }
    }
    let (rsrc, rsize) = dirs[2];
    if rsrc != 0 {
        resource_tables(&mut v, rsrc, rsrc, 0);
        v.region("resources", rsrc..rsrc + rsize);
        // Resource data may lie outside the directory, elsewhere in its section.
        if let Some((_, r)) = v
            .regions
            .iter()
            .find(|(t, r)| t.starts_with("section ") && r.contains(&rsrc))
            .cloned()
        {
            v.region("resources", r);
        }
    }
    imports(&mut v, dirs[1].0, plus);

    // Base relocations, for comparing a rebased DLL.
    let (rva, size) = dirs[5];
    let mut block = rva;
    while block + 8 <= rva + size {
        let (Some(page), Some(len)) = (u32at(&v, block), u32at(&v, block + 4)) else {
            break;
        };
        if len < 8 {
            break;
        }
        for e in (block + 8..block + len).step_by(2) {
            let Some(e) = v.read_uint(e, 2, false) else {
                break;
            };
            match e >> 12 {
                3 => v.relocs.push((page + (e & 0xfff), 4)),
                10 => v.relocs.push((page + (e & 0xfff), 8)),
                _ => {}
            }
        }
        block += len;
    }
    Some(v)
}

/// Tags the timestamp of each resource directory table.
fn resource_tables(v: &mut View, root: u64, table: u64, depth: u32) {
    if depth > 3 {
        return;
    }
    v.region("timestamp", table + 4..table + 8);
    let n = |o| v.read_uint(table + o, 2, false).unwrap_or(0);
    let count = n(12) + n(14);
    for i in 0..count {
        let Some(off) = v.read_uint(table + 16 + 8 * i + 4, 4, false) else {
            return;
        };
        if off & 0x8000_0000 != 0 {
            resource_tables(v, root, root + (off & 0x7fff_ffff), depth + 1);
        }
    }
}

/// Each imported DLL and the functions it provides, by name or ordinal.
fn imports(v: &mut View, rva: u64, plus: bool) {
    if rva == 0 {
        return;
    }
    let w = if plus { 8 } else { 4 };
    let mut desc = rva;
    loop {
        let rd = |o: u64| v.read_uint(desc + o, 4, false);
        let (Some(ilt), Some(name), Some(iat)) = (rd(0), rd(12), rd(16)) else {
            return;
        };
        if name == 0 {
            return;
        }
        let dll = v.cstr(name).unwrap_or_default();
        let mut names = Vec::new();
        let mut at = if ilt != 0 { ilt } else { iat };
        while let Some(t) = v.read_uint(at, w, false).filter(|&t| t != 0) {
            names.push(if t >> (w * 8 - 1) != 0 {
                format!("#{}", t & 0xffff)
            } else {
                v.cstr(t + 2).unwrap_or_default()
            });
            at += w;
        }
        v.fact(format!("import {dll}"), names.join(" "));
        desc += 20;
    }
}
