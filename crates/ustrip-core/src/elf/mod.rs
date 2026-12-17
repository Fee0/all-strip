//! ELF passes.

mod dynamic;
mod notes;
pub(crate) mod parse;
mod sections;

use std::ops::Range;

use parse::{
    ET_DYN, ET_EXEC, Elf, PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_NOTE, SHF_ALLOC, SHF_EXECINSTR,
    SHF_WRITE, SHT_PROGBITS,
};

use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::patcher::Patcher;
use crate::toolchain::Toolchain;

/// Runs all enabled ELF passes. Returns the output and the length of the prefix that kept its
/// position.
pub(crate) fn run(input: &[u8], ctx: &mut Ctx) -> Result<(Patcher, usize)> {
    let elf = Elf::parse(input)?;
    let mut out = Patcher::new(input.to_vec(), elf.endian);
    let p = &mut out;
    ctx.report.kind = elf.describe();
    if elf.e_type != ET_EXEC && elf.e_type != ET_DYN {
        return Err(Error::Unsupported(format!(
            "{}: only executables and shared libraries are supported",
            elf.describe()
        )));
    }
    crate::toolchain::detect(p.bytes(), ctx);
    if elf.shdrs.iter().any(|s| s.name == b".rustc") {
        ctx.toolchain(Toolchain::Rust);
        ctx.residue(
            "Rust crate metadata (.rustc: item names, source file names, crate hashes)",
            "rustc reads it to compile crates against this library",
        );
    }

    // In place, while the section headers still describe the file.
    dynamic::run(&elf, p, ctx)?;
    let build_id = notes::run(&elf, p, ctx)?;
    let ranges = readonly_ranges(&elf, p);
    crate::scrub::run(p, ctx, &ranges)?;
    crate::go::run(p, ctx)?;

    // Structural: rebuild the unloaded tail.
    let preserved = sections::run(&elf, p, ctx)?;

    if let Some(desc) = build_id {
        notes::finalize_build_id(p, ctx, desc)?;
    }

    ctx.residue(
        "PT_INTERP, DT_NEEDED and symbol version requirements",
        "required by the dynamic loader",
    );
    ctx.residue(
        "dynamic symbol names (.dynsym)",
        "required for dynamic linking",
    );
    ctx.residue(
        ".eh_frame and exception tables",
        "required for unwinding and exceptions",
    );
    ctx.residue("string literals and code", "part of the program");
    Ok((out, preserved))
}

/// File ranges of loaded, read-only, non-executable data (where string literals live).
fn readonly_ranges(elf: &Elf, p: &Patcher) -> Vec<Range<usize>> {
    let skip: &[&[u8]] = &[
        b".eh_frame",
        b".eh_frame_hdr",
        b".gcc_except_table",
        b".interp",
    ];
    if !elf.shdrs.is_empty() {
        return elf
            .shdrs
            .iter()
            .filter(|s| {
                s.sh_type == SHT_PROGBITS
                    && s.flags & SHF_ALLOC != 0
                    && s.flags & (SHF_WRITE | SHF_EXECINSTR) == 0
                    && !skip.contains(&s.name.as_slice())
            })
            .map(|s| s.offset as usize..(s.offset + s.size) as usize)
            .collect();
    }
    // Without section headers: read-only, non-executable PT_LOAD segments, minus the headers
    // and everything the loader itself reads (interpreter path, dynamic section, notes and the
    // dynamic string table with DT_NEEDED and DT_RUNPATH).
    let headers_end = (elf.phoff + elf.phentsize * elf.phdrs.len() as u64) as usize;
    let mut holes: Vec<Range<usize>> = elf
        .phdrs
        .iter()
        .filter(|ph| matches!(ph.p_type, PT_INTERP | PT_DYNAMIC | PT_NOTE))
        .map(|ph| ph.offset as usize..(ph.offset + ph.filesz) as usize)
        .collect();
    holes.extend(dynamic::dynstr_range(elf, p));
    let loads = elf
        .phdrs
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD && ph.flags & 0x3 == 0)
        .map(|ph| (ph.offset as usize).max(headers_end)..(ph.offset + ph.filesz) as usize);
    subtract(loads.collect(), &holes)
}

/// `ranges` minus every range in `holes`.
fn subtract(mut ranges: Vec<Range<usize>>, holes: &[Range<usize>]) -> Vec<Range<usize>> {
    for h in holes {
        ranges = ranges
            .into_iter()
            .flat_map(|r| {
                if h.end <= r.start || h.start >= r.end {
                    vec![r]
                } else {
                    vec![r.start..h.start.max(r.start), h.end.min(r.end)..r.end]
                }
            })
            .filter(|r| r.start < r.end)
            .collect();
    }
    ranges
}
