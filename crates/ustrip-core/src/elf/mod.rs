//! ELF passes.

mod dynamic;
mod notes;
pub(crate) mod parse;
mod sections;

use std::ops::Range;

use parse::{ET_DYN, ET_EXEC, Elf, PT_LOAD, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS};

use crate::bytes::Patcher;
use crate::ctx::Ctx;
use crate::error::{Error, Result};

/// Runs all enabled ELF passes. Returns the length of the prefix that kept its position.
pub(crate) fn run(p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
    let elf = Elf::parse(&p.data)?;
    p.endian = elf.endian;
    ctx.report.kind = elf.describe();
    if elf.e_type != ET_EXEC && elf.e_type != ET_DYN {
        return Err(Error::Unsupported(format!(
            "{}: only executables and shared libraries are supported",
            elf.describe()
        )));
    }
    crate::langs::detect(&p.data, ctx);
    if elf.shdrs.iter().any(|s| s.name == b".rustc") {
        ctx.toolchain("rust");
    }

    // In place, while the section headers still describe the file.
    dynamic::run(&elf, p, ctx)?;
    let build_id = notes::run(&elf, p, ctx)?;
    let ranges = readonly_ranges(&elf);
    crate::scrub::run(p, ctx, &ranges)?;
    crate::langs::run(p, ctx)?;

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
    Ok(preserved)
}

/// File ranges of loaded, read-only, non-executable data (where string literals live).
fn readonly_ranges(elf: &Elf) -> Vec<Range<usize>> {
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
    // Without section headers: read-only, non-executable PT_LOAD segments, minus the headers.
    let headers_end = (elf.phoff + elf.phentsize * elf.phdrs.len() as u64) as usize;
    elf.phdrs
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD && ph.flags & 0x3 == 0)
        .map(|ph| (ph.offset as usize).max(headers_end)..(ph.offset + ph.filesz) as usize)
        .filter(|r| r.start < r.end)
        .collect()
}
