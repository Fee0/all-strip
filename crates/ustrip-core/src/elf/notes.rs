//! Notes inside loaded segments: overwritten in place, never moved or cut.

use std::ops::Range;

use super::parse::{Elf, PT_GNU_PROPERTY, PT_NOTE, SHF_ALLOC, SHT_NOTE};
use crate::bytes::align_up;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::hash;
use crate::pass::{BuildIdMode, PassId};
use crate::patcher::Patcher;

const NT_GNU_ABI_TAG: u32 = 1;
const NT_GNU_BUILD_ID: u32 = 3;
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
const NT_FDO_PACKAGING_METADATA: u32 = 0xcafe_1a7e;
/// Type written over a neutralised property note. Not a GNU note type, so readers skip it.
const NT_NEUTRALISED: u32 = 0;

pub struct Note {
    /// Offset of the 12-byte note header.
    pub at: usize,
    pub name: Vec<u8>,
    pub ntype: u32,
    pub desc: Range<usize>,
}

fn parse_notes(p: &Patcher, range: Range<usize>, align: u64) -> Vec<Note> {
    let mut out = Vec::new();
    let mut pos = range.start;
    while pos + 12 <= range.end {
        let (Ok(namesz), Ok(descsz), Ok(ntype)) = (p.u32(pos), p.u32(pos + 4), p.u32(pos + 8))
        else {
            break;
        };
        // Name and descriptor are padded relative to the note start (header is 12 bytes).
        let name_at = pos + 12;
        let desc_at = pos + align_up(12 + u64::from(namesz), align) as usize;
        let desc_end = desc_at + descsz as usize;
        if desc_end > range.end || name_at + namesz as usize > range.end {
            break;
        }
        let mut name = p.bytes()[name_at..name_at + namesz as usize].to_vec();
        while name.last() == Some(&0) {
            name.pop();
        }
        out.push(Note {
            at: pos,
            name,
            ntype,
            desc: desc_at..desc_end,
        });
        let next = pos + align_up((desc_end - pos) as u64, align) as usize;
        if next <= pos {
            break;
        }
        pos = next;
    }
    out
}

/// All notes the loader maps: PT_NOTE segments plus allocated SHT_NOTE sections.
pub fn loaded_notes(elf: &Elf, p: &Patcher) -> Vec<Note> {
    // 8-byte aligned note segments and sections hold 8-byte aligned descriptors (GNU property
    // notes); everything else uses 4-byte alignment.
    let mut regions: Vec<(Range<usize>, u64)> = Vec::new();
    for ph in elf.phdrs.iter().filter(|ph| ph.p_type == PT_NOTE) {
        let start = ph.offset as usize;
        regions.push((start..start + ph.filesz as usize, note_align(elf, p, ph.at)));
    }
    for sh in elf
        .shdrs
        .iter()
        .filter(|s| s.sh_type == SHT_NOTE && s.flags & SHF_ALLOC != 0)
    {
        let start = sh.offset as usize;
        regions.push((
            start..start + sh.size as usize,
            if sh.addralign == 8 { 8 } else { 4 },
        ));
    }
    let mut notes: Vec<Note> = Vec::new();
    for (r, align) in regions {
        if r.end > p.len() {
            continue;
        }
        for n in parse_notes(p, r, align) {
            if !notes.iter().any(|m| m.at == n.at) {
                notes.push(n);
            }
        }
    }
    notes
}

/// The alignment of a PT_NOTE segment, read from its program header at `ph_at`.
fn note_align(elf: &Elf, p: &Patcher, ph_at: usize) -> u64 {
    let align_at = ph_at + if elf.wide { 48 } else { 28 };
    match p.word(align_at, elf.wide) {
        Ok(8) => 8,
        _ => 4,
    }
}

/// Runs the in-place note passes. Returns the build-id descriptor range when its replacement
/// must be derived from the final output (`hash` mode).
pub fn run(elf: &Elf, p: &mut Patcher, ctx: &mut Ctx) -> Result<Option<Range<usize>>> {
    let mut deferred = None;
    for note in loaded_notes(elf, p) {
        let gnu = note.name == b"GNU";
        let desc_len = note.desc.len();
        if gnu && note.ntype == NT_GNU_BUILD_ID && ctx.on(PassId::ElfBuildId) {
            match ctx.mode::<BuildIdMode>() {
                BuildIdMode::Zero => {
                    let n = p.zero(note.desc.clone())?;
                    ctx.change(PassId::ElfBuildId, "build-id zeroed", n);
                }
                BuildIdMode::Random => {
                    let n = p.overwrite(note.desc.start, &hash::random_bytes(desc_len))?;
                    ctx.change(PassId::ElfBuildId, "build-id replaced with random bytes", n);
                }
                BuildIdMode::Hash => deferred = Some(note.desc.clone()),
            }
        } else if note.name == b"FDO"
            && note.ntype == NT_FDO_PACKAGING_METADATA
            && ctx.on(PassId::ElfPackageNote)
        {
            let mut blank = vec![0u8; desc_len];
            if desc_len >= 3 {
                blank[..2].copy_from_slice(b"{}");
            }
            let n = p.overwrite(note.desc.start, &blank)?;
            ctx.change(PassId::ElfPackageNote, "package metadata note blanked", n);
        } else if gnu
            && note.ntype == NT_GNU_ABI_TAG
            && desc_len >= 16
            && ctx.on(PassId::ElfAbiNote)
        {
            let n = p.zero(note.desc.start + 4..note.desc.start + 16)?;
            ctx.change(PassId::ElfAbiNote, "minimum kernel version zeroed", n);
        } else if gnu && note.ntype == NT_GNU_PROPERTY_TYPE_0 && ctx.on(PassId::ElfGnuProperty) {
            let mut n = p.zero(note.desc.clone())?;
            if p.set_u32(note.at + 8, NT_NEUTRALISED)? {
                n += 4;
            }
            ctx.change(
                PassId::ElfGnuProperty,
                "GNU property note neutralised (CET/BTI marking removed)",
                n,
            );
        }
    }
    if ctx.on(PassId::ElfGnuProperty) {
        for ph in &elf.phdrs {
            if ph.p_type == PT_GNU_PROPERTY && p.set_u32(ph.at, super::parse::PT_NULL)? {
                ctx.change(
                    PassId::ElfGnuProperty,
                    "PT_GNU_PROPERTY segment turned into PT_NULL",
                    4,
                );
            }
        }
    }
    Ok(deferred)
}

/// Replaces the build-id with a hash of the final output (computed with the field zeroed).
pub fn finalize_build_id(p: &mut Patcher, ctx: &mut Ctx, desc: Range<usize>) -> Result<()> {
    let digest = hash::digest_excluding(p.bytes(), std::slice::from_ref(&desc));
    let n = p.overwrite(desc.start, &hash::stretch(&digest, desc.len()))?;
    ctx.change(
        PassId::ElfBuildId,
        "build-id replaced with a hash of the stripped output",
        n,
    );
    Ok(())
}
