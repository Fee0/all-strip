//! The resource directory: the version resource and the tree walk shared by the passes.

use std::collections::{BTreeSet, HashSet};

use super::parse::{DIR_RESOURCE, Pe};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

const RT_VERSION: u32 = 16;

pub(super) fn version_info(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if !ctx.on(PassId::PeVersionInfo) {
        return Ok(());
    }
    let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_RESOURCE) else {
        return Ok(());
    };
    // Every part of the tree is found by address, as the loader finds it.
    let map = by_address(pe, rva);
    let Some(base) = map(0, 16) else {
        return Ok(());
    };
    let named = p.u16(base + 12)? as usize;
    let ids = p.u16(base + 14)? as usize;
    let total = named + ids;
    if map(0, 16 + total as u32 * 8) != Some(base) {
        return Ok(());
    }
    let Some(idx) = (named..total).find(|&e| p.u32(base + 16 + e * 8).ok() == Some(RT_VERSION))
    else {
        return Ok(());
    };
    // MUI-enabled images (most system binaries) keep their strings in a separate .mui file.
    // Observed: without the version resource, such an image fails with
    // ERROR_RESOURCE_TYPE_NOT_FOUND unless its .mui file sits next to it; the loader's fallback
    // to the system copy appears to need the version resource.
    let has_mui = (0..named).any(|e| {
        let name = p.u32(base + 16 + e * 8).unwrap_or(0);
        name & 0x8000_0000 != 0
            && map(name & 0x7fff_ffff, 8).is_some_and(|at| {
                p.u16(at).ok() == Some(3) && p.get(at + 2, 6).ok() == Some(&b"M\0U\0I\0"[..])
            })
    });
    let mui = has_mui.then_some("MUI resources are located through the version resource");
    if !ctx.check(
        PassId::PeVersionInfo,
        mui,
        "; force the pass to remove it anyway",
    ) {
        return Ok(());
    }
    // The data blobs of the subtree, every one located before anything changes: the resource
    // is reported removed only when its data is gone.
    let target = p.u32(base + 16 + idx * 8 + 4)?;
    let blobs = walk(p.bytes(), size as usize, target, 4, map).and_then(|tree| {
        if !tree.complete || tree.data.is_empty() {
            return None;
        }
        tree.data
            .iter()
            .map(|&at| {
                let (data_rva, data_size) = (p.u32(at).ok()?, p.u32(at + 4).ok()?);
                let off = pe.rva_to_off(data_rva, data_size)?;
                Some(off..off + data_size as usize)
            })
            .collect::<Option<Vec<_>>>()
    });
    let Some(blobs) = blobs else {
        ctx.skip(
            PassId::PeVersionInfo,
            "its data cannot all be located in the file (the resource directory is malformed or implausibly large); left as it is",
        );
        return Ok(());
    };
    let mut n = 0;
    for r in blobs {
        n += p.zero(r)?;
    }
    // Remove the entry from the root directory.
    let first = base + 16;
    let mut entries = p.get(first, total * 8)?.to_vec();
    entries.drain(idx * 8..idx * 8 + 8);
    entries.extend_from_slice(&[0; 8]);
    n += p.overwrite(first, &entries)?;
    p.set_u16(base + 14, (ids - 1) as u16)?;
    ctx.change(
        PassId::PeVersionInfo,
        "VS_VERSIONINFO resource removed",
        n + 2,
    );
    Ok(())
}

/// The data of resource `ty`/`id` in its first language, as the loader's `FindResource` finds
/// it: a range of the file.
pub(super) fn find(pe: &Pe, data: &[u8], ty: u32, id: u32) -> Option<std::ops::Range<usize>> {
    let le = crate::bytes::Endian::Little;
    let (_, rva, _) = pe.dir(data, DIR_RESOURCE)?;
    let map = by_address(pe, rva);
    // The target of the first entry of the directory at `rel` with `id` (or of any ID entry).
    let entry = |rel: u32, id: Option<u32>| -> Option<u32> {
        let at = map(rel, 16)?;
        let named = u32::from(le.u16(data, at + 12).ok()?);
        let ids = u32::from(le.u16(data, at + 14).ok()?);
        (named..named + ids).find_map(|e| {
            let e = map(rel + 16 + e * 8, 8)?;
            let name = le.u32(data, e).ok()?;
            id.is_none_or(|id| id == name)
                .then(|| le.u32(data, e + 4).ok())
                .flatten()
        })
    };
    const DIR: u32 = 0x8000_0000;
    let names = entry(0, Some(ty)).filter(|t| t & DIR != 0)?;
    let langs = entry(names & !DIR, Some(id)).filter(|t| t & DIR != 0)?;
    let leaf = entry(langs & !DIR, None).filter(|t| t & DIR == 0)?;
    let at = map(leaf, 16)?;
    let (data_rva, size) = (le.u32(data, at).ok()?, le.u32(data, at + 4).ok()?);
    let off = pe.rva_to_off(data_rva, size)?;
    Some(off..off + size as usize)
}

/// A `map` for [`walk`]: the file offset of `len` bytes at an offset relative to the resource
/// directory at `rva`, found by address.
pub(super) fn by_address(pe: &Pe, rva: u32) -> impl Fn(u32, u32) -> Option<usize> + Copy {
    move |rel, len| pe.rva_to_off(rva.checked_add(rel)?, len)
}

/// The directory tables and data entries of a resource tree, as file offsets.
#[derive(Debug)]
pub(super) struct Tree {
    pub dirs: Vec<usize>,
    pub data: Vec<usize>,
    /// Nothing was passed over: no directory past the depth limit or the directory's size, and
    /// no table or data entry that the file does not back.
    pub complete: bool,
}

/// Walks the resource tree below `target` (an entry's offset field, relative to the resource
/// directory of `size` bytes) through at most `levels` directory levels. `map` gives the file
/// offset of `len` bytes at an offset relative to the directory, or None if the file does not
/// back them: the loader finds each table by address, so the directory need not be contiguous in
/// the file. Each directory is visited once, and the walk gives up (None) on unreadable or
/// implausibly large trees, so crafted cycles cannot make it hang.
pub(super) fn walk(
    data: &[u8],
    size: usize,
    target: u32,
    levels: u32,
    map: impl Fn(u32, u32) -> Option<usize>,
) -> Option<Tree> {
    const MAX_ENTRIES: usize = 1 << 16;
    let le = crate::bytes::Endian::Little;
    let mut seen = BTreeSet::new();
    // The data entries already in `tree.data`.
    let mut seen_data = HashSet::new();
    let mut tree = Tree {
        dirs: Vec::new(),
        data: Vec::new(),
        complete: true,
    };
    let mut walked = 0usize;
    let mut stack = vec![(target, 0u32)];
    while let Some((t, depth)) = stack.pop() {
        let rel = t & 0x7fff_ffff;
        if t & 0x8000_0000 == 0 {
            match map(rel, 16) {
                Some(at) => {
                    if seen_data.insert(at) {
                        tree.data.push(at);
                    }
                }
                None => tree.complete = false,
            }
            continue;
        }
        if depth >= levels || rel as usize + 16 > size {
            tree.complete = false;
            continue;
        }
        let Some(at) = map(rel, 16) else {
            tree.complete = false;
            continue;
        };
        if !seen.insert(at) {
            continue;
        }
        let count = le.u16(data, at + 12).ok()? as usize + le.u16(data, at + 14).ok()? as usize;
        walked += count;
        if walked > MAX_ENTRIES {
            return None;
        }
        // The entries follow the table's header, where the file must back them too.
        if map(rel, 16 + count as u32 * 8) != Some(at) {
            tree.complete = false;
            continue;
        }
        tree.dirs.push(at);
        for e in 0..count {
            stack.push((le.u32(data, at + 16 + e * 8 + 4).ok()?, depth + 1));
        }
    }
    Some(tree)
}

#[cfg(test)]
mod tests {
    use super::walk;

    /// A directory whose entries all point back to itself, plus one data entry: the walk must
    /// visit it once (a cyclic tree used to make the walk grow exponentially).
    #[test]
    fn cyclic_resource_directory_terminates() {
        const N: usize = 1000;
        let mut d = vec![0u8; 16 + (N + 1) * 8 + 16];
        d[14..16].copy_from_slice(&((N + 1) as u16).to_le_bytes());
        for e in 0..N {
            let at = 16 + e * 8;
            d[at + 4..at + 8].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        }
        let data_entry = (16 + (N + 1) * 8) as u32;
        let at = 16 + N * 8;
        d[at + 4..at + 8].copy_from_slice(&data_entry.to_le_bytes());
        let map = |rel: u32, len: u32| {
            let rel = rel as usize;
            (rel + len as usize <= d.len()).then_some(rel)
        };
        let tree = walk(&d, d.len(), 0x8000_0000, 4, map).unwrap();
        assert_eq!(tree.data, vec![data_entry as usize]);
        assert!(tree.complete);
    }
}
