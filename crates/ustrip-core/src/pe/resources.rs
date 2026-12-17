//! The resource directory: the version resource and the tree walk shared by the passes.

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
    let Some(base) = pe.rva_to_off(rva, size.min(16)) else {
        return Ok(());
    };
    let named = p.u16(base + 12)? as usize;
    let ids = p.u16(base + 14)? as usize;
    let total = named + ids;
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
        let at = base + (name & 0x7fff_ffff) as usize;
        name & 0x8000_0000 != 0
            && p.u16(at).ok() == Some(3)
            && p.get(at + 2, 6).ok() == Some(&b"M\0U\0I\0"[..])
    });
    if has_mui && !ctx.explicit(PassId::PeVersionInfo) {
        ctx.skip(
            PassId::PeVersionInfo,
            "MUI resources are located through the version resource; enable explicitly to remove anyway",
        );
        return Ok(());
    }
    // Zero the data blobs of the subtree.
    let mut n = 0;
    let target = p.u32(base + 16 + idx * 8 + 4)?;
    let Some(tree) = walk(p.bytes(), base, size as usize, target, 4) else {
        ctx.skip(
            PassId::PeVersionInfo,
            "the resource directory is malformed or implausibly large",
        );
        return Ok(());
    };
    for at in tree.data {
        let data_rva = p.u32(at)?;
        let data_size = p.u32(at + 4)?;
        if let Some(off) = pe.rva_to_off(data_rva, data_size) {
            n += p.zero(off..off + data_size as usize)?;
        }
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

/// The directory tables and data entries of a resource tree, as file offsets.
#[derive(Debug, Default)]
pub(super) struct Tree {
    pub dirs: Vec<usize>,
    pub data: Vec<usize>,
}

/// Walks the resource tree below `target` (an entry's offset field, relative to the resource
/// directory at `base` of `size` bytes) through at most `levels` directory levels. Each directory
/// is visited once, and the walk gives up (None) on unreadable or implausibly large trees, so
/// crafted cycles cannot make it hang.
pub(super) fn walk(
    data: &[u8],
    base: usize,
    size: usize,
    target: u32,
    levels: u32,
) -> Option<Tree> {
    const MAX_ENTRIES: usize = 1 << 16;
    let le = crate::bytes::Endian::Little;
    let mut seen = std::collections::BTreeSet::new();
    let mut tree = Tree::default();
    let mut walked = 0usize;
    let mut stack = vec![(target, 0u32)];
    while let Some((t, depth)) = stack.pop() {
        let rel = (t & 0x7fff_ffff) as usize;
        let at = base.checked_add(rel)?;
        if t & 0x8000_0000 == 0 {
            if !tree.data.contains(&at) {
                tree.data.push(at);
            }
            continue;
        }
        if depth >= levels || rel + 16 > size || !seen.insert(at) {
            continue;
        }
        tree.dirs.push(at);
        let count = le.u16(data, at + 12).ok()? as usize + le.u16(data, at + 14).ok()? as usize;
        walked += count;
        if walked > MAX_ENTRIES {
            return None;
        }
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
        let found = walk(&d, 0, d.len(), 0x8000_0000, 4).unwrap().data;
        assert_eq!(found, vec![data_entry as usize]);
    }
}
