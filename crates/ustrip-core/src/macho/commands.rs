//! Load commands: tool and source versions, dylib timestamps, rpaths, and writing the edited
//! commands back into the header area.

use super::parse::{LC_BUILD_VERSION, LC_ID_DYLIB, LC_RPATH, LC_SOURCE_VERSION, MachO, Segment};
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::pass::{MachoRpathMode, PassId};
use crate::patcher::Patcher;

/// `macho.tool-versions`, `macho.source-version`, `macho.dylib-timestamps` and `macho.rpath`,
/// on the parsed commands.
pub(super) fn edit(m: &mut MachO, ctx: &mut Ctx) {
    if ctx.on(PassId::MachoToolVersions) {
        if let Some(i) = m.find(LC_BUILD_VERSION) {
            let ntools = m.get32(i, 20) as usize;
            if ntools > 0 {
                m.cmds[i].data.truncate(24);
                m.set32(i, 4, 24);
                m.set32(i, 20, 0);
                ctx.change(
                    PassId::MachoToolVersions,
                    format!("removed {ntools} tool versions"),
                    8 * ntools,
                );
            }
        }
    }
    if ctx.on(PassId::MachoSourceVersion) {
        if let Some(i) = m.find(LC_SOURCE_VERSION) {
            if m.cmds[i].data[8..16].iter().any(|&b| b != 0) {
                m.cmds[i].data[8..16].fill(0);
                ctx.change(PassId::MachoSourceVersion, "LC_SOURCE_VERSION zeroed", 8);
            }
        }
    }
    if ctx.on(PassId::MachoDylibTimestamps) {
        let mut n = 0;
        for i in 0..m.cmds.len() {
            if MachO::is_dylib_cmd(m.cmds[i].cmd) {
                let want = if m.cmds[i].cmd == LC_ID_DYLIB { 1 } else { 2 };
                if m.get32(i, 12) != want {
                    m.set32(i, 12, want);
                    n += 4;
                }
            }
        }
        ctx.change(
            PassId::MachoDylibTimestamps,
            "dylib timestamps neutralised",
            n,
        );
    }
    if ctx.on(PassId::MachoRpath) {
        let all = ctx.mode::<MachoRpathMode>() == MachoRpathMode::Remove;
        let mut i = 0;
        while i < m.cmds.len() {
            if m.cmds[i].cmd == LC_RPATH {
                let path = m.lc_str(i, 8);
                if all || path.first() == Some(&b'/') {
                    let size = m.cmds.remove(i).data.len();
                    ctx.change(
                        PassId::MachoRpath,
                        format!("removed LC_RPATH {}", String::from_utf8_lossy(&path)),
                        size,
                    );
                    continue;
                }
            }
            i += 1;
        }
    }
}

/// Writes the edited commands back over the old ones (they never grow), and with
/// `macho.header-padding` zeroes the slack up to the first section.
pub(super) fn write_back(
    m: &MachO,
    p: &mut Patcher,
    ctx: &mut Ctx,
    segs: &[Segment],
) -> Result<()> {
    let old_end = m.hdr_size + m.sizeofcmds;
    let Some(mut area) = m.commands_bytes() else {
        return Err(Error::Validation("load commands grew".into()));
    };
    let new_sizeofcmds = area.len();
    area.resize(m.sizeofcmds, 0);
    p.overwrite(m.hdr_size, &area)?;
    p.set_u32(16, m.cmds.len() as u32)?;
    p.set_u32(20, new_sizeofcmds as u32)?;
    if ctx.on(PassId::MachoHeaderPadding) {
        let first = segs
            .iter()
            .flat_map(|s| s.sections.iter())
            .filter(|s| s.offset > 0 && s.size > 0 && !matches!(s.flags & 0xff, 1 | 0xc | 0x12))
            .map(|s| s.offset as usize)
            .min()
            .unwrap_or(old_end)
            .min(p.len());
        if first > old_end {
            let n = p.zero(old_end..first)?;
            ctx.change(PassId::MachoHeaderPadding, "header padding zeroed", n);
        }
    }
    Ok(())
}
