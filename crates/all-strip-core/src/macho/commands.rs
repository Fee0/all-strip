//! Load commands: tool and source versions, dylib timestamps and names, rpaths, and writing
//! the edited commands back into the header area.

use super::parse::{
    Cmd, LC_BUILD_VERSION, LC_ID_DYLIB, LC_RPATH, LC_SOURCE_VERSION, MH_EXECUTE, MachO, Segment,
};
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::pass::{DylibPathsMode, MachoRpathMode, PassId};
use crate::patcher::Patcher;
use crate::report::count;
use crate::scrub::in_home_dir;

/// `macho.tool-versions`, `macho.source-version`, `macho.dylib-timestamps`,
/// `macho.install-name`, `macho.dylib-paths` and `macho.rpath`, on the parsed commands.
pub(super) fn edit(m: &mut MachO, ctx: &mut Ctx) {
    if ctx.on(PassId::MachoToolVersions) {
        // Every one: a zippered library has a second LC_BUILD_VERSION for Mac Catalyst.
        let mut ntools = 0;
        for i in 0..m.cmds.len() {
            if m.cmds[i].cmd == LC_BUILD_VERSION && m.get32(i, 20) > 0 {
                ntools += m.get32(i, 20) as usize;
                m.cmds[i].data.truncate(24);
                m.set32(i, 4, 24);
                m.set32(i, 20, 0);
            }
        }
        ctx.change(
            PassId::MachoToolVersions,
            format!("removed {}", count(ntools, "tool version", "tool versions")),
            8 * ntools,
        );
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
    install_name(m, ctx);
    if ctx.on(PassId::MachoRpath) {
        let all = ctx.mode::<MachoRpathMode>() == MachoRpathMode::Remove;
        let mut i = 0;
        while i < m.cmds.len() {
            if m.cmds[i].cmd == LC_RPATH {
                let path = m.lc_str(i);
                // OS directories name no build and resolve `@rpath/` loads such as
                // `@rpath/libswiftCore.dylib` (from /usr/lib/swift): they stay.
                let system = SYSTEM_PREFIXES
                    .iter()
                    .any(|p| path.starts_with(p) || path == p[..p.len() - 1]);
                if all || (path.first() == Some(&b'/') && !system) {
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
    // After macho.rpath, which decides whether any rpath is left to resolve `@rpath/`.
    dylib_paths(m, ctx);
}

/// Install names under these prefixes belong to the OS, not to a build.
const SYSTEM_PREFIXES: [&[u8]; 3] = [b"/usr/lib/", b"/System/", b"/Library/Apple/"];

/// `macho.install-name`: an absolute install name (ld64's default is the `-o` path) becomes
/// `@rpath/<name>`, the edit `install_name_tool -id` makes. dyld finds a library through the
/// path stored in each client, so programs linked against the original still load it. But
/// dyld4 also lets a loaded dylib answer to its install name when that differs from the path
/// it was loaded from (`JustInTimeLoader::matchesPath`), so the rename moves that alias: an
/// image asking for the old name no longer reuses the loaded library. Hence risky.
fn install_name(m: &mut MachO, ctx: &mut Ctx) {
    let pass = PassId::MachoInstallName;
    for i in 0..m.cmds.len() {
        if m.cmds[i].cmd != LC_ID_DYLIB {
            continue;
        }
        let old = m.lc_str(i);
        if !old.starts_with(b"/") || SYSTEM_PREFIXES.iter().any(|p| old.starts_with(p)) {
            continue;
        }
        rename(m, ctx, pass, i, &old, b"@rpath/", "install name");
    }
}

/// `macho.dylib-paths`: dependencies in a home directory are loaded through `@rpath/` or
/// `@loader_path/` instead, the edit `install_name_tool -change` makes. Like `-change`, this
/// covers every kind of dylib load but not `LC_ID_DYLIB`, which is `macho.install-name`'s.
fn dylib_paths(m: &mut MachO, ctx: &mut Ctx) {
    let pass = PassId::MachoDylibPaths;
    let prefix: &[u8] = match ctx.mode::<DylibPathsMode>() {
        DylibPathsMode::Rpath => b"@rpath/",
        DylibPathsMode::LoaderPath => b"@loader_path/",
    };
    let is_load = |c: &Cmd| MachO::is_dylib_cmd(c.cmd) && c.cmd != LC_ID_DYLIB;
    // An executable without rpaths cannot resolve `@rpath/` (dylibs and bundles can, through
    // the rpaths of whatever loads them); the pass declines unless forced.
    let unresolvable =
        prefix == b"@rpath/" && m.filetype == MH_EXECUTE && m.find(LC_RPATH).is_none();
    for i in 0..m.cmds.len() {
        if !is_load(&m.cmds[i]) {
            continue;
        }
        let old = m.lc_str(i);
        if !in_home_dir(&old) {
            continue;
        }
        // Two dependencies with the same file name from different directories would both
        // become the same load.
        let new = [prefix, relative_name(&old)].concat();
        let clash = (0..m.cmds.len()).any(|j| j != i && is_load(&m.cmds[j]) && m.lc_str(j) == new);
        if unresolvable && ctx.on(pass) {
            let why = format!(
                "dependency {}: the executable has no LC_RPATH to resolve {}",
                String::from_utf8_lossy(&old),
                String::from_utf8_lossy(&new)
            );
            if !ctx.check(
                pass,
                Some(&why),
                " (use mode loader-path, or force the pass)",
            ) {
                continue;
            }
        }
        if clash && ctx.on(pass) {
            ctx.skip(
                pass,
                format!(
                    "dependency {}: {} is already loaded",
                    String::from_utf8_lossy(&old),
                    String::from_utf8_lossy(&new)
                ),
            );
            continue;
        }
        rename(m, ctx, pass, i, &old, prefix, "dependency");
    }
}

/// Renames dylib command `i` from `old` to `prefix` + its name relative to a search
/// directory, or reports it as kept when `pass` is off.
fn rename(
    m: &mut MachO,
    ctx: &mut Ctx,
    pass: PassId,
    i: usize,
    old: &[u8],
    prefix: &[u8],
    what: &str,
) {
    let old_s = String::from_utf8_lossy(old).into_owned();
    if !ctx.on(pass) {
        ctx.kept(pass, format!("{what} {old_s}"), None);
        return;
    }
    let new = [prefix, relative_name(old)].concat();
    let new_s = String::from_utf8_lossy(&new).into_owned();
    if set_dylib_name(m, i, &new) {
        ctx.change(pass, format!("{what} {old_s} -> {new_s}"), old.len());
    } else {
        ctx.skip(
            pass,
            format!("{what} {old_s}: {new_s} is longer than the load command"),
        );
    }
}

/// The part of a library path that stays below a search directory: from the innermost
/// `<Name>.framework/` on (`Foo.framework/Versions/A/Foo`), else the file name.
fn relative_name(path: &[u8]) -> &[u8] {
    const FW: &[u8] = b".framework/";
    let start = match path.windows(FW.len()).rposition(|w| w == FW) {
        Some(at) => path[..at]
            .iter()
            .rposition(|&b| b == b'/')
            .map_or(0, |s| s + 1),
        None => path.iter().rposition(|&b| b == b'/').map_or(0, |s| s + 1),
    };
    &path[start..]
}

/// Replaces the name of dylib command `i`, laid out the way install_name_tool lays it out: the
/// name right after the 24-byte `dylib_command`, zero-padded to 4 (32-bit) or 8 (64-bit)
/// bytes. Timestamp and versions are kept. Returns false, changing nothing, if the command
/// would grow: load commands are only ever rewritten in their own space.
fn set_dylib_name(m: &mut MachO, i: usize, name: &[u8]) -> bool {
    const DYLIB_COMMAND: usize = 24;
    let size = DYLIB_COMMAND + (name.len() + 1).next_multiple_of(m.w());
    if size > m.cmds[i].data.len() {
        return false;
    }
    let d = &mut m.cmds[i].data;
    d.truncate(size);
    d[DYLIB_COMMAND..].fill(0);
    d[DYLIB_COMMAND..DYLIB_COMMAND + name.len()].copy_from_slice(name);
    m.set32(i, 4, size as u32);
    m.set32(i, 8, DYLIB_COMMAND as u32);
    true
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
        // The first byte of section data, or of a segment without sections (whose contents
        // are unknown), as install_name_tool bounds the room for load commands.
        let sections = segs
            .iter()
            .flat_map(|s| s.sections.iter())
            .filter(|s| !s.data.is_empty())
            .map(|s| s.data.start as u64);
        let bare = segs
            .iter()
            .filter(|s| s.sections.is_empty() && s.filesize != 0)
            .map(|s| s.fileoff);
        let first = sections
            .chain(bare)
            .min()
            .map_or(old_end, |f| usize::try_from(f).unwrap_or(usize::MAX))
            .min(p.len());
        if first > old_end {
            let n = p.zero(old_end..first)?;
            ctx.change(PassId::MachoHeaderPadding, "header padding zeroed", n);
        }
    }
    Ok(())
}
