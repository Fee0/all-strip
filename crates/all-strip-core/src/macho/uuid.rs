//! `macho.uuid`: LC_UUID is replaced, never removed (macOS 15 needs it for local network
//! access).

use std::ops::Range;

use super::parse::{LC_CODE_SIGNATURE, LC_UUID, MachO};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::hash;
use crate::pass::{Mode, PassId, UuidMode};
use crate::patcher::Patcher;

/// The `zero` and `random` modes, on the parsed commands.
pub(super) fn set(m: &mut MachO, ctx: &mut Ctx) {
    let uuid_mode = ctx.mode::<UuidMode>();
    if ctx.on(PassId::MachoUuid) && uuid_mode != UuidMode::Hash {
        if let Some(i) = m.find(LC_UUID) {
            let v = if uuid_mode == UuidMode::Random {
                hash::random_bytes(16)
            } else {
                vec![0; 16]
            };
            // Counted like every in-place edit: a UUID that is already zero is no change.
            let field = &mut m.cmds[i].data[8..24];
            let n = field.iter().zip(&v).filter(|(a, b)| a != b).count();
            field.copy_from_slice(&v);
            ctx.change(
                PassId::MachoUuid,
                format!("LC_UUID set ({})", uuid_mode.name()),
                n,
            );
        }
    }
}

/// The `hash` mode, on the final output.
pub(super) fn replace_with_hash(
    m: &MachO,
    p: &mut Patcher,
    ctx: &mut Ctx,
    sig_range: Option<Range<usize>>,
) -> Result<()> {
    if !(ctx.on(PassId::MachoUuid) && ctx.mode::<UuidMode>() == UuidMode::Hash) {
        return Ok(());
    }
    if let Some(at) = cmd_offset(m, LC_UUID) {
        let field = at + 8..at + 24;
        let d = uuid_digest(m, p.bytes(), sig_range);
        let mut u = d[..16].to_vec();
        u[6] = (u[6] & 0x0f) | 0x40;
        u[8] = (u[8] & 0x3f) | 0x80;
        let n = p.overwrite(field.start, &u)?;
        ctx.change(PassId::MachoUuid, "LC_UUID replaced (content hash)", n);
    }
    Ok(())
}
/// Hash of the image for LC_UUID, independent of everything `codesign` adds or changes: the
/// LC_CODE_SIGNATURE command (and so the command count and size), the __LINKEDIT sizes, the
/// signature and its padding. Re-running all-strip on a binary signed after stripping changes
/// nothing then.
fn uuid_digest(m: &MachO, data: &[u8], sig: Option<Range<usize>>) -> [u8; 32] {
    let mut norm = data[..m.hdr_size.min(data.len())].to_vec();
    if norm.len() >= 24 {
        norm[16..24].fill(0); // ncmds, sizeofcmds
    }
    let linkedit = m
        .segments()
        .into_iter()
        .find(|s| s.name == b"__LINKEDIT")
        .map(|s| s.cmd);
    let (fs, vs) = m.seg_size_fields();
    for (i, c) in m.cmds.iter().enumerate() {
        if c.cmd == LC_CODE_SIGNATURE {
            continue;
        }
        let mut d = c.data.clone();
        if c.cmd == LC_UUID && d.len() >= 24 {
            d[8..24].fill(0);
        }
        if Some(i) == linkedit {
            for f in [fs, vs] {
                if let Some(b) = d.get_mut(f..f + m.w()) {
                    b.fill(0);
                }
            }
        }
        norm.extend_from_slice(&d);
    }
    let body_start = (m.hdr_size + m.sizeofcmds).min(data.len());
    let body_end = sig.map_or(data.len(), |r| r.start.clamp(body_start, data.len()));
    let body = hash::trim_trailing_zeros(&data[body_start..body_end]);
    // A signature command added later takes room from the zero padding after the commands.
    let lead = body.iter().position(|&b| b != 0).unwrap_or(body.len());
    hash::digest_parts_excluding(&[&norm, &body[lead..]], &[])
}
fn cmd_offset(m: &MachO, cmd: u32) -> Option<usize> {
    let mut at = m.hdr_size;
    for c in &m.cmds {
        if c.cmd == cmd {
            return Some(at);
        }
        at += c.data.len();
    }
    None
}
