//! The embedded code signature (a big-endian SuperBlob): its removal (`macho.code-signature`),
//! the ad-hoc page-hash refresh (`macho.adhoc-signature`) and the warnings when it goes stale.

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};

use super::parse::{LC_CODE_SIGNATURE, MachO};
use crate::bytes::{Endian, align_up};
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::{Error, Result, malformed};
use crate::pass::PassId;
use crate::patcher::Patcher;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_ALTERNATE_FIRST: u32 = 0x1000;
const CSSLOT_ALTERNATE_LAST: u32 = 0x1004;
const CSSLOT_SIGNATURESLOT: u32 = 0x10000;
const CS_ADHOC: u32 = 0x2;

const BE: Endian = Endian::Big;

pub struct Signature {
    pub off: usize,
    /// Absolute offsets of the code directories.
    pub cds: Vec<usize>,
    /// Ad-hoc: every code directory has CS_ADHOC and there is no CMS signature with content.
    pub adhoc: bool,
    pub identifier: Vec<u8>,
}

pub fn parse(d: &[u8], off: usize, size: usize) -> Option<Signature> {
    if BE.u32(d, off).ok()? != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let count = BE.u32(d, off + 8).ok()? as usize;
    let mut cds = Vec::new();
    let mut cms = false;
    for k in 0..count.min(64) {
        let ty = BE.u32(d, off + 12 + 8 * k).ok()?;
        let at = off + BE.u32(d, off + 16 + 8 * k).ok()? as usize;
        if at + 8 > off + size {
            return None;
        }
        if ty == CSSLOT_CODEDIRECTORY
            || (CSSLOT_ALTERNATE_FIRST..=CSSLOT_ALTERNATE_LAST).contains(&ty)
        {
            if BE.u32(d, at).ok()? == CSMAGIC_CODEDIRECTORY {
                cds.push(at);
            }
        } else if ty == CSSLOT_SIGNATURESLOT && BE.u32(d, at + 4).ok()? > 8 {
            cms = true;
        }
    }
    let adhoc = !cds.is_empty()
        && !cms
        && cds
            .iter()
            .all(|&cd| BE.u32(d, cd + 12).is_ok_and(|f| f & CS_ADHOC != 0));
    let identifier = cds
        .first()
        .and_then(|&cd| {
            let id = cd + BE.u32(d, cd + 20).ok()? as usize;
            crate::bytes::cstr(d, id, d.len()).map(<[u8]>::to_vec)
        })
        .unwrap_or_default();
    Some(Signature {
        off,
        cds,
        adhoc,
        identifier,
    })
}

fn digest(ty: u8, data: &[u8]) -> Option<Vec<u8>> {
    Some(match ty {
        1 => Sha1::digest(data).to_vec(),
        2 | 3 => Sha256::digest(data).to_vec(),
        4 => Sha384::digest(data).to_vec(),
        _ => return None,
    })
}

/// Why an ad-hoc signature could not be refreshed.
#[derive(Debug, thiserror::Error)]
pub enum RehashError {
    #[error("scatter vectors are not supported")]
    Scatter,
    #[error("the signed range overlaps the signature")]
    Overlap,
    #[error("code slot count does not match the code limit")]
    SlotCount,
    #[error("unknown hash type {0}")]
    HashType(u8),
    #[error("hash size larger than the digest")]
    HashSize,
    #[error(transparent)]
    Read(#[from] Error),
}

/// Recomputes the code-slot hashes of every code directory. Returns the number of changed bytes,
/// or why a directory has a shape this does not handle.
pub fn rehash(p: &mut Patcher, sig: &Signature) -> std::result::Result<usize, RehashError> {
    let mut changed = 0;
    for &cd in &sig.cds {
        let r = |o: usize| BE.u32(p.bytes(), cd + o);
        let version = r(8)?;
        let hash_offset = r(16)? as usize;
        let n_slots = r(28)? as usize;
        let mut limit = r(32)? as u64;
        let hdr = p.get(cd + 36, 4)?.to_vec();
        let (hash_size, hash_type, page_shift) = (hdr[0] as usize, hdr[1], hdr[3]);
        if version >= 0x20100 && r(44)? != 0 {
            return Err(RehashError::Scatter);
        }
        if version >= 0x20300 {
            let l64 = BE.u64(p.bytes(), cd + 56)?;
            if l64 != 0 {
                limit = l64;
            }
        }
        let limit = limit as usize;
        if limit > sig.off {
            return Err(RehashError::Overlap);
        }
        let page = if page_shift == 0 {
            limit.max(1)
        } else {
            1usize << page_shift.min(30)
        };
        if n_slots != limit.div_ceil(page) {
            return Err(RehashError::SlotCount);
        }
        for i in 0..n_slots {
            let start = i * page;
            let end = (start + page).min(limit);
            let h = digest(hash_type, &p.bytes()[start..end])
                .ok_or(RehashError::HashType(hash_type))?;
            if h.len() < hash_size {
                return Err(RehashError::HashSize);
            }
            changed += p.overwrite(cd + hash_offset + i * hash_size, &h[..hash_size])?;
        }
    }
    Ok(changed)
}

/// `macho.code-signature`, on the parsed commands. Returns where to cut the file when the
/// signature is the last thing in it; otherwise its bytes are zeroed in place.
pub(super) fn remove(
    m: &mut MachO,
    p: &mut Patcher,
    ctx: &mut Ctx,
    env: Env,
) -> Result<Option<usize>> {
    let mut truncate_at = None;
    let mut remove_sig = ctx.on(PassId::MachoCodeSignature);
    let required = match env.apple_device() {
        Some(device) => Some(format!(
            "{} runs only code signed with an Apple-issued certificate",
            device.marketing_name()
        )),
        None => m
            .needs_signature()
            .then(|| "arm64 code must be signed to run".to_string()),
    };
    if let (true, Some(why)) = (remove_sig, &required) {
        if m.find(LC_CODE_SIGNATURE).is_some() {
            remove_sig = ctx.check(
                PassId::MachoCodeSignature,
                Some(why),
                "; force the pass and re-sign afterwards",
            );
        }
    }
    if let (true, Some(i)) = (remove_sig, m.find(LC_CODE_SIGNATURE)) {
        let sig = m.linkedit_data(i);
        let o = sig.start;
        let others_end = m
            .linkedit_ranges()
            .into_iter()
            .filter(|(_, r)| r.start != o)
            .map(|(_, r)| r.end)
            .max()
            .unwrap_or(0);
        let size = m.cmds.remove(i).data.len();
        if sig.end + 16 >= p.len() && others_end <= o {
            truncate_at = Some(o);
            // From the commands as they are now: earlier passes may have removed some, so an
            // index parsed from the input could name another command.
            if let Some(le) = m.linkedit() {
                let Some(filesize) = (o as u64).checked_sub(le.fileoff) else {
                    return Err(malformed("Mach-O", "code signature lies before __LINKEDIT"));
                };
                let (fs, vs) = m.seg_size_fields();
                m.set_word(le.cmd, fs, filesize);
                m.set_word(le.cmd, vs, align_up(filesize, m.page_size()));
            }
        } else {
            p.zero(sig.clone())?;
        }
        ctx.change(
            PassId::MachoCodeSignature,
            "removed the code signature",
            sig.len() + size,
        );
        // Forced past the check: the file does not run as it is.
        if let Some(why) = &required {
            ctx.warn(format!(
                "the stripped file has no code signature, and {why}; {}",
                resign(env)
            ));
        }
    }
    Ok(truncate_at)
}

/// For a signature still in the output: refreshes an ad-hoc one when any pass changed the image,
/// or warns that it is stale, and reports the signing identifier as residue.
pub(super) fn after_edits(
    p: &mut Patcher,
    ctx: &mut Ctx,
    s: &Signature,
    env: Env,
    needs_signature: bool,
) {
    // The signature never moves, so the parsed code directory offsets are still valid.
    let resign = resign(env);
    if ctx.changed() {
        if s.adhoc && ctx.on(PassId::MachoAdhocSignature) {
            match rehash(p, s) {
                Ok(n) => ctx.change(
                    PassId::MachoAdhocSignature,
                    "ad-hoc signature page hashes refreshed",
                    n,
                ),
                Err(e) => ctx.warn(format!(
                    "the ad-hoc code signature could not be refreshed ({e}); {resign}"
                )),
            }
        } else if s.adhoc && env.apple_device().is_some() {
            ctx.warn(format!(
                "the ad-hoc code signature does not match the stripped file; {resign}"
            ));
        } else if s.adhoc {
            ctx.warn(format!(
                "the ad-hoc code signature does not match the stripped file; {resign} (arm64 will not run it otherwise)"
            ));
        } else if let Some(device) = env.apple_device() {
            ctx.warn(format!(
                "the code signature does not match the stripped file; {} will not run it until it is re-signed with an Apple-issued certificate",
                device.marketing_name()
            ));
        } else if needs_signature {
            ctx.warn(
                "the code signature does not match the stripped file, and macOS will not run arm64 code until it is re-signed (`codesign -s <identity> -f`); all-strip cannot refresh a signature made with a certificate",
            );
        } else {
            ctx.warn(
                "the code signature does not match the stripped file; macOS may kill the program when an invalid page loads (it does for signatures that ask for it, such as the hardened runtime), so re-sign the binary before running or distributing it",
            );
        }
    }
    if !s.identifier.is_empty() {
        let what = format!(
            "code signature identifier \"{}\"",
            String::from_utf8_lossy(&s.identifier)
        );
        // Where the file needs its signature, removing it is no hint.
        if needs_signature || env.apple_device().is_some() {
            ctx.residue(what, "part of the signature, which this file needs to run");
        } else {
            ctx.kept(PassId::MachoCodeSignature, what, None);
        }
    }
}

/// How to re-sign a file for `env`. A device runs no ad-hoc signature, so `codesign -s -` is
/// no help there.
fn resign(env: Env) -> String {
    match env.apple_device() {
        Some(device) => format!(
            "re-sign with an Apple-issued certificate ({} runs nothing else)",
            device.marketing_name()
        ),
        None => "re-sign with `codesign -s - -f`".to_string(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::parse::{LC_CODE_SIGNATURE, MachO};

    /// Rehashing an untouched, linker-signed file must reproduce the linker's own hashes.
    #[test]
    fn rehash_reproduces_linker_signatures() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/bin/macho/"
        );
        for f in [
            "hello-aarch64",
            "exc-aarch64",
            "libfix-aarch64.dylib",
            "gohello-arm64",
        ] {
            let d = std::fs::read(format!("{dir}{f}")).unwrap();
            let m = MachO::parse(&d).unwrap();
            let r = m.linkedit_data(m.find(LC_CODE_SIGNATURE).unwrap());
            let sig = parse(&d, r.start, r.len()).unwrap();
            assert!(sig.adhoc, "{f}: not ad-hoc");
            let mut p = Patcher::new(d.clone(), Endian::Little);
            assert_eq!(
                rehash(&mut p, &sig).unwrap(),
                0,
                "{f}: hashes differ from the linker's"
            );
            let flipped = p.bytes()[0x1000] ^ 0xff;
            p.write(0x1000, &[flipped]).unwrap();
            assert!(rehash(&mut p, &sig).unwrap() > 0, "{f}: edit not detected");
        }
    }
}
