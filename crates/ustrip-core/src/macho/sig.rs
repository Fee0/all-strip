//! Embedded code signature (big-endian SuperBlob) inspection and ad-hoc page-hash refresh.

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};

use crate::bytes::{Endian, Patcher};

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

/// Recomputes the code-slot hashes of every code directory. Returns the number of changed bytes,
/// or an error message when a directory has a shape this does not handle.
pub fn rehash(p: &mut Patcher, sig: &Signature) -> Result<usize, String> {
    let mut changed = 0;
    for &cd in &sig.cds {
        let r = |o: usize| BE.u32(p.bytes(), cd + o).map_err(|e| e.to_string());
        let version = r(8)?;
        let hash_offset = r(16)? as usize;
        let n_slots = r(28)? as usize;
        let mut limit = r(32)? as u64;
        let hdr = p.get(cd + 36, 4).map_err(|e| e.to_string())?.to_vec();
        let (hash_size, hash_type, page_shift) = (hdr[0] as usize, hdr[1], hdr[3]);
        if version >= 0x20100 && r(44)? != 0 {
            return Err("scatter vectors are not supported".into());
        }
        if version >= 0x20300 {
            let l64 = BE.u64(p.bytes(), cd + 56).map_err(|e| e.to_string())?;
            if l64 != 0 {
                limit = l64;
            }
        }
        let limit = limit as usize;
        if limit > sig.off {
            return Err("the signed range overlaps the signature".into());
        }
        let page = if page_shift == 0 {
            limit.max(1)
        } else {
            1usize << page_shift.min(30)
        };
        if n_slots != limit.div_ceil(page) {
            return Err("code slot count does not match the code limit".into());
        }
        for i in 0..n_slots {
            let start = i * page;
            let end = (start + page).min(limit);
            let h = digest(hash_type, &p.bytes()[start..end])
                .ok_or(format!("unknown hash type {hash_type}"))?;
            if h.len() < hash_size {
                return Err("hash size larger than the digest".into());
            }
            changed += p
                .overwrite(cd + hash_offset + i * hash_size, &h[..hash_size])
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(changed)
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
            let (o, s) = m.linkedit_data(m.find(LC_CODE_SIGNATURE).unwrap());
            let sig = parse(&d, o, s).unwrap();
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
