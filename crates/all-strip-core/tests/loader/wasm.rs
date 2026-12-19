//! What a WebAssembly runtime reads: every section but the custom ones, which it skips (apart
//! from `dylink.0`, which the loader of a shared module reads). Each section's contents are an
//! image piece at an address of its own, numbered among the sections a runtime reads, so that a
//! custom section going does not move anything; the custom sections present are facts.

use super::View;

/// An unsigned LEB128 number at the start of `d`, and its length.
fn leb(d: &[u8]) -> Option<(usize, usize)> {
    let mut v = 0usize;
    for (i, &b) in d.iter().take(5).enumerate() {
        v |= usize::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

pub fn view(d: &[u8]) -> Option<View<'_>> {
    if d.get(..8)? != b"\0asm\x01\0\0\0" {
        return None;
    }
    let mut v = View::default();
    let (mut at, mut n) = (8usize, 0u64);
    while at < d.len() {
        let id = d[at];
        let (size, len) = leb(d.get(at + 1..)?)?;
        let body = d.get(at + 1 + len..at + 1 + len + size)?;
        at += 1 + len + size;
        if id == 0 {
            let (name_len, l) = leb(body)?;
            let name = String::from_utf8_lossy(body.get(l..l + name_len)?);
            if name != "dylink.0" && name != "dylink" {
                v.fact(format!("custom {name}"), body.len());
                continue;
            }
        }
        v.fact(format!("section #{n}"), id);
        v.image.push((n << 32, body));
        n += 1;
    }
    Some(v.finish())
}
