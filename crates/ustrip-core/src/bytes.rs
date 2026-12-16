//! Endian-aware byte access and the recording patcher.
//!
//! Every byte a pass changes inside the part of the file that keeps its position goes through
//! [`Patcher`], which records the touched range. The validator later checks that the output
//! differs from the input only inside recorded ranges.

use std::ops::Range;

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endian {
    Little,
    Big,
}

fn oob(off: usize, len: usize, total: usize) -> Error {
    Error::Malformed {
        format: "binary",
        msg: format!("read of {len} bytes at offset {off:#x} is past the end ({total:#x})"),
    }
}

pub(crate) fn slice(data: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    let end = off
        .checked_add(len)
        .ok_or_else(|| oob(off, len, data.len()))?;
    data.get(off..end).ok_or_else(|| oob(off, len, data.len()))
}

impl Endian {
    pub fn u16(self, d: &[u8], off: usize) -> Result<u16> {
        let b: [u8; 2] = slice(d, off, 2)?.try_into().unwrap();
        Ok(match self {
            Endian::Little => u16::from_le_bytes(b),
            Endian::Big => u16::from_be_bytes(b),
        })
    }
    pub fn u32(self, d: &[u8], off: usize) -> Result<u32> {
        let b: [u8; 4] = slice(d, off, 4)?.try_into().unwrap();
        Ok(match self {
            Endian::Little => u32::from_le_bytes(b),
            Endian::Big => u32::from_be_bytes(b),
        })
    }
    pub fn u64(self, d: &[u8], off: usize) -> Result<u64> {
        let b: [u8; 8] = slice(d, off, 8)?.try_into().unwrap();
        Ok(match self {
            Endian::Little => u64::from_le_bytes(b),
            Endian::Big => u64::from_be_bytes(b),
        })
    }
    /// Reads a 4- or 8-byte word depending on `wide`.
    pub fn word(self, d: &[u8], off: usize, wide: bool) -> Result<u64> {
        if wide {
            self.u64(d, off)
        } else {
            self.u32(d, off).map(u64::from)
        }
    }
    pub fn bytes_u16(self, v: u16) -> [u8; 2] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }
    pub fn bytes_u32(self, v: u32) -> [u8; 4] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }
    pub fn bytes_u64(self, v: u64) -> [u8; 8] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }
    /// Appends a 4- or 8-byte word depending on `wide`.
    pub fn push_word(self, out: &mut Vec<u8>, v: u64, wide: bool) {
        if wide {
            out.extend_from_slice(&self.bytes_u64(v));
        } else {
            out.extend_from_slice(&self.bytes_u32(v as u32));
        }
    }
}

/// Owns the output bytes and records every in-place modification.
pub(crate) struct Patcher {
    pub data: Vec<u8>,
    pub endian: Endian,
    allowed: Vec<Range<usize>>,
}

impl Patcher {
    pub fn new(data: Vec<u8>, endian: Endian) -> Self {
        Patcher {
            data,
            endian,
            allowed: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Ranges of the output that passes deliberately modified in place.
    pub fn allowed(&self) -> &[Range<usize>] {
        &self.allowed
    }

    pub fn allow(&mut self, r: Range<usize>) {
        if r.start < r.end {
            self.allowed.push(r);
        }
    }

    pub fn u16(&self, off: usize) -> Result<u16> {
        self.endian.u16(&self.data, off)
    }
    pub fn u32(&self, off: usize) -> Result<u32> {
        self.endian.u32(&self.data, off)
    }
    pub fn u64(&self, off: usize) -> Result<u64> {
        self.endian.u64(&self.data, off)
    }
    pub fn word(&self, off: usize, wide: bool) -> Result<u64> {
        self.endian.word(&self.data, off, wide)
    }
    pub fn get(&self, off: usize, len: usize) -> Result<&[u8]> {
        slice(&self.data, off, len)
    }

    /// Overwrites bytes in place. Returns whether anything actually changed.
    pub fn write(&mut self, off: usize, bytes: &[u8]) -> Result<bool> {
        let total = self.data.len();
        let end = off
            .checked_add(bytes.len())
            .ok_or_else(|| oob(off, bytes.len(), total))?;
        let dst = self
            .data
            .get_mut(off..end)
            .ok_or_else(|| oob(off, bytes.len(), total))?;
        if dst == bytes {
            return Ok(false);
        }
        dst.copy_from_slice(bytes);
        self.allow(off..end);
        Ok(true)
    }

    /// Overwrites bytes in place. Returns how many bytes differ from before.
    pub fn overwrite(&mut self, off: usize, bytes: &[u8]) -> Result<usize> {
        let changed = self
            .get(off, bytes.len())?
            .iter()
            .zip(bytes)
            .filter(|(a, b)| a != b)
            .count();
        if changed > 0 {
            self.write(off, bytes)?;
        }
        Ok(changed)
    }

    pub fn set_u8(&mut self, off: usize, v: u8) -> Result<bool> {
        self.write(off, &[v])
    }
    pub fn set_u16(&mut self, off: usize, v: u16) -> Result<bool> {
        let b = self.endian.bytes_u16(v);
        self.write(off, &b)
    }
    pub fn set_u32(&mut self, off: usize, v: u32) -> Result<bool> {
        let b = self.endian.bytes_u32(v);
        self.write(off, &b)
    }
    pub fn set_u64(&mut self, off: usize, v: u64) -> Result<bool> {
        let b = self.endian.bytes_u64(v);
        self.write(off, &b)
    }
    pub fn set_word(&mut self, off: usize, v: u64, wide: bool) -> Result<bool> {
        if wide {
            self.set_u64(off, v)
        } else {
            self.set_u32(off, v as u32)
        }
    }

    /// Fills a range with a byte. Returns the number of bytes that changed.
    pub fn fill(&mut self, r: Range<usize>, byte: u8) -> Result<usize> {
        let total = self.data.len();
        let len = r.end.saturating_sub(r.start);
        let dst = self
            .data
            .get_mut(r.clone())
            .ok_or_else(|| oob(r.start, len, total))?;
        let changed = dst.iter().filter(|&&b| b != byte).count();
        if changed > 0 {
            dst.fill(byte);
            self.allow(r);
        }
        Ok(changed)
    }

    pub fn zero(&mut self, r: Range<usize>) -> Result<usize> {
        self.fill(r, 0)
    }

    /// Replaces the whole buffer (used when a non-loaded tail is rebuilt). Recorded in-place
    /// ranges stay valid for the prefix that keeps its position.
    pub fn replace(&mut self, data: Vec<u8>) {
        self.data = data;
    }

    /// Merges the recorded ranges of a sub-patcher that worked on `self.data[base..]`.
    pub fn absorb(&mut self, base: usize, sub: &Patcher) {
        for r in &sub.allowed {
            self.allowed.push(r.start + base..r.end + base);
        }
    }
}

pub(crate) fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

/// Finds all occurrences of `needle` in `hay`.
pub(crate) fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        match hay[i..=hay.len() - needle.len()]
            .iter()
            .position(|&b| b == first)
        {
            None => break,
            Some(p) => {
                let at = i + p;
                if &hay[at..at + needle.len()] == needle {
                    out.push(at);
                    i = at + needle.len();
                } else {
                    i = at + 1;
                }
            }
        }
    }
    out
}

/// Reads a NUL-terminated string starting at `off`, bounded by `end`.
pub(crate) fn cstr(data: &[u8], off: usize, end: usize) -> Option<&[u8]> {
    let end = end.min(data.len());
    if off >= end {
        return None;
    }
    let s = &data[off..end];
    let n = s.iter().position(|&b| b == 0)?;
    Some(&s[..n])
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;

    #[test]
    fn patcher_records_only_real_changes() {
        let mut p = Patcher::new(vec![0, 1, 2, 3, 4, 5, 6, 7], Endian::Little);
        assert!(!p.write(0, &[0, 1]).unwrap());
        assert!(p.allowed().is_empty());
        assert!(p.set_u16(2, 0xbeef).unwrap());
        assert_eq!(p.allowed(), &[2..4]);
        assert_eq!(p.u16(2).unwrap(), 0xbeef);
        assert_eq!(p.zero(4..8).unwrap(), 4);
        assert!(p.write(7, &[1, 2]).is_err());
    }

    #[test]
    fn find_all_non_overlapping() {
        assert_eq!(find_all(b"abcabcab", b"abc"), vec![0, 3]);
        assert_eq!(find_all(b"aaaa", b"aa"), vec![0, 2]);
        assert!(find_all(b"ab", b"abc").is_empty());
    }

    #[test]
    fn big_endian_words() {
        let d = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2];
        assert_eq!(Endian::Big.u32(&d, 0).unwrap(), 1);
        assert_eq!(Endian::Big.u64(&d, 4).unwrap(), 2);
        assert_eq!(Endian::Little.word(&d, 0, false).unwrap(), 0x0100_0000);
    }
}
