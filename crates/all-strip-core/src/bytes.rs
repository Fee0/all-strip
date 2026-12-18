//! Endian-aware byte access and small byte-search helpers.

use std::ops::Range;

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endian {
    Little,
    Big,
}

pub(crate) fn oob(off: usize, len: usize, total: usize) -> Error {
    Error::OutOfBounds { off, len, total }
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

/// The part of `[off, off + len)` that a file of `total` bytes holds: both ends clamped to the
/// file, never overflowing. Header values of malformed files can point anywhere; an empty range
/// means the file holds none of it.
pub(crate) fn span(off: u64, len: u64, total: usize) -> Range<usize> {
    let total = total as u64;
    let start = off.min(total);
    let end = off.saturating_add(len).min(total);
    start as usize..end as usize
}

/// `ranges` without the bytes of `holes`.
pub(crate) fn subtract(ranges: &[Range<usize>], holes: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut holes = holes.to_vec();
    holes.sort_by_key(|h| h.start);
    let mut out = Vec::new();
    for r in ranges {
        let mut at = r.start;
        for h in &holes {
            if h.end <= at || h.start >= r.end {
                continue;
            }
            if h.start > at {
                out.push(at..h.start);
            }
            at = at.max(h.end);
        }
        if at < r.end {
            out.push(at..r.end);
        }
    }
    out
}

pub(crate) fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

/// Offsets of the non-overlapping occurrences of `needle` in `hay`, lazily, so a caller looking
/// for the first match stops there.
pub(crate) fn find_iter<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    // memmem matches an empty needle at every offset; treat it as matching nowhere.
    let hay = if needle.is_empty() { &hay[..0] } else { hay };
    memchr::memmem::find_iter(hay, needle).filter(move |_| !needle.is_empty())
}
/// All non-overlapping occurrences of `needle` in `hay`.
pub(crate) fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    find_iter(hay, needle).collect()
}

/// Whether `needle` occurs in `hay`; stops at the first match.
pub(crate) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    find_iter(hay, needle).next().is_some()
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
    fn find_all_non_overlapping() {
        assert_eq!(find_all(b"abcabcab", b"abc"), vec![0, 3]);
        assert_eq!(find_all(b"aaaa", b"aa"), vec![0, 2]);
        assert!(find_all(b"ab", b"abc").is_empty());
        assert!(find_all(b"ab", b"").is_empty());
        assert!(contains(b"xxabc", b"abc") && !contains(b"xxab", b"abc"));
    }

    #[test]
    fn span_stays_inside_the_file() {
        assert_eq!(span(2, 3, 10), 2..5);
        assert_eq!(span(8, 3, 10), 8..10);
        assert_eq!(span(12, 3, 10), 10..10);
        assert_eq!(span(4, u64::MAX, 10), 4..10);
        assert_eq!(span(u64::MAX, u64::MAX, 10), 10..10);
        assert_eq!(span(3, 0, 10), 3..3);
    }

    #[test]
    fn big_endian_words() {
        let d = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2];
        assert_eq!(Endian::Big.u32(&d, 0).unwrap(), 1);
        assert_eq!(Endian::Big.u64(&d, 4).unwrap(), 2);
        assert_eq!(Endian::Little.word(&d, 0, false).unwrap(), 0x0100_0000);
    }
}
