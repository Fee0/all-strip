//! The recording patcher.
//!
//! Every byte a pass changes inside the part of the file that keeps its position goes through
//! [`Patcher`], which records the touched range. The validator later checks that the output
//! differs from the input only inside recorded ranges.

use std::ops::Range;

use crate::bytes::{Endian, oob, slice};
use crate::error::Result;

/// Owns the output bytes and records every in-place modification.
///
/// The bytes are private: every write goes through a method that records the touched range, and
/// the only way to change the length is [`Patcher::replace_tail`], which keeps a prefix as is.
/// The byte order is fixed when the patcher is made for a parsed file.
pub(crate) struct Patcher {
    data: Vec<u8>,
    endian: Endian,
    allowed: Vec<Range<usize>>,
    /// The input's machine code.
    code: Vec<Range<usize>>,
    /// Data inside `code` that passes may edit.
    data_in_code: Vec<Range<usize>>,
}

impl Patcher {
    pub fn new(data: Vec<u8>, endian: Endian) -> Self {
        Patcher {
            data,
            endian,
            allowed: Vec::new(),
            code: Vec::new(),
            data_in_code: Vec::new(),
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    pub fn endian(&self) -> Endian {
        self.endian
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Ranges of the output that passes deliberately modified in place.
    pub fn allowed(&self) -> &[Range<usize>] {
        &self.allowed
    }

    /// Records the input's machine code, which no pass may edit (see [`Patcher::code_edit`]).
    pub fn protect_code(&mut self, code: Vec<Range<usize>>) {
        self.code = code;
    }

    /// Declares `r`, inside code, as data a pass edits on purpose (Go's build ID at the start
    /// of the text, a relocated pointer).
    pub fn data_in_code(&mut self, r: Range<usize>) {
        self.data_in_code.push(r);
    }

    /// The first byte of machine code that an in-place edit changed, if any. Independent of the
    /// recorded edits: a pass that writes where it should not is caught here.
    pub fn code_edit(&self) -> Option<usize> {
        let mut data = self.data_in_code.clone();
        data.sort_by_key(|r| r.start);
        for c in &self.code {
            for r in &self.allowed {
                let (mut at, end) = (r.start.max(c.start), r.end.min(c.end));
                while at < end {
                    match data.iter().find(|d| d.start <= at && at < d.end) {
                        Some(d) => at = d.end,
                        None => return Some(at),
                    }
                }
            }
        }
        None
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

    /// Keeps the first `keep` bytes and puts `tail` after them (an unloaded tail rebuilt, or the
    /// file cut short when `tail` is empty). Recorded ranges stay valid for the kept prefix.
    pub fn replace_tail(&mut self, keep: usize, tail: &[u8]) {
        self.data.truncate(keep);
        self.data.extend_from_slice(tail);
    }

    /// Copies the bytes of `sub`, which worked on a copy of `self.bytes()[at..]`, back to `at`
    /// with its recorded ranges. `sub` must not have grown.
    pub fn splice(&mut self, at: usize, sub: &Patcher) -> Result<()> {
        let total = self.data.len();
        let dst = at
            .checked_add(sub.len())
            .and_then(|end| self.data.get_mut(at..end))
            .ok_or_else(|| oob(at, sub.len(), total))?;
        dst.copy_from_slice(&sub.data);
        let shift = |rs: &[Range<usize>]| -> Vec<Range<usize>> {
            rs.iter().map(|r| r.start + at..r.end + at).collect()
        };
        self.allowed.extend(shift(&sub.allowed));
        self.code.extend(shift(&sub.code));
        self.data_in_code.extend(shift(&sub.data_in_code));
        Ok(())
    }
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
    fn edits_in_code_are_found_unless_declared_data() {
        let mut p = Patcher::new(vec![1; 16], Endian::Little);
        p.protect_code(vec![4..12]);
        p.zero(0..4).unwrap();
        p.zero(12..16).unwrap();
        assert_eq!(p.code_edit(), None);
        p.data_in_code(6..8);
        p.zero(6..8).unwrap();
        assert_eq!(p.code_edit(), None);
        p.zero(6..10).unwrap();
        assert_eq!(p.code_edit(), Some(8));
    }
}
