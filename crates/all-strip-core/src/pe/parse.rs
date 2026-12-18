//! Minimal PE/COFF model with exact byte offsets.

use std::iter::StepBy;
use std::ops::Range;

use crate::bytes::{Endian, slice, span};
use crate::error::{Result, malformed};

const F: &str = "PE";
const LE: Endian = Endian::Little;

/// Field offsets in the COFF file header.
pub mod coff_hdr {
    pub const NUMBER_OF_SECTIONS: usize = 2;
    pub const TIME_DATE_STAMP: usize = 4;
    pub const POINTER_TO_SYMBOL_TABLE: usize = 8;
    pub const NUMBER_OF_SYMBOLS: usize = 12;
    pub const SIZE_OF_OPTIONAL_HEADER: usize = 16;
    pub const CHARACTERISTICS: usize = 18;
    /// Size of the header; the optional header follows.
    pub const SIZE: usize = 20;
}

/// Field offsets in the optional header (PE32 and PE32+ differ only where noted).
pub mod opt_hdr {
    pub const MAGIC: usize = 0;
    pub const LINKER_VERSION: usize = 2;
    pub const IMAGE_BASE_PE32PLUS: usize = 24;
    pub const IMAGE_BASE_PE32: usize = 28;
    pub const SECTION_ALIGNMENT: usize = 32;
    pub const FILE_ALIGNMENT: usize = 36;
    pub const IMAGE_VERSION: usize = 44;
    pub const SIZE_OF_IMAGE: usize = 56;
    pub const SIZE_OF_HEADERS: usize = 60;
    pub const CHECKSUM: usize = 64;
    pub const SUBSYSTEM: usize = 68;
    pub const DLL_CHARACTERISTICS: usize = 70;
    pub const NUMBER_OF_RVA_AND_SIZES_PE32: usize = 92;
    pub const NUMBER_OF_RVA_AND_SIZES_PE32PLUS: usize = 108;
}

/// COFF characteristics.
pub const FILE_RELOCS_STRIPPED: u16 = 0x0001;
pub const FILE_DLL: u16 = 0x2000;
/// Optional-header DLL characteristics.
pub const DLL_DYNAMIC_BASE: u16 = 0x0040;
pub const DLL_FORCE_INTEGRITY: u16 = 0x0080;

pub const DIR_EXPORT: usize = 0;
pub const DIR_RESOURCE: usize = 2;
pub const DIR_SECURITY: usize = 4;
pub const DIR_DEBUG: usize = 6;
/// Size of an IMAGE_DEBUG_DIRECTORY entry.
pub const DEBUG_ENTRY_SIZE: usize = 28;
pub const DIR_LOAD_CONFIG: usize = 10;
pub const DIR_BOUND_IMPORT: usize = 11;
pub const DIR_DELAY_IMPORT: usize = 13;
pub const DIR_CLR: usize = 14;

pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Clone, Debug)]
pub struct Section {
    /// Offset of the 40-byte section header.
    pub hdr_at: usize,
    /// Name with long names (`/123`) resolved through the COFF string table.
    pub name: Vec<u8>,
    pub vsize: u32,
    pub va: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub chars: u32,
    /// Where the loader reads the raw data from (see [`load_ptr`]).
    pub load_ptr: u32,
    /// The part of the raw data that the file holds, as the header declares it; `0..0` without
    /// raw data. What removes or zeroes a section's data uses this range.
    pub raw: Range<usize>,
}

/// Where Windows reads a section's raw data from: PointerToRawData rounded down to a multiple of
/// 0x200, whatever the FileAlignment (observed with 0x200, 0x400 and 0x1000). Below 0x200 (low
/// alignment, where the file layout matches the memory layout) it is taken as it is.
pub fn load_ptr(raw_ptr: u32, file_alignment: u32) -> u32 {
    if file_alignment >= 0x200 {
        raw_ptr & !0x1ff
    } else {
        raw_ptr
    }
}

impl Section {
    pub fn raw_end(&self) -> usize {
        self.raw.end
    }
    /// The file bytes the loader maps for the first `size` bytes of the declared raw data
    /// (`raw_size` for all of it), as far as the file holds them: they start at the section's
    /// `load_ptr`, before PointerToRawData when that is not a multiple of 0x200. (Windows also
    /// maps up to the declared end rounded up to the FileAlignment; that slack is not counted.)
    pub fn mapped(&self, size: u32, file_len: usize) -> Range<usize> {
        if self.raw_size == 0 {
            return 0..0;
        }
        let lead = u64::from(self.raw_ptr - self.load_ptr);
        span(self.load_ptr.into(), lead + u64::from(size), file_len)
    }
    /// The declared raw size, capped at the virtual size (taken as at least 1).
    pub fn data_size(&self) -> u32 {
        self.raw_size.min(self.vsize.max(1))
    }
    pub fn mem_end(&self) -> u32 {
        self.va.saturating_add(self.vsize.max(self.raw_size))
    }
}

pub struct Pe {
    pub lfanew: usize,
    /// Offset of the COFF file header.
    pub coff: usize,
    /// Offset of the optional header.
    pub opt: usize,
    pub plus: bool,
    pub machine: u16,
    pub characteristics: u16,
    pub sections: Vec<Section>,
    pub symtab_ptr: u32,
    pub nsyms: u32,
    pub dirs_at: usize,
    pub ndirs: usize,
    pub size_of_headers: u32,
    pub section_alignment: u32,
    pub checksum: u32,
}

impl Pe {
    pub fn parse(d: &[u8]) -> Result<Pe> {
        let lfanew = LE.u32(d, 0x3c)? as usize;
        if slice(d, lfanew, 4)? != b"PE\0\0" {
            return Err(malformed(F, "missing PE signature"));
        }
        let coff = lfanew + 4;
        let machine = LE.u16(d, coff)?;
        let nsections = LE.u16(d, coff + coff_hdr::NUMBER_OF_SECTIONS)? as usize;
        let symtab_ptr = LE.u32(d, coff + coff_hdr::POINTER_TO_SYMBOL_TABLE)?;
        let nsyms = LE.u32(d, coff + coff_hdr::NUMBER_OF_SYMBOLS)?;
        let opt_size = LE.u16(d, coff + coff_hdr::SIZE_OF_OPTIONAL_HEADER)? as usize;
        let characteristics = LE.u16(d, coff + coff_hdr::CHARACTERISTICS)?;
        let opt = coff + coff_hdr::SIZE;
        let plus = match LE.u16(d, opt + opt_hdr::MAGIC)? {
            0x10b => false,
            0x20b => true,
            m => {
                return Err(malformed(
                    F,
                    format!("unknown optional header magic {m:#x}"),
                ));
            }
        };
        let (ndirs_at, dirs_at) = if plus {
            (
                opt + opt_hdr::NUMBER_OF_RVA_AND_SIZES_PE32PLUS,
                opt + opt_hdr::NUMBER_OF_RVA_AND_SIZES_PE32PLUS + 4,
            )
        } else {
            (
                opt + opt_hdr::NUMBER_OF_RVA_AND_SIZES_PE32,
                opt + opt_hdr::NUMBER_OF_RVA_AND_SIZES_PE32 + 4,
            )
        };
        let ndirs = (LE.u32(d, ndirs_at)? as usize).min(16);
        if dirs_at + ndirs * 8 > opt + opt_size {
            return Err(malformed(F, "data directories exceed the optional header"));
        }
        let table = opt + opt_size;
        slice(d, table, nsections * 40)
            .map_err(|_| malformed(F, "section table past end of file"))?;
        let strtab = symtab_ptr as usize + nsyms as usize * 18;
        let file_alignment = LE.u32(d, opt + opt_hdr::FILE_ALIGNMENT)?;
        let mut sections = Vec::with_capacity(nsections);
        for i in 0..nsections {
            let at = table + i * 40;
            let raw = &d[at..at + 8];
            let short: Vec<u8> = raw.iter().copied().take_while(|&b| b != 0).collect();
            let name = if short.first() == Some(&b'/') && symtab_ptr != 0 {
                std::str::from_utf8(&short[1..])
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .and_then(|o| crate::bytes::cstr(d, strtab + o, d.len()))
                    .map(<[u8]>::to_vec)
                    .unwrap_or(short)
            } else {
                short
            };
            let (raw_size, raw_ptr) = (LE.u32(d, at + 16)?, LE.u32(d, at + 20)?);
            sections.push(Section {
                hdr_at: at,
                name,
                vsize: LE.u32(d, at + 8)?,
                va: LE.u32(d, at + 12)?,
                raw_size,
                raw_ptr,
                chars: LE.u32(d, at + 36)?,
                load_ptr: load_ptr(raw_ptr, file_alignment),
                raw: if raw_size == 0 {
                    0..0
                } else {
                    span(raw_ptr.into(), raw_size.into(), d.len())
                },
            });
        }
        Ok(Pe {
            lfanew,
            coff,
            opt,
            plus,
            machine,
            characteristics,
            sections,
            symtab_ptr,
            nsyms,
            dirs_at,
            ndirs,
            size_of_headers: LE.u32(d, opt + opt_hdr::SIZE_OF_HEADERS)?,
            section_alignment: LE.u32(d, opt + opt_hdr::SECTION_ALIGNMENT)?,
            checksum: LE.u32(d, opt + opt_hdr::CHECKSUM)?,
        })
    }

    /// Offset and width of the image base field.
    pub fn image_base_at(&self) -> (usize, usize) {
        if self.plus {
            (self.opt + opt_hdr::IMAGE_BASE_PE32PLUS, 8)
        } else {
            (self.opt + opt_hdr::IMAGE_BASE_PE32, 4)
        }
    }

    /// Offset of a COFF file header field (see [`coff_hdr`]).
    pub fn coff_field(&self, off: usize) -> usize {
        self.coff + off
    }

    /// Offset of an optional header field (see [`opt_hdr`]).
    pub fn opt_field(&self, off: usize) -> usize {
        self.opt + off
    }

    pub fn checksum_at(&self) -> usize {
        self.opt + opt_hdr::CHECKSUM
    }

    /// (offset of the directory entry, rva, size) of a data directory, if present and non-empty.
    pub fn dir(&self, d: &[u8], i: usize) -> Option<(usize, u32, u32)> {
        if i >= self.ndirs {
            return None;
        }
        let at = self.dirs_at + i * 8;
        let rva = LE.u32(d, at).ok()?;
        let size = LE.u32(d, at + 4).ok()?;
        if rva == 0 && size == 0 {
            None
        } else {
            Some((at, rva, size))
        }
    }

    /// The file range of a data directory that holds an address (any but the certificate
    /// table), when the file backs all of it (see [`Pe::rva_to_off`]).
    pub fn dir_data(&self, d: &[u8], i: usize) -> Option<Range<usize>> {
        let (_, rva, size) = self.dir(d, i)?;
        let off = self.rva_to_off(rva, size)?;
        Some(off..off + size as usize)
    }

    /// (rva, size) of every present data directory but the certificate table, whose entry
    /// holds a file offset, not an address.
    pub fn rva_dirs(&self, d: &[u8]) -> impl Iterator<Item = (u32, u32)> {
        (0..self.ndirs)
            .filter(|&i| i != DIR_SECURITY)
            .filter_map(move |i| self.dir(d, i))
            .map(|(_, rva, size)| (rva, size))
    }

    /// The certificate table: (offset of the directory entry, the part of the table the file
    /// holds). Its directory entry holds a file offset, not an RVA.
    pub fn cert(&self, d: &[u8]) -> Option<(usize, Range<usize>)> {
        self.dir(d, DIR_SECURITY)
            .map(|(at, off, size)| (at, span(off.into(), size.into(), d.len())))
    }

    /// The COFF symbol table and the string table after it, as far as the file holds them.
    pub fn symtab(&self, d: &[u8]) -> Option<Range<usize>> {
        (self.symtab_ptr != 0).then(|| {
            // The string table starts with its own size.
            let syms = u64::from(self.nsyms) * 18;
            let strsize = LE
                .u32(d, (u64::from(self.symtab_ptr) + syms) as usize)
                .unwrap_or(0);
            span(
                self.symtab_ptr.into(),
                syms + u64::from(strsize.max(4)),
                d.len(),
            )
        })
    }

    /// File offset of an RVA, if `len` bytes from it are backed by file data, as the loader maps
    /// it: a section from its [`Section::load_ptr`]. Only the declared raw size counts as backed
    /// (the loader maps a little more), so this errs towards no answer.
    pub fn rva_to_off(&self, rva: u32, len: u32) -> Option<usize> {
        if rva < self.size_of_headers && rva.checked_add(len)? <= self.size_of_headers {
            return Some(rva as usize);
        }
        self.sections.iter().find_map(|s| {
            let rel = rva.checked_sub(s.va)?;
            if rel.checked_add(len)? <= s.raw_size && rel < s.vsize.max(s.raw_size) {
                Some(s.load_ptr as usize + rel as usize)
            } else {
                None
            }
        })
    }

    /// End of the raw data of all sections (and the headers).
    pub fn image_end(&self) -> usize {
        self.raw_end_of(self.sections.len())
    }

    /// End of the raw data of the first `count` sections (and the headers).
    pub fn raw_end_of(&self, count: usize) -> usize {
        self.sections[..count]
            .iter()
            .map(Section::raw_end)
            .max()
            .unwrap_or(0)
            .max(self.size_of_headers as usize)
    }

    pub fn is_dll(&self) -> bool {
        self.characteristics & FILE_DLL != 0
    }

    pub fn describe(&self) -> String {
        let machine = match self.machine {
            0x14c => "i386".to_string(),
            0x8664 => "x86_64".to_string(),
            0xaa64 => "arm64".to_string(),
            0x1c4 => "arm".to_string(),
            m => format!("machine {m:#x}"),
        };
        let kind = if self.is_dll() { "DLL" } else { "executable" };
        format!(
            "PE{} {machine} {kind}",
            if self.plus { "32+" } else { "32" }
        )
    }
}

/// Offsets of the whole `entry_size`-byte entries of a table (a trailing partial entry is not
/// one).
pub fn entries(table: Range<usize>, entry_size: usize) -> StepBy<Range<usize>> {
    let count = table.len() / entry_size;
    (table.start..table.start + count * entry_size).step_by(entry_size)
}

/// The PE checksum (RFC 1071 fold of 16-bit words plus the file length), computed with the
/// checksum field treated as zero.
pub fn checksum(d: &[u8], field_at: usize) -> u32 {
    // The two words that start inside the field (at it, or after it when it is unaligned), as
    // far as the file holds them.
    let field = field_at.min(d.len()).next_multiple_of(2).min(d.len());
    let after = field.saturating_add(4).min(d.len());
    // A u64 cannot overflow here; folding once at the end gives the same result as folding
    // after every word.
    let mut sum = word_sum(&d[..field]) + word_sum(&d[after..]);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u32).wrapping_add(d.len() as u32)
}

/// The sum of the little-endian 16-bit words of `d`, a last odd byte counting as a word.
fn word_sum(d: &[u8]) -> u64 {
    let words = d.chunks_exact(2);
    let last = words.remainder().first().map_or(0, |&b| u64::from(b));
    words
        .map(|w| u64::from(u16::from_le_bytes([w[0], w[1]])))
        .sum::<u64>()
        + last
}

#[cfg(test)]
mod tests {
    use super::{checksum, entries};

    /// The word-by-word definition `checksum` restructures.
    fn checksum_by_words(d: &[u8], field_at: usize) -> u32 {
        let field = field_at..field_at.saturating_add(4);
        let mut sum: u64 = d
            .chunks(2)
            .enumerate()
            .filter(|(k, _)| !field.contains(&(2 * k)))
            .map(|(_, w)| u64::from(w[0]) | (u64::from(w.get(1).copied().unwrap_or(0)) << 8))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        (sum as u32).wrapping_add(d.len() as u32)
    }

    #[test]
    fn checksum_matches_the_word_by_word_sum() {
        for len in 0..24 {
            let d: Vec<u8> = (0..len).map(|i| (i * 37 + 0xa5) as u8).collect();
            for field_at in (0..len + 6).chain([usize::MAX - 3, usize::MAX]) {
                assert_eq!(
                    checksum(&d, field_at),
                    checksum_by_words(&d, field_at),
                    "len {len}, field at {field_at}"
                );
            }
        }
        let big: Vec<u8> = (0..70_001u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        for field_at in [0, 1, 216, 217, 69_998, 69_999, 70_000] {
            assert_eq!(checksum(&big, field_at), checksum_by_words(&big, field_at));
        }
    }

    #[test]
    fn entries_are_whole() {
        assert_eq!(entries(10..66, 28).collect::<Vec<_>>(), vec![10, 38]);
        assert_eq!(entries(10..65, 28).collect::<Vec<_>>(), vec![10]);
        assert_eq!(entries(10..37, 28).count(), 0);
    }

    #[test]
    fn checksum_ignores_its_field() {
        let mut d = vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9];
        let a = checksum(&d, 2);
        d[2..6].copy_from_slice(&[0xff; 4]);
        assert_eq!(checksum(&d, 2), a);
        // Words 0x0201 + 0x0807 + 0x0009, plus the length 9.
        assert_eq!(a, 0x0201 + 0x0807 + 0x0009 + 9);
    }
}
