//! Minimal PE/COFF model with exact byte offsets.

use crate::bytes::{Endian, slice};
use crate::error::{Result, malformed};

const F: &str = "PE";
const LE: Endian = Endian::Little;

pub const DIR_EXPORT: usize = 0;
pub const DIR_RESOURCE: usize = 2;
pub const DIR_SECURITY: usize = 4;
pub const DIR_DEBUG: usize = 6;
pub const DIR_LOAD_CONFIG: usize = 10;
pub const DIR_DELAY_IMPORT: usize = 13;
pub const DIR_CLR: usize = 14;

pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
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
}

impl Section {
    pub fn raw_end(&self) -> usize {
        if self.raw_size == 0 {
            0
        } else {
            self.raw_ptr as usize + self.raw_size as usize
        }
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
        let nsections = LE.u16(d, coff + 2)? as usize;
        let symtab_ptr = LE.u32(d, coff + 8)?;
        let nsyms = LE.u32(d, coff + 12)?;
        let opt_size = LE.u16(d, coff + 16)? as usize;
        let characteristics = LE.u16(d, coff + 18)?;
        let opt = coff + 20;
        let plus = match LE.u16(d, opt)? {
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
            (opt + 108, opt + 112)
        } else {
            (opt + 92, opt + 96)
        };
        let ndirs = (LE.u32(d, ndirs_at)? as usize).min(16);
        if dirs_at + ndirs * 8 > opt + opt_size {
            return Err(malformed(F, "data directories exceed the optional header"));
        }
        let table = opt + opt_size;
        slice(d, table, nsections * 40)
            .map_err(|_| malformed(F, "section table past end of file"))?;
        let strtab = symtab_ptr as usize + nsyms as usize * 18;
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
            sections.push(Section {
                hdr_at: at,
                name,
                vsize: LE.u32(d, at + 8)?,
                va: LE.u32(d, at + 12)?,
                raw_size: LE.u32(d, at + 16)?,
                raw_ptr: LE.u32(d, at + 20)?,
                chars: LE.u32(d, at + 36)?,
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
            size_of_headers: LE.u32(d, opt + 60)?,
            section_alignment: LE.u32(d, opt + 32)?,
            checksum: LE.u32(d, opt + 64)?,
        })
    }

    pub fn checksum_at(&self) -> usize {
        self.opt + 64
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

    /// File offset of an RVA, if `len` bytes from it are backed by file data.
    pub fn rva_to_off(&self, rva: u32, len: u32) -> Option<usize> {
        if rva < self.size_of_headers && rva.checked_add(len)? <= self.size_of_headers {
            return Some(rva as usize);
        }
        self.sections.iter().find_map(|s| {
            let rel = rva.checked_sub(s.va)?;
            if rel.checked_add(len)? <= s.raw_size && rel < s.vsize.max(s.raw_size) {
                Some(s.raw_ptr as usize + rel as usize)
            } else {
                None
            }
        })
    }

    /// End of the raw data of all sections (and the headers).
    pub fn image_end(&self) -> usize {
        self.sections
            .iter()
            .map(Section::raw_end)
            .max()
            .unwrap_or(0)
            .max(self.size_of_headers as usize)
    }

    pub fn is_dll(&self) -> bool {
        self.characteristics & 0x2000 != 0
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

/// The PE checksum (RFC 1071 fold of 16-bit words plus the file length), computed with the
/// checksum field treated as zero.
pub fn checksum(d: &[u8], field_at: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i < d.len() {
        let lo = u64::from(d[i]);
        let hi = if i + 1 < d.len() {
            u64::from(d[i + 1])
        } else {
            0
        };
        if i < field_at || i >= field_at + 4 {
            sum += lo | (hi << 8);
            sum = (sum & 0xffff) + (sum >> 16);
        }
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32).wrapping_add(d.len() as u32)
}

#[cfg(test)]
mod tests {
    use super::checksum;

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
