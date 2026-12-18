//! Minimal ELF header, program header and section header model with exact byte offsets.

use std::ops::Range;

use crate::bytes::{Endian, cstr, slice, span};
use crate::error::{Result, malformed};

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_GNU_PROPERTY: u32 = 0x6474_e553;
pub const DT_SONAME: u64 = 14;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x0800_0000;

pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_NOTE: u32 = 7;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_REL: u32 = 9;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_GROUP: u32 = 17;
pub const SHT_SYMTAB_SHNDX: u32 = 18;

pub const SHF_WRITE: u64 = 0x1;
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const SHF_INFO_LINK: u64 = 0x40;

pub const SHN_LORESERVE: u32 = 0xff00;
pub const SHN_XINDEX: u32 = 0xffff;

pub const EM_MIPS: u16 = 8;
pub const EM_PPC: u16 = 20;
pub const EM_PPC64: u16 = 21;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

const F: &str = "ELF";

#[derive(Clone, Debug)]
pub struct Phdr {
    /// File offset of this program header entry.
    pub at: usize,
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub align: u64,
    /// The part of the segment's file data that the file holds.
    pub data: Range<usize>,
}

impl Phdr {
    /// Whether the file holds all of the segment's file data.
    pub fn complete(&self) -> bool {
        self.data.len() as u64 == self.filesz
    }
}

#[derive(Clone, Debug)]
pub struct Shdr {
    pub name_off: u32,
    pub name: Vec<u8>,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
    /// The part of the section's contents that the file holds (empty for NOBITS), as parsed.
    pub data: Range<usize>,
}

impl Shdr {
    pub fn alloc(&self) -> bool {
        self.flags & SHF_ALLOC != 0
    }
    /// Whether the file holds `size` bytes of contents (never for a NOBITS section of non-zero
    /// size).
    pub fn complete(&self) -> bool {
        self.data.len() as u64 == self.size
    }
    pub fn to_bytes(&self, e: Endian, wide: bool) -> Vec<u8> {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&e.bytes_u32(self.name_off));
        v.extend_from_slice(&e.bytes_u32(self.sh_type));
        e.push_word(&mut v, self.flags, wide);
        e.push_word(&mut v, self.addr, wide);
        e.push_word(&mut v, self.offset, wide);
        e.push_word(&mut v, self.size, wide);
        v.extend_from_slice(&e.bytes_u32(self.link));
        v.extend_from_slice(&e.bytes_u32(self.info));
        e.push_word(&mut v, self.addralign, wide);
        e.push_word(&mut v, self.entsize, wide);
        v
    }
}

/// Offsets of ELF header fields for the file's class.
pub struct HdrOffsets {
    pub shoff: usize,
    pub shentsize: usize,
    pub shnum: usize,
    pub shstrndx: usize,
}

pub struct Elf {
    pub wide: bool,
    pub endian: Endian,
    pub e_type: u16,
    pub machine: u16,
    pub ehsize: u64,
    pub phoff: u64,
    pub phentsize: u64,
    pub phdrs: Vec<Phdr>,
    pub shoff: u64,
    pub shentsize: u64,
    pub shdrs: Vec<Shdr>,
    pub shstrndx: usize,
    pub file_len: u64,
    pub has_soname: bool,
    pub pie_flag: bool,
}

impl Elf {
    pub fn parse(d: &[u8]) -> Result<Elf> {
        let ident = slice(d, 0, 16)
            .map_err(|_| malformed(F, "file shorter than the ELF identification"))?;
        let wide = match ident[4] {
            1 => false,
            2 => true,
            c => return Err(malformed(F, format!("unknown ELF class {c}"))),
        };
        let e = match ident[5] {
            1 => Endian::Little,
            2 => Endian::Big,
            x => return Err(malformed(F, format!("unknown ELF data encoding {x}"))),
        };
        let (phoff_at, shoff_at, ehsize_at) = if wide { (32, 40, 52) } else { (28, 32, 40) };
        let e_type = e.u16(d, 16)?;
        let machine = e.u16(d, 18)?;
        let phoff = e.word(d, phoff_at, wide)?;
        let shoff = e.word(d, shoff_at, wide)?;
        let ehsize = u64::from(e.u16(d, ehsize_at)?);
        let phentsize = u64::from(e.u16(d, ehsize_at + 2)?);
        let phnum = u64::from(e.u16(d, ehsize_at + 4)?);
        let shentsize = u64::from(e.u16(d, ehsize_at + 6)?);
        let mut shnum = u64::from(e.u16(d, ehsize_at + 8)?);
        let mut shstrndx = u32::from(e.u16(d, ehsize_at + 10)?);

        let want_ph = if wide { 56 } else { 32 };
        let mut phdrs = Vec::new();
        if phnum > 0 {
            if phentsize != want_ph {
                return Err(malformed(F, format!("program header size {phentsize}")));
            }
            for i in 0..phnum {
                let at = (phoff + i * phentsize) as usize;
                slice(d, at, want_ph as usize)
                    .map_err(|_| malformed(F, "program headers past end of file"))?;
                let mut ph = if wide {
                    Phdr {
                        at,
                        p_type: e.u32(d, at)?,
                        flags: e.u32(d, at + 4)?,
                        offset: e.u64(d, at + 8)?,
                        vaddr: e.u64(d, at + 16)?,
                        filesz: e.u64(d, at + 32)?,
                        align: e.u64(d, at + 48)?,
                        data: 0..0,
                    }
                } else {
                    Phdr {
                        at,
                        p_type: e.u32(d, at)?,
                        offset: e.u32(d, at + 4)?.into(),
                        vaddr: e.u32(d, at + 8)?.into(),
                        filesz: e.u32(d, at + 16)?.into(),
                        flags: e.u32(d, at + 24)?,
                        align: e.u32(d, at + 28)?.into(),
                        data: 0..0,
                    }
                };
                ph.data = span(ph.offset, ph.filesz, d.len());
                phdrs.push(ph);
            }
        }

        // DT_SONAME and DF_1_PIE tell PIE executables from libraries (some libraries, such as
        // glibc's libc.so.6, have a PT_INTERP too so they can be run).
        let (mut has_soname, mut pie_flag) = (false, false);
        if let Some(dynamic) = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) {
            let ent = if wide { 16 } else { 8 };
            let Range { start, end } = dynamic.data;
            let mut at = start;
            while at + ent <= end {
                let (tag, val) = (e.word(d, at, wide)?, e.word(d, at + ent / 2, wide)?);
                match tag {
                    0 => break,
                    DT_SONAME => has_soname = true,
                    DT_FLAGS_1 => pie_flag = val & DF_1_PIE != 0,
                    _ => {}
                }
                at += ent;
            }
        }

        let want_sh = if wide { 64 } else { 40 };
        let mut shdrs = Vec::new();
        if shoff != 0 {
            if shentsize != want_sh {
                return Err(malformed(F, format!("section header size {shentsize}")));
            }
            let read = |i: u64| -> Result<Shdr> {
                let at = (shoff + i * shentsize) as usize;
                slice(d, at, want_sh as usize)
                    .map_err(|_| malformed(F, "section headers past end of file"))?;
                let mut s = if wide {
                    Shdr {
                        name_off: e.u32(d, at)?,
                        name: Vec::new(),
                        sh_type: e.u32(d, at + 4)?,
                        flags: e.u64(d, at + 8)?,
                        addr: e.u64(d, at + 16)?,
                        offset: e.u64(d, at + 24)?,
                        size: e.u64(d, at + 32)?,
                        link: e.u32(d, at + 40)?,
                        info: e.u32(d, at + 44)?,
                        addralign: e.u64(d, at + 48)?,
                        entsize: e.u64(d, at + 56)?,
                        data: 0..0,
                    }
                } else {
                    Shdr {
                        name_off: e.u32(d, at)?,
                        name: Vec::new(),
                        sh_type: e.u32(d, at + 4)?,
                        flags: e.u32(d, at + 8)?.into(),
                        addr: e.u32(d, at + 12)?.into(),
                        offset: e.u32(d, at + 16)?.into(),
                        size: e.u32(d, at + 20)?.into(),
                        link: e.u32(d, at + 24)?,
                        info: e.u32(d, at + 28)?,
                        addralign: e.u32(d, at + 32)?.into(),
                        entsize: e.u32(d, at + 36)?.into(),
                        data: 0..0,
                    }
                };
                let size = if s.sh_type == SHT_NOBITS { 0 } else { s.size };
                s.data = span(s.offset, size, d.len());
                Ok(s)
            };
            let first = read(0)?;
            if shnum == 0 {
                shnum = first.size;
            }
            if shstrndx == SHN_XINDEX {
                shstrndx = first.link;
            }
            if shnum > 0x10_0000 {
                return Err(malformed(F, format!("implausible section count {shnum}")));
            }
            for i in 0..shnum {
                shdrs.push(read(i)?);
            }
            if let Some(strtab) = shdrs.get(shstrndx as usize).map(|s| s.data.clone()) {
                for s in &mut shdrs {
                    let at = strtab.start.saturating_add(s.name_off as usize);
                    s.name = cstr(d, at, strtab.end).unwrap_or_default().to_vec();
                }
            }
        }

        Ok(Elf {
            wide,
            endian: e,
            e_type,
            machine,
            ehsize,
            phoff,
            phentsize,
            phdrs,
            shoff,
            shentsize,
            shdrs,
            shstrndx: shstrndx as usize,
            file_len: d.len() as u64,
            has_soname,
            pie_flag,
        })
    }

    pub fn hdr(&self) -> HdrOffsets {
        if self.wide {
            HdrOffsets {
                shoff: 40,
                shentsize: 58,
                shnum: 60,
                shstrndx: 62,
            }
        } else {
            HdrOffsets {
                shoff: 32,
                shentsize: 46,
                shnum: 48,
                shstrndx: 50,
            }
        }
    }

    /// Size of a symbol table entry (`.dynsym`, `.symtab`).
    pub fn sym_entsize(&self) -> usize {
        if self.wide { 24 } else { 16 }
    }

    /// End of the part of the file the loader uses: the headers and every segment.
    pub fn image_end(&self) -> u64 {
        let mut end = self.ehsize.max(if self.wide { 64 } else { 52 });
        end = end.max(self.phoff + self.phentsize * self.phdrs.len() as u64);
        for p in &self.phdrs {
            if p.p_type != PT_NULL {
                end = end.max(p.data.end as u64);
            }
        }
        end.min(self.file_len)
    }

    /// A shared library rather than a PIE executable: not flagged DF_1_PIE, and either named
    /// (DT_SONAME) or without an interpreter.
    pub fn is_library(&self) -> bool {
        self.e_type == ET_DYN
            && !self.pie_flag
            && (self.has_soname || !self.phdrs.iter().any(|p| p.p_type == PT_INTERP))
    }

    /// Translates a virtual address to a file offset through the PT_LOAD segments.
    pub fn vaddr_to_offset(&self, v: u64) -> Option<usize> {
        self.phdrs
            .iter()
            .filter(|p| p.p_type == PT_LOAD)
            .find(|p| v >= p.vaddr && v - p.vaddr < p.filesz)
            .and_then(|p| p.offset.checked_add(v - p.vaddr))
            .map(|o| o as usize)
    }

    pub fn describe(&self) -> String {
        let machine = match self.machine {
            3 => "i386".to_string(),
            62 => "x86_64".to_string(),
            40 => "arm".to_string(),
            EM_AARCH64 => "aarch64".to_string(),
            EM_PPC => "ppc".to_string(),
            EM_PPC64 => "ppc64".to_string(),
            EM_MIPS => "mips".to_string(),
            243 => "riscv".to_string(),
            m => format!("machine {m}"),
        };
        let kind = match self.e_type {
            ET_EXEC => "executable",
            ET_DYN if self.is_library() => "shared library",
            ET_DYN => "PIE executable",
            1 => "relocatable object",
            4 => "core file",
            _ => "file",
        };
        let endian = if self.endian == Endian::Little {
            "LE"
        } else {
            "BE"
        };
        format!(
            "ELF{} {endian} {machine} {kind}",
            if self.wide { 64 } else { 32 }
        )
    }
}
