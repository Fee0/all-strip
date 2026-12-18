//! Minimal Mach-O model: the header and an editable list of load commands.

use std::ops::Range;

use crate::bytes::{Endian, slice, span};
use crate::error::{Result, malformed};

const F: &str = "Mach-O";

/// Thin file magic, as read little-endian (the `CIGAM` forms are big-endian files).
pub(crate) const MH_MAGIC: u32 = 0xfeed_face;
pub(crate) const MH_MAGIC_64: u32 = 0xfeed_facf;
pub(crate) const MH_CIGAM: u32 = 0xcefa_edfe;
pub(crate) const MH_CIGAM_64: u32 = 0xcffa_edfe;
/// Fat header magic, read big-endian.
pub(crate) const FAT_MAGIC: u32 = 0xcafe_babe;
pub(crate) const FAT_MAGIC_64: u32 = 0xcafe_babf;

pub const CPU_TYPE_X86: u32 = 7;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM: u32 = 12;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;
pub const CPU_TYPE_POWERPC: u32 = 18;
pub const CPU_TYPE_POWERPC64: u32 = 0x0100_0012;

/// Section type (low byte of the flags) and the attributes all-strip reads.
const SECTION_TYPE: u32 = 0xff;
const S_ZEROFILL: u32 = 0x1;
const S_GB_ZEROFILL: u32 = 0xc;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

pub const MH_EXECUTE: u32 = 2;
pub const MH_DYLIB: u32 = 6;
pub const MH_BUNDLE: u32 = 8;

pub const LC_REQ_DYLD: u32 = 0x8000_0000;
pub const LC_SEGMENT: u32 = 0x1;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_LOAD_DYLIB: u32 = 0xc;
pub const LC_ID_DYLIB: u32 = 0xd;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1b;
pub const LC_RPATH: u32 = 0x1c | LC_REQ_DYLD;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_REEXPORT_DYLIB: u32 = 0x1f | LC_REQ_DYLD;
pub const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
pub const LC_DYLD_INFO: u32 = 0x22;
pub const LC_DYLD_INFO_ONLY: u32 = 0x22 | LC_REQ_DYLD;
pub const LC_LOAD_UPWARD_DYLIB: u32 = 0x23 | LC_REQ_DYLD;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_DATA_IN_CODE: u32 = 0x29;
pub const LC_SOURCE_VERSION: u32 = 0x2a;
pub const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2b;
pub const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2e;
pub const LC_BUILD_VERSION: u32 = 0x32;
pub const LC_VERSION_MIN_MACOSX: u32 = 0x24;
pub const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
pub const LC_VERSION_MIN_TVOS: u32 = 0x2f;
pub const LC_VERSION_MIN_WATCHOS: u32 = 0x30;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;

/// The smallest valid size of the load commands all-strip reads or edits (`field` reads a u32 of
/// the command, for counts of trailing entries).
fn min_cmd_size(cmd: u32, field: impl Fn(usize) -> u32) -> usize {
    let count = |off: usize, each: usize| (field(off) as usize).saturating_mul(each);
    match cmd {
        LC_SEGMENT => 56usize.saturating_add(count(48, 68)),
        LC_SEGMENT_64 => 72usize.saturating_add(count(64, 80)),
        LC_SYMTAB => 24,
        LC_DYSYMTAB => 80,
        c if MachO::is_dylib_cmd(c) => 24,
        LC_UUID => 24,
        LC_RPATH => 12,
        LC_SOURCE_VERSION => 16,
        LC_BUILD_VERSION => 24usize.saturating_add(count(20, 8)),
        LC_DYLD_INFO | LC_DYLD_INFO_ONLY => 48,
        c if LINKEDIT_DATA_CMDS.contains(&c) => 16,
        _ => 8,
    }
}

/// Load commands of the `linkedit_data_command` shape (cmd, cmdsize, dataoff, datasize).
pub const LINKEDIT_DATA_CMDS: [u32; 7] = [
    LC_CODE_SIGNATURE,
    LC_FUNCTION_STARTS,
    LC_DATA_IN_CODE,
    LC_DYLIB_CODE_SIGN_DRS,
    LC_LINKER_OPTIMIZATION_HINT,
    LC_DYLD_EXPORTS_TRIE,
    LC_DYLD_CHAINED_FIXUPS,
];

#[derive(Clone, Debug)]
pub struct Cmd {
    pub cmd: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub sectname: Vec<u8>,
    pub nreloc: u32,
    pub flags: u32,
    /// The part of the section's contents that the file holds; empty without an offset and for
    /// zero-fill sections, which have no file data whatever their offset says.
    pub data: Range<usize>,
}

#[derive(Clone, Debug)]
pub struct Segment {
    /// Index into `MachO::cmds` when the segments were read; stale once a command before it
    /// is removed.
    pub cmd: usize,
    pub name: Vec<u8>,
    pub fileoff: u64,
    pub filesize: u64,
    pub sections: Vec<Section>,
}

pub struct MachO {
    pub endian: Endian,
    pub wide: bool,
    pub cputype: u32,
    pub filetype: u32,
    pub hdr_size: usize,
    pub sizeofcmds: usize,
    pub cmds: Vec<Cmd>,
    /// Length of the file the commands were parsed from.
    pub file_len: usize,
}

fn name16(b: &[u8]) -> Vec<u8> {
    b.iter().copied().take_while(|&c| c != 0).collect()
}

/// Zero-fill sections have no file data, whatever their offset says.
fn is_zerofill(flags: u32) -> bool {
    matches!(
        flags & SECTION_TYPE,
        S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
    )
}

impl Section {
    pub fn has_instructions(&self) -> bool {
        self.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0
    }
}

impl MachO {
    /// Code must be signed to run (arm64 and arm64_32).
    pub fn needs_signature(&self) -> bool {
        matches!(self.cputype, CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32)
    }

    /// The page size the kernel maps this architecture with (16 KiB on arm64 and watchOS's
    /// arm64_32).
    pub fn page_size(&self) -> u64 {
        if matches!(self.cputype, CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32) {
            0x4000
        } else {
            0x1000
        }
    }

    pub fn parse(d: &[u8]) -> Result<MachO> {
        let magic = Endian::Little.u32(d, 0)?;
        let (endian, wide) = match magic {
            MH_MAGIC => (Endian::Little, false),
            MH_MAGIC_64 => (Endian::Little, true),
            MH_CIGAM => (Endian::Big, false),
            MH_CIGAM_64 => (Endian::Big, true),
            _ => return Err(malformed(F, "bad magic")),
        };
        let e = endian;
        let cputype = e.u32(d, 4)?;
        let filetype = e.u32(d, 12)?;
        let ncmds = e.u32(d, 16)? as usize;
        let sizeofcmds = e.u32(d, 20)? as usize;
        let hdr_size = if wide { 32 } else { 28 };
        let area = slice(d, hdr_size, sizeofcmds)
            .map_err(|_| malformed(F, "load commands past end of file"))?;
        // Every load command takes at least 8 bytes.
        if ncmds > sizeofcmds / 8 {
            return Err(malformed(
                F,
                format!("{ncmds} load commands do not fit in {sizeofcmds} bytes"),
            ));
        }
        let mut cmds = Vec::with_capacity(ncmds);
        let mut pos = 0;
        for _ in 0..ncmds {
            let cmd = e.u32(area, pos)?;
            let size = e.u32(area, pos + 4)? as usize;
            if size < 8 || pos + size > area.len() {
                return Err(malformed(
                    F,
                    format!("load command {cmd:#x} has bad size {size}"),
                ));
            }
            let body = &area[pos..pos + size];
            if size < min_cmd_size(cmd, |off| e.u32(body, off).unwrap_or(0)) {
                return Err(malformed(
                    F,
                    format!("load command {cmd:#x} is too short ({size} bytes)"),
                ));
            }
            cmds.push(Cmd {
                cmd,
                data: area[pos..pos + size].to_vec(),
            });
            pos += size;
        }
        Ok(MachO {
            endian,
            wide,
            cputype,
            filetype,
            hdr_size,
            sizeofcmds,
            cmds,
            file_len: d.len(),
        })
    }

    pub fn w(&self) -> usize {
        if self.wide { 8 } else { 4 }
    }

    pub fn get32(&self, i: usize, off: usize) -> u32 {
        self.endian.u32(&self.cmds[i].data, off).unwrap_or(0)
    }

    pub fn set32(&mut self, i: usize, off: usize, v: u32) {
        let b = self.endian.bytes_u32(v);
        self.cmds[i].data[off..off + 4].copy_from_slice(&b);
    }

    pub fn set_word(&mut self, i: usize, off: usize, v: u64) {
        if self.wide {
            let b = self.endian.bytes_u64(v);
            self.cmds[i].data[off..off + 8].copy_from_slice(&b);
        } else {
            self.set32(i, off, v as u32);
        }
    }

    pub fn find(&self, cmd: u32) -> Option<usize> {
        self.cmds.iter().position(|c| c.cmd == cmd)
    }

    pub fn segments(&self) -> Vec<Segment> {
        let seg_cmd = if self.wide { LC_SEGMENT_64 } else { LC_SEGMENT };
        let w = self.w();
        let e = self.endian;
        let mut out = Vec::new();
        for (i, c) in self.cmds.iter().enumerate() {
            if c.cmd != seg_cmd {
                continue;
            }
            let d = &c.data;
            let word = |off: usize| e.word(d, off, self.wide).unwrap_or(0);
            let nsects = e.u32(d, 24 + 4 * w + 8).unwrap_or(0) as usize;
            let first = 24 + 4 * w + 16;
            let sect_size = if self.wide { 80 } else { 68 };
            let mut sections = Vec::new();
            for s in 0..nsects {
                let at = first + s * sect_size;
                if at + sect_size > d.len() {
                    break;
                }
                let (size, offset) = (word(at + 32 + w), e.u32(d, at + 32 + 2 * w).unwrap_or(0));
                let flags = e.u32(d, at + 32 + 2 * w + 16).unwrap_or(0);
                sections.push(Section {
                    sectname: name16(&d[at..at + 16]),
                    nreloc: e.u32(d, at + 32 + 2 * w + 12).unwrap_or(0),
                    flags,
                    data: if offset == 0 || is_zerofill(flags) {
                        0..0
                    } else {
                        span(offset.into(), size, self.file_len)
                    },
                });
            }
            out.push(Segment {
                cmd: i,
                name: name16(&d[8..24]),
                fileoff: word(24 + 2 * w),
                filesize: word(24 + 3 * w),
                sections,
            });
        }
        out
    }

    /// The __LINKEDIT segment, as the commands describe it now.
    pub fn linkedit(&self) -> Option<Segment> {
        self.segments()
            .into_iter()
            .find(|s| s.name == b"__LINKEDIT")
    }

    /// Offsets (within the segment command) of `filesize` and `vmsize`.
    pub fn seg_size_fields(&self) -> (usize, usize) {
        let w = self.w();
        (24 + 3 * w, 24 + w)
    }

    /// Serialises the load commands. Fails if they grew.
    pub fn commands_bytes(&self) -> Option<Vec<u8>> {
        let out: Vec<u8> = self
            .cmds
            .iter()
            .flat_map(|c| c.data.iter().copied())
            .collect();
        (out.len() <= self.sizeofcmds).then_some(out)
    }

    /// The part of a linkedit_data_command's data that the file holds.
    pub fn linkedit_data(&self, i: usize) -> Range<usize> {
        span(
            self.get32(i, 8).into(),
            self.get32(i, 12).into(),
            self.file_len,
        )
    }

    /// The parts of all __LINKEDIT data that the file holds, by owner.
    pub fn linkedit_ranges(&self) -> Vec<(&'static str, Range<usize>)> {
        let mut v = Vec::new();
        let len = self.file_len;
        // `count` entries of `each` bytes.
        let mut add = |what: &'static str, off: u32, count: u32, each: u64| {
            if count > 0 {
                v.push((what, span(off.into(), u64::from(count) * each, len)));
            }
        };
        for (i, c) in self.cmds.iter().enumerate() {
            match c.cmd {
                LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                    for k in 0..5 {
                        add(
                            "dyld info",
                            self.get32(i, 8 + 8 * k),
                            self.get32(i, 12 + 8 * k),
                            1,
                        );
                    }
                }
                LC_SYMTAB => {
                    let esz = if self.wide { 16 } else { 12 };
                    add("symbols", self.get32(i, 8), self.get32(i, 12), esz);
                    add("strings", self.get32(i, 16), self.get32(i, 20), 1);
                }
                LC_DYSYMTAB => {
                    let modtab = if self.wide { 56 } else { 52 };
                    for (k, what, each) in [
                        (6, "toc", 8),
                        (8, "modtab", modtab),
                        (10, "extref", 4),
                        (12, "indirect symbols", 4),
                        (14, "external relocations", 8),
                        (16, "local relocations", 8),
                    ] {
                        add(
                            what,
                            self.get32(i, 8 + 4 * k),
                            self.get32(i, 12 + 4 * k),
                            each,
                        );
                    }
                }
                c if LINKEDIT_DATA_CMDS.contains(&c) => {
                    add("linkedit data", self.get32(i, 8), self.get32(i, 12), 1)
                }
                _ => {}
            }
        }
        v
    }

    pub fn is_dylib_cmd(cmd: u32) -> bool {
        matches!(
            cmd,
            LC_LOAD_DYLIB
                | LC_LOAD_WEAK_DYLIB
                | LC_REEXPORT_DYLIB
                | LC_LAZY_LOAD_DYLIB
                | LC_LOAD_UPWARD_DYLIB
                | LC_ID_DYLIB
        )
    }

    /// The string a load command refers to through the `lc_str` offset at 8 (the path or name
    /// of a dylib or rpath command).
    pub fn lc_str(&self, i: usize) -> Vec<u8> {
        let d = &self.cmds[i].data;
        let start = self.get32(i, 8) as usize;
        d.get(start..).map(name16).unwrap_or_default()
    }

    pub fn arch_name(&self) -> String {
        arch_name(self.cputype)
    }

    pub fn describe(&self) -> String {
        let kind = match self.filetype {
            MH_EXECUTE => "executable",
            MH_DYLIB => "dylib",
            MH_BUNDLE => "bundle",
            _ => "file",
        };
        format!("Mach-O {} {kind}", self.arch_name())
    }
}

pub fn arch_name(cputype: u32) -> String {
    match cputype {
        CPU_TYPE_X86 => "i386".into(),
        CPU_TYPE_X86_64 => "x86_64".into(),
        CPU_TYPE_ARM => "arm".into(),
        CPU_TYPE_ARM64 => "arm64".into(),
        CPU_TYPE_ARM64_32 => "arm64_32".into(),
        CPU_TYPE_POWERPC => "ppc".into(),
        CPU_TYPE_POWERPC64 => "ppc64".into(),
        c => format!("cpu {c:#x}"),
    }
}
