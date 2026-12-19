//! PE passes.

mod debug_dir;
mod header;
pub(crate) mod parse;
mod rebase;
mod resources;
mod tail;
mod timestamps;

use std::ops::Range;

use parse::{
    DIR_CLR, DLL_FORCE_INTEGRITY, Pe, SCN_CNT_INITIALIZED_DATA, SCN_MEM_DISCARDABLE,
    SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE, checksum,
};

use crate::bytes::{Endian, span};
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::Result;
use crate::go::GoPlaces;
use crate::pass::{PassId, Target};
use crate::patcher::Patcher;
use crate::pipeline::Container;
use crate::rust::RustSections;
use crate::toolchain::Toolchain;

/// The environment the optional header's subsystem names (values from the PE format spec).
fn subsystem_env(data: &[u8], pe: &Pe) -> Env {
    match Endian::Little.u16(data, pe.opt + parse::opt_hdr::SUBSYSTEM) {
        Ok(2 | 3) => Env::Windows,
        Ok(1) => Env::WindowsNative,
        Ok(9) => Env::WindowsCe,
        Ok(10..=13) => Env::Efi,
        Ok(14) => Env::Xbox,
        Ok(16) => Env::WindowsBoot,
        _ => Env::Unknown,
    }
}

/// The offset of an NSIS installer's first header, when the installer checks its CRC.
///
/// NSIS (Source/exehead/fileform.c, `loadHeaders`) reads its own file in 512-byte steps until
/// it finds this header, then checks a CRC-32 over everything from offset 512 up to the end of
/// its data. The uninstallers it writes are its own code up to this header followed by data
/// whose CRC the compiler took over that code as it was built.
fn nsis_header(data: &[u8]) -> Option<usize> {
    const NO_CRC: u32 = 4;
    const FORCE_CRC: u32 = 8;
    let u32at = |at| Endian::Little.u32(data, at).ok();
    (512..data.len().saturating_sub(28))
        .step_by(512)
        .find(|&at| {
            u32at(at + 4) == Some(0xDEAD_BEEF)
                && &data[at + 8..at + 20] == b"NullsoftInst"
                && u32at(at).is_some_and(|f| f & !15 == 0)
        })
        .filter(|&at| {
            let flags = u32at(at).unwrap_or(0);
            let len = u32at(at + 24).unwrap_or(0) as usize;
            (flags & FORCE_CRC != 0 || flags & NO_CRC == 0) && len <= data.len() - at
        })
}

/// Whether the file is an Inno Setup installer with its data appended. The loader's offset table
/// starts with one of these IDs (innoextract's list, from 1.2.10 on) and gives the offsets of the
/// data from the start of the file, and since 5.1.5 the size the file must at least have. The
/// loader finds the table where innoextract looks: in RCDATA resource 11111 (5.1.5 on), or
/// at the offset after `Inno` at 0x30 (and its complement). The IDs elsewhere are only data,
/// such as a tool's that reads installers.
fn inno_setup(pe: &Pe, data: &[u8]) -> bool {
    const IDS: [&[u8; 12]; 7] = [
        b"rDlPtS02\x87eVx",
        b"rDlPtS04\x87eVx",
        b"rDlPtS05\x87eVx",
        b"rDlPtS06\x87eVx",
        b"rDlPtS07\x87eVx",
        b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a",
        b"nS5W7dT\x83\xaa\x1b\x0f\x6a",
    ];
    const RT_RCDATA: u32 = 10;
    let le = Endian::Little;
    let legacy = || {
        let at = le.u32(data, 0x34).ok()?;
        (data.get(0x30..0x34)? == b"Inno" && le.u32(data, 0x38).ok()? == !at).then_some(at as usize)
    };
    let table = resources::find(pe, data, RT_RCDATA, 11111)
        .map(|r| r.start)
        .or_else(legacy);
    data.len() > pe.image_end()
        && table.is_some_and(|at| {
            data.get(at..)
                .is_some_and(|t| IDS.iter().any(|id| t.starts_with(&id[..])))
        })
}

/// Whether the CLR header (ECMA-335 II.25.3.3) names a strong-name signature.
fn strong_name(pe: &Pe, data: &[u8]) -> bool {
    let Some((_, rva, size)) = pe.dir(data, DIR_CLR) else {
        return false;
    };
    pe.rva_to_off(rva, size.max(40))
        .and_then(|at| Endian::Little.u32(data, at + 36).ok())
        .is_some_and(|len| len != 0)
}

/// What an installer keeps in its overlay, and why it stays.
const INSTALLER_DATA: &str = "installer data (the files it installs)";
const INSTALLER_WHY: &str = "the installer itself; strip the programs before packaging them";

/// Passes that only change header fields, which lie before offset 512 when the section table
/// does (outside an NSIS installer's CRC).
const HEADER_PASSES: [PassId; 7] = [
    PassId::PeRichHeader,
    PassId::PeDosStub,
    PassId::PeTimestamp,
    PassId::PeLinkerVersion,
    PassId::PeImageVersion,
    PassId::PeChecksum,
    PassId::PeAuthenticode,
];

/// A PE executable or DLL being stripped.
pub(crate) struct Image {
    /// The parsed headers; re-parsed from the output before the final values are derived.
    pe: Pe,
    /// The input's checksum: a zero checksum is only recomputed when the pass is forced.
    original_checksum: u32,
    /// The Rich header, between the DOS stub and the PE header.
    rich: Option<Range<usize>>,
    env: Env,
    /// The input carries an Authenticode signature.
    signed: bool,
    /// A .NET assembly with a strong-name signature, which covers the headers and sections.
    strong_name: bool,
    /// `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`: Windows loads the image only with a valid
    /// signature (PE format spec: "Code Integrity checks are enforced").
    force_integrity: bool,
}

impl Image {
    /// Why the image does not load without a valid signature, if it does not.
    fn signature_required(&self) -> Option<&'static str> {
        if self.force_integrity {
            Some("Windows loads this image only with a valid signature (FORCE_INTEGRITY)")
        } else if self.env == Env::WindowsNative {
            Some("if this is a kernel-mode driver, Windows loads it only when it is signed")
        } else if self.env == Env::Efi {
            Some("with Secure Boot on, the firmware starts it only with a valid signature")
        } else {
            None
        }
    }
}

impl Container for Image {
    fn parse(data: &[u8], _: &Ctx) -> Result<Self> {
        let pe = Pe::parse(data)?;
        Ok(Image {
            original_checksum: pe.checksum,
            env: subsystem_env(data, &pe),
            signed: pe.cert(data).is_some(),
            strong_name: strong_name(&pe, data),
            force_integrity: Endian::Little
                .u16(data, pe.opt + parse::opt_hdr::DLL_CHARACTERISTICS)
                .is_ok_and(|c| c & DLL_FORCE_INTEGRITY != 0),
            pe,
            rich: None,
        })
    }

    fn endian(&self) -> Endian {
        Endian::Little
    }

    fn describe(&self) -> String {
        self.pe.describe()
    }

    fn inspect(&mut self, p: &Patcher, ctx: &mut Ctx) {
        ctx.set_env(self.env);
        self.rich = header::rich_range(&self.pe, p);
        if self.rich.is_some() {
            ctx.toolchain(Toolchain::Msvc);
        }
        if self
            .pe
            .dir(p.bytes(), parse::DIR_BOUND_IMPORT)
            .is_some_and(|(_, _, size)| size != 0)
        {
            ctx.residue(
                "bound-import time stamps (the builds of the DLLs it was bound against, on the machine that bound it)",
                "the loader compares them with the DLLs it loads; zeroed, one could match a DLL stamped 0 and stale addresses would be used",
            );
        }
        if self.pe.dir(p.bytes(), DIR_CLR).is_some() {
            ctx.toolchain(Toolchain::Dotnet);
            ctx.residue(
                ".NET metadata (type and member names, assembly identity, MVID)",
                "read by the runtime; not modified",
            );
        }
        if self.pe.sections.iter().any(|s| s.name == b".CRT")
            && crate::bytes::contains(p.bytes(), b"GCC: (")
        {
            ctx.toolchain(Toolchain::Mingw);
        }
        if let Some(at) = nsis_header(p.bytes()) {
            ctx.toolchain(Toolchain::Nsis);
            const WHY: &str = "NSIS installer: it checks a CRC of its file from offset 512 on, and the uninstallers it writes carry a CRC of its code";
            let table = self.pe.sections.first().map_or(usize::MAX, |s| s.hdr_at);
            for pass in PassId::ALL.iter().copied() {
                let header_only = table <= 512 && HEADER_PASSES.contains(&pass);
                if pass.applies_to(Target::Pe) && pass != PassId::PeOverlay && !header_only {
                    ctx.hold(pass, WHY);
                }
            }
            ctx.hold(PassId::PeOverlay, "NSIS installer: the overlay is its data");
            ctx.residue(
                format!("everything from offset 512 to the installer's data at {at:#x} (version resource, debug directory, timestamps, compiler idents)"),
                format!("{WHY}; force a pass to edit it anyway"),
            );
            ctx.residue(INSTALLER_DATA, INSTALLER_WHY);
        } else if inno_setup(&self.pe, p.bytes()) {
            ctx.toolchain(Toolchain::Inno);
            ctx.hold_all(
                Target::Pe,
                "Inno Setup installer: its loader reads its data at offsets from the start of the file and checks the file's size",
            );
            ctx.residue(
                format!("{INSTALLER_DATA} and Inno Setup's loader"),
                format!("{INSTALLER_WHY} (force a pass to edit the loader anyway)"),
            );
        }
    }

    /// Rebasing first: it rewrites pointers that later passes leave alone.
    fn in_place(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        let pe = &self.pe;
        rebase::image_base(pe, p, ctx)?;
        header::rich_and_stub(pe, p, ctx, self.rich.clone())?;
        debug_dir::debug_directory(pe, p, ctx)?;
        timestamps::dir_timestamps(pe, p, ctx)?;
        header::versions(pe, p, ctx)?;
        resources::version_info(pe, p, ctx)
    }

    /// Read-only initialised data sections (where string literals live), as the loader maps
    /// them: the program sees these bytes.
    fn readonly_ranges(&self, p: &Patcher) -> Vec<Range<usize>> {
        self.pe
            .sections
            .iter()
            .filter(|s| {
                s.chars & SCN_CNT_INITIALIZED_DATA != 0
                    && s.chars & (SCN_MEM_WRITE | SCN_MEM_EXECUTE | SCN_MEM_DISCARDABLE) == 0
            })
            .map(|s| s.mapped(s.data_size(), p.len()))
            .collect()
    }

    /// Initialized, writable data sections (`.data`), without the data directories and the
    /// targets of base relocations: the loader adds to each target, so a pointer may sit there.
    /// Without relocations nothing is claimed, since then nothing tells pointers apart.
    fn writable_ranges(&self, p: &Patcher) -> Vec<Range<usize>> {
        let (pe, d) = (&self.pe, p.bytes());
        let Some(relocs) = rebase::reloc_targets(pe, p) else {
            return Vec::new();
        };
        let sections: Vec<Range<usize>> = pe
            .sections
            .iter()
            .filter(|s| {
                s.chars & (SCN_CNT_INITIALIZED_DATA | SCN_MEM_WRITE)
                    == SCN_CNT_INITIALIZED_DATA | SCN_MEM_WRITE
                    && s.chars & (SCN_MEM_EXECUTE | SCN_MEM_DISCARDABLE) == 0
            })
            .map(|s| s.mapped(s.data_size(), d.len()))
            .collect();
        let mut holes: Vec<Range<usize>> = pe
            .rva_dirs(d)
            .filter_map(|(rva, size)| pe.rva_to_off(rva, size).map(|o| o..o + size as usize))
            .collect();
        holes.extend(relocs.into_iter().map(|(at, width)| at..at + width));
        crate::bytes::subtract(&sections, &holes)
    }

    /// MinGW's linker puts GCC's idents at the end of `.rdata` (as the loader maps it).
    fn ident_ranges(&self, p: &Patcher) -> Vec<Range<usize>> {
        self.pe
            .sections
            .iter()
            .filter(|s| s.name == b".rdata" && s.chars & SCN_CNT_INITIALIZED_DATA != 0)
            .map(|s| s.mapped(s.raw_size, p.len()))
            .collect()
    }

    /// Executable sections, without the data directories and debug payloads a linker may
    /// merge into them (`/MERGE:.rdata=.text`).
    fn code_ranges(&self, p: &Patcher) -> Vec<Range<usize>> {
        let (pe, d) = (&self.pe, p.bytes());
        let at = |rva: u32, len: u32| pe.rva_to_off(rva, len).map(|o| o..o + len as usize);
        let mut data: Vec<Range<usize>> = pe
            .rva_dirs(d)
            .filter_map(|(rva, size)| at(rva, size))
            .collect();
        if let Some(table) = pe.dir_data(d, parse::DIR_DEBUG) {
            // Every entry the table starts, a trailing partial one too.
            for e in table.step_by(parse::DEBUG_ENTRY_SIZE) {
                let le = |o| Endian::Little.u32(d, e + o).unwrap_or(0);
                data.extend(at(le(20), le(16)).filter(|_| le(20) != 0));
            }
        }
        // As the loader maps them (from below an unaligned PointerToRawData), to agree with the
        // directories' offsets.
        let code: Vec<Range<usize>> = pe
            .sections
            .iter()
            .filter(|s| s.chars & SCN_MEM_EXECUTE != 0)
            .map(|s| s.mapped(s.data_size(), d.len()))
            .collect();
        crate::bytes::subtract(&code, &data)
    }

    /// The build ID string at the start of the first code section, and the build info in the
    /// first writable data section (cmd/go and debug/buildinfo look there). From
    /// PointerToRawData, as those tools read the file, not from where the loader maps it.
    fn appended(&self, at: usize) -> bool {
        at >= self.pe.image_end()
    }

    fn go_places(&self, p: &Patcher) -> GoPlaces {
        const DATA: u32 = SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE;
        const ALIGN_32: u32 = 0x0060_0000;
        let raw = |s: &parse::Section, max: u32| {
            span(s.raw_ptr.into(), s.raw_size.min(max).into(), p.len())
        };
        let sections = &self.pe.sections;
        GoPlaces {
            notes: Vec::new(),
            text: sections
                .iter()
                .find(|s| s.chars & SCN_MEM_EXECUTE != 0)
                .map(|s| raw(s, crate::go::BUILDID_TEXT as u32)),
            data: sections
                .iter()
                .find(|s| s.va != 0 && s.vsize != 0 && s.chars & !ALIGN_32 == DATA)
                .map(|s| raw(s, s.vsize)),
        }
    }

    /// `.rustc` and `.dep-v0`, as far as the file holds their data. From PointerToRawData, as
    /// rustc and cargo-auditable's readers find them.
    fn rust_sections(&self, p: &Patcher) -> RustSections {
        let section = |name: &[u8]| {
            self.pe
                .sections
                .iter()
                .find(|s| s.name == name && s.raw_size != 0)
                .map(|s| span(s.raw_ptr.into(), s.data_size().into(), p.len()))
        };
        RustSections {
            metadata: section(b".rustc").map(|r| (PassId::PeRustMetadata, r)),
            audit: section(b".dep-v0"),
        }
    }

    /// COFF symbols, trailing debug sections, overlay and certificate.
    fn rebuild(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
        let plan = tail::TailPlan::new(&self.pe, p.bytes(), ctx);
        plan.apply(&self.pe, p, ctx)
    }

    fn finalize(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        self.pe = Pe::parse(p.bytes())?;
        let pe = &self.pe;
        timestamps::coff_timestamp(pe, p, ctx)?;
        // Only when something changed (an unchanged file is returned as it was), and a zero
        // checksum only when the pass is forced.
        let (on, forced) = (ctx.on(PassId::PeChecksum), ctx.forced(PassId::PeChecksum));
        // With the pass off, an edit leaves a checksum the linker wrote stale.
        let stale = !on && self.original_checksum != 0 && ctx.changed();
        if on && (self.original_checksum != 0 || forced) && (ctx.changed() || forced) {
            let sum = checksum(p.bytes(), pe.checksum_at());
            let n = p.overwrite(pe.checksum_at(), &sum.to_le_bytes())?;
            ctx.change(PassId::PeChecksum, "checksum recomputed", n);
        }
        // The stale checksum shows the file was edited. (A checksum that was stale before is
        // not the pass's to fix unless it is forced.)
        if stale && checksum(p.bytes(), pe.checksum_at()) != self.original_checksum {
            ctx.kept(
                PassId::PeChecksum,
                "a stale optional-header checksum (shows the file was edited after linking)",
                None,
            );
        }
        // The PE format spec: the checksum of every driver is checked at load time.
        if stale && self.env == Env::WindowsNative {
            ctx.warn("the checksum does not match the stripped file, and Windows checks it when it loads a driver (enable pe.checksum)");
        }
        if self.strong_name && ctx.changed() {
            ctx.warn("the .NET strong-name signature does not match the stripped file; .NET Framework refuses the assembly where it verifies strong names (the GAC, partial trust), .NET Core does not check it; re-sign it with sn -R");
        }
        let still_signed = pe.cert(p.bytes()).is_some();
        if self.signed && (ctx.changed() || !still_signed) {
            match self.signature_required() {
                Some(why) if still_signed => ctx.warn(format!(
                    "the Authenticode signature does not match the stripped file, and {why}; re-sign it"
                )),
                Some(why) => ctx.warn(format!(
                    "the stripped file has no Authenticode signature, and {why}; re-sign it"
                )),
                None if still_signed => ctx.warn(
                    "the Authenticode signature does not match the stripped file (enable pe.authenticode to remove it)",
                ),
                None => {}
            }
        }
        Ok(())
    }

    fn residue(&self, ctx: &mut Ctx) {
        ctx.required("import and export names", "required by the loader");
        ctx.required(
            "manifest, .pdata/.xdata, relocations, TLS and load config",
            "required at run time",
        );
    }
}
