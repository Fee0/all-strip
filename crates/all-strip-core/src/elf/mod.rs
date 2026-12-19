//! ELF passes.

mod dynamic;
mod env;
mod notes;
pub(crate) mod parse;
mod sections;

use std::ops::Range;

use env::bionic_problem;
use parse::{
    ET_DYN, ET_EXEC, Elf, PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_NOTE, SHF_EXECINSTR, SHF_WRITE,
    SHT_PROGBITS,
};

use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::{Error, Result};
use crate::go::GoPlaces;
use crate::pass::{PassId, Target};
use crate::patcher::Patcher;
use crate::pipeline::Container;
use crate::toolchain::Toolchain;

/// A program that reads a file's sections at run time, through the section headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reader {
    /// rustc loads a proc-macro library and reads its `.rustc`.
    ProcMacro,
    /// Qt 5's plugin loader reads a plugin's metadata from `.qtmetadata` before loading it. (Qt 6
    /// finds its `qt-project!` note through the program headers; its plugins load without
    /// section headers.)
    QtPlugin,
}

impl std::fmt::Display for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Reader::ProcMacro => "rustc, which loads this proc-macro library,",
            Reader::QtPlugin => "Qt 5's plugin loader",
        })
    }
}

fn run_time_reader(elf: &Elf, p: &Patcher) -> Option<Reader> {
    let dynstr = dynamic::dynstr_range(elf, p)
        .and_then(|r| p.bytes().get(r))
        .unwrap_or_default();
    let has = |needle: &[u8]| crate::bytes::contains(dynstr, needle);
    if has(crate::rust::PROC_MACRO_DECLS) {
        return Some(Reader::ProcMacro);
    }
    // Qt 6 exports `qt_plugin_query_metadata_v2` instead.
    let qt =
        elf.shdrs.iter().any(|s| s.name == b".qtmetadata") || has(b"qt_plugin_query_metadata\0");
    qt.then_some(Reader::QtPlugin)
}

/// An AppImage: `AI` and the type (1 or 2) in the padding of `e_ident`. The runtime mounts the
/// application's file system image, which follows the ELF file, from the end of the section
/// header table or of the last section (type 2); `.digest_md5` records an MD5 of the file and
/// `.sha256_sig` may hold a signature over it. The runtime is AppImage's own, so every pass is
/// held: the file stays as it is unless a pass is forced.
fn appimage(elf: &Elf, p: &Patcher, ctx: &mut Ctx) {
    let d = p.bytes();
    let Some(&[b'A', b'I', kind @ (1 | 2)]) = d.get(8..11) else {
        return;
    };
    ctx.toolchain(Toolchain::Appimage);
    ctx.hold_all(
        Target::Elf,
        "AppImage: its runtime finds the application's file system image at the end of the section header table or the last section, and .digest_md5 and .sha256_sig record a digest and signature of the whole file",
    );
    // Type 1 is an ISO 9660 image with the runtime in its system area; type 2's image follows
    // the section header table or the last section, whichever ends later.
    let image = match (kind, elf.shdrs.last()) {
        (1, _) => "the application's ISO 9660 image (the whole file)".to_string(),
        (_, Some(last)) => {
            let table = elf.shoff + elf.shentsize * elf.shdrs.len() as u64;
            let at = table
                .max(last.offset.saturating_add(last.size))
                .min(d.len() as u64);
            format!("the application's file system image (from offset {at:#x})")
        }
        _ => "the application's file system image".to_string(),
    };
    ctx.residue(
        format!("{image} and the AppImage runtime"),
        "an AppImage keeps them as they are; strip the application's binaries before packaging them (force a pass to edit the runtime anyway)",
    );
}

/// `elf.gdb-scripts`: rustc (and `.pushsection` in C) puts the scripts gdb should load into a
/// loaded `.debug_gdb_scripts`, which the program reads one byte of and ignores; gdb finds it
/// through the section headers. (Unloaded, it is one of `elf.debug`'s sections.)
fn gdb_scripts(elf: &Elf, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    for s in &elf.shdrs {
        if s.name != b".debug_gdb_scripts" || !s.alloc() || s.sh_type != SHT_PROGBITS {
            continue;
        }
        if !p.bytes()[s.data.clone()].iter().any(|&b| b != 0) {
            continue;
        }
        if !ctx.on(PassId::ElfGdbScripts) {
            ctx.kept(
                PassId::ElfGdbScripts,
                "gdb script names (.debug_gdb_scripts)",
                None,
            );
            continue;
        }
        let n = p.zero(s.data.clone())?;
        ctx.change(PassId::ElfGdbScripts, "zeroed .debug_gdb_scripts", n);
    }
    Ok(())
}

/// An ELF executable or shared library being stripped.
pub(crate) struct Image {
    elf: Elf,
    /// The build-id descriptors in the preserved prefix, when `elf.build-id` derives them from
    /// the final output.
    build_id: Option<Vec<Range<usize>>>,
    /// The loader that runs the file, detected in `inspect`.
    env: Env,
    /// A program that reads this file's sections at run time, detected in `inspect`.
    reader: Option<Reader>,
}

impl Container for Image {
    fn parse(data: &[u8], _: &Ctx) -> Result<Self> {
        let elf = Elf::parse(data)?;
        if elf.e_type != ET_EXEC && elf.e_type != ET_DYN {
            return Err(Error::Unsupported(format!(
                "{}: only executables and shared libraries are supported",
                elf.describe()
            )));
        }
        Ok(Image {
            elf,
            build_id: None,
            env: Env::Unknown,
            reader: None,
        })
    }

    fn endian(&self) -> Endian {
        self.elf.endian
    }

    fn describe(&self) -> String {
        self.elf.describe()
    }

    fn inspect(&mut self, p: &Patcher, ctx: &mut Ctx) {
        self.env = env::detect(&self.elf, p);
        ctx.set_env(self.env);
        self.reader = run_time_reader(&self.elf, p);
        appimage(&self.elf, p, ctx);
        // Forced section headers take every unloaded section with them.
        let headers_forced = ctx.forced(PassId::ElfSectionHeaders);
        if self.elf.shdrs.iter().any(|s| s.name == b".rustc") {
            ctx.toolchain(Toolchain::Rust);
            const WHAT: &str = crate::rust::METADATA;
            if !headers_forced && self.reader == Some(Reader::ProcMacro) {
                ctx.residue(WHAT, "rustc loads this proc-macro library and reads it");
            } else if !headers_forced && !ctx.on(PassId::ElfRustMetadata) {
                ctx.kept(PassId::ElfRustMetadata, WHAT, None);
            }
        }
        if self.elf.shdrs.iter().any(|s| s.name == b".dep-v0") {
            ctx.toolchain(Toolchain::Rust);
            if !headers_forced && !ctx.on(PassId::RustAuditData) {
                ctx.kept(PassId::RustAuditData, crate::rust::AUDIT, None);
            }
        }
    }

    /// In place, while the section headers still describe the file.
    fn in_place(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        dynamic::run(&self.elf, self.env, p, ctx)?;
        let deferred = notes::run(&self.elf, p, ctx)?;
        self.build_id = (!deferred.is_empty()).then_some(deferred);
        gdb_scripts(&self.elf, p, ctx)
    }

    fn readonly_ranges(&self, p: &Patcher) -> Vec<Range<usize>> {
        readonly_ranges(&self.elf, p)
    }

    /// Executable sections. Without section headers nothing is claimed: an executable segment
    /// may hold read-only data too.
    fn code_ranges(&self, _p: &Patcher) -> Vec<Range<usize>> {
        self.elf
            .shdrs
            .iter()
            .filter(|s| s.flags & parse::SHF_EXECINSTR != 0)
            .map(|s| s.data.clone())
            .collect()
    }

    /// The `Go` build ID notes the loader maps, and `.go.buildinfo` (or, without section
    /// headers, the first writable segment, where the linker puts it).
    fn appended(&self, at: usize) -> bool {
        let elf = &self.elf;
        at as u64 >= elf.image_end()
            && !elf
                .shdrs
                .iter()
                .any(|s| s.sh_type != parse::SHT_NOBITS && s.data.contains(&at))
    }

    fn go_places(&self, p: &Patcher) -> GoPlaces {
        let elf = &self.elf;
        let data = match elf.shdrs.iter().find(|s| s.name == b".go.buildinfo") {
            Some(s) => Some(s.data.clone()),
            None if elf.shdrs.is_empty() => elf
                .phdrs
                .iter()
                .find(|ph| ph.p_type == PT_LOAD && ph.flags & PF_W != 0)
                .map(|ph| ph.data.clone()),
            None => None,
        };
        GoPlaces {
            notes: notes::loaded_notes(elf, p)
                .into_iter()
                .filter(|n| n.name == b"Go" && n.ntype == 4)
                .map(|n| n.desc)
                .collect(),
            text: None,
            data,
        }
    }

    /// Unloaded sections, the section header table and appended data.
    fn rebuild(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
        let plan = sections::SectionPlan::new(&self.elf, p.bytes(), ctx, self.env, self.reader);
        if plan.drops_headers() && self.env.is_android() {
            ctx.warn(
                "Android's linker refuses to load a library without section headers (\"has no section headers\"), and reads them when it starts a program itself (linker64 <program>)",
            );
        }
        let preserved = plan.apply(&self.elf, p, ctx)?;
        // A build-id after the prefix may have moved with the tail; finalize finds it again.
        if let Some(descs) = &mut self.build_id {
            descs.retain(|d| d.end <= preserved);
        }
        Ok(preserved)
    }

    fn finalize(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        if let Some(descs) = self.build_id.take() {
            notes::finalize_build_id(p, ctx, &descs)?;
        }
        Ok(())
    }

    fn residue(&self, ctx: &mut Ctx) {
        ctx.required(
            "PT_INTERP, DT_NEEDED and symbol version requirements",
            "required by the dynamic loader",
        );
        ctx.required(
            "dynamic symbol names (.dynsym)",
            "required for dynamic linking",
        );
        ctx.required(
            ".eh_frame and exception tables",
            "required for unwinding and exceptions",
        );
    }

    /// Android's linker refuses files that fail its checks. Judge all-strip's edit, not the
    /// input: an input that already fails gets a warning, not a refusal.
    fn check_output(
        env: Option<Env>,
        input: &[u8],
        output: &[u8],
        _: &[Range<usize>],
    ) -> Result<Option<String>> {
        if !env.is_some_and(Env::is_android) {
            return Ok(None);
        }
        let Some(why) = bionic_problem(output) else {
            return Ok(None);
        };
        if bionic_problem(input).is_none() {
            return Err(Error::Validation(format!(
                "Android's linker would refuse the output: {why}"
            )));
        }
        Ok(Some(format!(
            "Android's linker refuses this file (it did before stripping): {why}"
        )))
    }
}

/// Executable segment (`p_flags`).
const PF_X: u32 = 1;
/// Writable segment (`p_flags`).
const PF_W: u32 = 2;

/// File ranges of loaded, read-only, non-executable data (where string literals live).
fn readonly_ranges(elf: &Elf, p: &Patcher) -> Vec<Range<usize>> {
    let skip: &[&[u8]] = &[
        b".eh_frame",
        b".eh_frame_hdr",
        b".gcc_except_table",
        b".interp",
    ];
    if !elf.shdrs.is_empty() {
        return elf
            .shdrs
            .iter()
            .filter(|s| {
                s.sh_type == SHT_PROGBITS
                    && s.alloc()
                    && s.flags & (SHF_WRITE | SHF_EXECINSTR) == 0
                    && !skip.contains(&s.name.as_slice())
            })
            .map(|s| s.data.clone())
            .collect();
    }
    // Without section headers: read-only, non-executable PT_LOAD segments, minus the headers
    // and everything the loader itself reads (interpreter path, dynamic section, notes and the
    // dynamic string table with DT_NEEDED and DT_RUNPATH).
    let headers_end = (elf.phoff + elf.phentsize * elf.phdrs.len() as u64) as usize;
    let mut holes: Vec<Range<usize>> = elf
        .phdrs
        .iter()
        .filter(|ph| matches!(ph.p_type, PT_INTERP | PT_DYNAMIC | PT_NOTE))
        .map(|ph| ph.data.clone())
        .collect();
    holes.extend(dynamic::dynstr_range(elf, p));
    let loads: Vec<Range<usize>> = elf
        .phdrs
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD && ph.flags & (PF_X | PF_W) == 0)
        .map(|ph| ph.data.start.max(headers_end)..ph.data.end)
        // A segment that ends inside the headers has no data after them.
        .filter(|r| r.start < r.end)
        .collect();
    crate::bytes::subtract(&loads, &holes)
}
