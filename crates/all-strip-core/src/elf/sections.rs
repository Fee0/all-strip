//! Removal of unloaded sections, the section header table and trailing data.
//!
//! Everything up to the end of the loaded image keeps its position byte for byte. Only the
//! tail (unloaded sections, `.shstrtab`, the section header table, appended data) is rebuilt.
//!
//! [`SectionPlan::new`] decides from the headers and the configuration; [`SectionPlan::apply`]
//! carries the decision out.

use std::ops::Range;

use super::Reader;
use super::parse::{
    Elf, SHF_INFO_LINK, SHN_LORESERVE, SHT_DYNSYM, SHT_GROUP, SHT_NOBITS, SHT_NULL, SHT_REL,
    SHT_RELA, SHT_SYMTAB, SHT_SYMTAB_SHNDX, Shdr,
};
use crate::bytes::align_up;
use crate::config::Config;
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::{Result, malformed};
use crate::pass::PassId;
use crate::patcher::Patcher;

/// The pass that owns an unloaded section.
fn classify(name: &[u8], sh_type: u32) -> PassId {
    let starts = |p: &[u8]| name.starts_with(p);
    if sh_type == SHT_SYMTAB
        || sh_type == SHT_SYMTAB_SHNDX
        || name == b".symtab"
        || name == b".strtab"
    {
        PassId::ElfSymtab
    } else if starts(b".debug")
        || starts(b".zdebug")
        || starts(b".rel.debug")
        || starts(b".rela.debug")
        || name == b".gdb_index"
        || starts(b".stab")
        || name == b".line"
    {
        PassId::ElfDebug
    } else if name == b".comment" {
        PassId::ElfComment
    } else if name == b".gnu_debuglink" || name == b".gnu_debugaltlink" {
        PassId::ElfDebuglink
    } else if name == b".GCC.command.line"
        || starts(b".gnu.build.attributes")
        || starts(b".annobin")
    {
        PassId::ElfBuildFlags
    } else if name == b".note.gnu.build-id" {
        PassId::ElfBuildId
    } else if name == b".note.package" {
        PassId::ElfPackageNote
    } else if name == b".rustc" {
        PassId::ElfRustMetadata
    } else if name == b".dep-v0" {
        PassId::RustAuditData
    } else {
        PassId::ElfOtherNonalloc
    }
}

/// Whether an unloaded section `elf.other-nonalloc` would remove is toolchain metadata. Any
/// other section may be a program's own payload, read back from its file through the section
/// headers: PyInstaller's `pydata` (added with `objcopy --add-section`), staticx's
/// `.staticx.archive`. GNU strip keeps sections it does not know for the same reason.
fn is_toolchain_metadata(name: &[u8], sh_type: u32) -> bool {
    const SHT_NOTE: u32 = 7;
    const SHT_GNU_ATTRIBUTES: u32 = 0x6fff_fff5;
    /// SHT_ARM_ATTRIBUTES, SHT_RISCV_ATTRIBUTES, SHT_MSP430_ATTRIBUTES.
    const SHT_PROC_ATTRIBUTES: u32 = 0x7000_0003;
    const NAMES: [&[u8]; 11] = [
        b".gnu_debugdata",
        b".gnu.prelink_undo",
        b".gnu.attributes",
        b".ARM.attributes",
        b".riscv.attributes",
        b".llvm_addrsig",
        b".llvmbc",
        b".llvmcmd",
        b".ctf",
        b".pdr",
        b".ident",
    ];
    const PREFIXES: [&[u8]; 8] = [
        b".note",
        b".gnu.warning",
        b".gnu.lto_",
        b".llvm.",
        b".llvm_",
        b".BTF",
        b".mdebug",
        b".SUNW",
    ];
    matches!(sh_type, SHT_NOTE | SHT_GNU_ATTRIBUTES | SHT_PROC_ATTRIBUTES)
        || (0x6fff_4c00..=0x6fff_4cff).contains(&sh_type) // SHT_LLVM_*
        || NAMES.contains(&name)
        || PREFIXES.iter().any(|p| name.starts_with(p))
}

fn is_reloc(s: &Shdr) -> bool {
    s.sh_type == SHT_REL || s.sh_type == SHT_RELA
}

fn in_fixed(s: &Shdr, fixed_end: usize) -> bool {
    s.data.start < fixed_end && !s.data.is_empty()
}

/// What the section passes will do, decided from the headers and the configuration before any
/// byte changes.
#[derive(Debug)]
pub(super) struct SectionPlan {
    /// End of the loaded image, extended over sections that start inside it: the preserved
    /// prefix.
    fixed_end: usize,
    /// Passes that cannot do (all of) their work, with the reason, in report order.
    skips: Vec<(PassId, String)>,
    /// Checks a forced pass went past, with their reason.
    forced: Vec<(PassId, String)>,
    /// Appended data stays (elf.trailing-data is off).
    kept_trailing: bool,
    action: Action,
}

#[derive(Debug)]
enum Action {
    /// Nothing changes.
    Keep,
    /// No section headers: only the appended data from this offset goes.
    CutTrailing(usize),
    /// Appended data keeps its offset: these sections' data and header entries become zeros,
    /// each reported under its pass.
    ZeroInPlace(Vec<(usize, PassId)>),
    /// The tail is rebuilt from the kept sections.
    Rebuild(Rebuild),
}

#[derive(Debug)]
struct Rebuild {
    /// Per section: removed.
    remove: Vec<bool>,
    /// Old section index to new.
    map: Vec<Option<u32>>,
    /// No kept section changes its index.
    identity: bool,
    /// The section header table and .shstrtab go.
    drop_headers: bool,
    /// The section header table lies inside the loaded image and is rewritten there.
    table_in_image: bool,
    /// Removed sections other than .shstrtab, with the pass reported for each.
    removals: Vec<(usize, PassId)>,
    /// Data after everything the headers describe.
    trailing: Range<usize>,
    /// Bytes of data between the sections after the image, which the rebuild drops.
    gaps: usize,
    drop_trailing: bool,
}

impl SectionPlan {
    /// `reader` names a program that reads this file's sections at run time (a Qt plugin
    /// loader, rustc loading a proc-macro); their headers and .rustc then stay.
    pub(super) fn new(
        elf: &Elf,
        data: &[u8],
        cfg: &Config,
        env: Env,
        reader: Option<Reader>,
    ) -> SectionPlan {
        let len = data.len();
        let image_end = elf.image_end() as usize;
        let n = elf.shdrs.len();
        let has_headers = n > 0;
        let mut skips: Vec<(PassId, String)> = Vec::new();
        let mut forced: Vec<(PassId, String)> = Vec::new();

        // Sections that start inside the image keep their place; the preserved prefix extends to
        // cover them completely, and with them any section that starts inside one of them (in
        // order of offset, so a chain of overlapping sections is covered in one sweep).
        let mut fixed_end = image_end;
        let mut by_start: Vec<&Range<usize>> = elf
            .shdrs
            .iter()
            .skip(1)
            .map(|s| &s.data)
            .filter(|d| !d.is_empty())
            .collect();
        by_start.sort_by_key(|d| d.start);
        for d in by_start {
            if d.start >= fixed_end {
                break;
            }
            fixed_end = fixed_end.max(d.end);
        }
        // A section in the preserved prefix that no segment covers (between the segments of a
        // file patchelf grew, or before RISC-V's unloaded attributes segment) can still go:
        // its bytes are zeroed where they are.
        let in_segment = |s: &Shdr| {
            elf.phdrs
                .iter()
                .any(|ph| ph.data.start < s.data.end && s.data.start < ph.data.end)
        };
        let removable = |s: &Shdr| !in_fixed(s, fixed_end) || !in_segment(s);
        // Which unloaded sections the enabled passes remove.
        let mut remove = vec![false; n];
        let mut stuck: Vec<String> = Vec::new();
        // Unknown sections that stay: the program may read them through the section headers.
        let mut payloads: Vec<String> = Vec::new();
        for (i, s) in elf.shdrs.iter().enumerate().skip(1) {
            if s.alloc() || s.sh_type == SHT_NULL || i == elf.shstrndx {
                continue;
            }
            let pass = classify(&s.name, s.sh_type);
            if !cfg.on(pass) {
                continue;
            }
            let name = String::from_utf8_lossy(&s.name).into_owned();
            // Without its section headers rustc cannot read it anyway.
            if pass == PassId::ElfRustMetadata
                && reader == Some(Reader::ProcMacro)
                && !(cfg.on(PassId::ElfSectionHeaders) && cfg.forced(PassId::ElfSectionHeaders))
            {
                skips.push((pass, format!("{} reads it", Reader::ProcMacro)));
                continue;
            }
            if pass == PassId::ElfOtherNonalloc && !is_toolchain_metadata(&s.name, s.sh_type) {
                let why = format!(
                    "{name} is no toolchain section, and a program can read its own sections through the section headers (PyInstaller's pydata, staticx's .staticx.archive)"
                );
                if !cfg.forced(pass) {
                    skips.push((pass, format!("{why} (force the pass to remove it)")));
                    payloads.push(name);
                    continue;
                }
                forced.push((pass, why));
            }
            if !removable(s) {
                stuck.push(format!("{name} ({pass})"));
                continue;
            }
            remove[i] = true;
        }
        // Unloaded relocation sections go with the section they relocate.
        for (i, s) in elf.shdrs.iter().enumerate() {
            if is_reloc(s)
                && !s.alloc()
                && removable(s)
                && remove.get(s.info as usize) == Some(&true)
            {
                remove[i] = true;
            }
        }
        // Keep anything a kept section links to.
        loop {
            let mut again = false;
            for (i, s) in elf.shdrs.iter().enumerate() {
                if remove[i] || i == 0 {
                    continue;
                }
                let link = s.link as usize;
                // A loaded section's link to an unloaded one becomes 0, as GNU strip makes it
                // (static glibc's .rela.plt names .symtab): the loader never reads sh_link.
                if link > 0 && link < n && remove[link] && s.alloc() && !elf.shdrs[link].alloc() {
                    continue;
                }
                if link > 0 && link < n && remove[link] {
                    remove[link] = false;
                    again = true;
                    skips.push((
                        classify(&elf.shdrs[link].name, elf.shdrs[link].sh_type),
                        format!(
                            "{} kept: referenced by {}",
                            String::from_utf8_lossy(&elf.shdrs[link].name),
                            String::from_utf8_lossy(&s.name)
                        ),
                    ));
                }
            }
            if !again {
                break;
            }
        }
        for s in stuck {
            skips.push((
                PassId::ElfOtherNonalloc,
                format!("{s} lies inside the loaded image; left in place"),
            ));
        }

        // Section headers. Go places the table inside the first loaded segment; there it is
        // rewritten or zeroed in place (nothing reads it at run time).
        let table_len = (elf.shentsize * n as u64) as usize;
        let table_in_image = has_headers && (elf.shoff as usize) < fixed_end;
        // Data after everything the headers describe: appended payloads.
        let mut covered_end = fixed_end;
        for s in &elf.shdrs {
            covered_end = covered_end.max(s.data.end);
        }
        if has_headers {
            covered_end = covered_end.max(elf.shoff as usize + table_len);
        }
        let covered_end = covered_end.min(len);
        let trailing = covered_end..len;
        // Bytes after the image that neither a section nor the header table covers, and that
        // are not padding: a rebuild would drop them, so they count as appended data.
        let mut spans: Vec<Range<usize>> = elf
            .shdrs
            .iter()
            .filter(|s| s.sh_type != SHT_NOBITS)
            .map(|s| s.data.clone())
            .collect();
        if has_headers {
            let at = (elf.shoff as usize).min(len);
            spans.push(at..(at + table_len).min(len));
        }
        spans.sort_by_key(|r| r.start);
        let mut gaps = 0;
        let mut at = fixed_end;
        for r in spans
            .into_iter()
            .chain(std::iter::once(covered_end..covered_end))
        {
            let end = r.start.min(covered_end);
            if end > at && data[at..end].iter().any(|&b| b != 0) {
                gaps += end - at;
            }
            at = at.max(r.end);
        }
        let drop_trailing = (!trailing.is_empty() || gaps > 0) && cfg.on(PassId::ElfTrailingData);
        // Appended data that stays must keep its offset: self-extracting programs and AppImages
        // find it from the end of the section header table or by absolute offsets.
        let keep_layout = (!trailing.is_empty() || gaps > 0) && !drop_trailing;
        let plan = |skips, forced, action| SectionPlan {
            fixed_end,
            skips,
            forced,
            kept_trailing: keep_layout,
            action,
        };

        if !has_headers {
            // Nothing to rebuild; only the appended data can go.
            let action = if drop_trailing {
                Action::CutTrailing(trailing.start)
            } else {
                Action::Keep
            };
            return plan(skips, forced, action);
        }

        let mut drop_headers = false;
        if cfg.on(PassId::ElfSectionHeaders) {
            let pass = PassId::ElfSectionHeaders;
            const FORCE: &str = " (force the pass to remove them)";
            let decline: Option<(String, &str)> = if env.is_android() {
                Some((
                    "Android: bionic's linker refuses libraries without section headers, and reads them when it starts a program itself".into(),
                    FORCE,
                ))
            } else if let Some(reader) = reader {
                Some((format!("{reader} reads the sections through them"), FORCE))
            } else if !cfg.on(PassId::ElfRustMetadata)
                && elf.shdrs.iter().any(|s| s.name == b".rustc")
            {
                Some((
                    ".rustc stays (elf.rust-metadata is off), and rustc finds it through them"
                        .into(),
                    FORCE,
                ))
            } else if !cfg.on(PassId::RustAuditData)
                && elf.shdrs.iter().any(|s| s.name == b".dep-v0" && !s.alloc())
            {
                Some((
                    ".dep-v0 stays (rust.audit-data is off), and the tools that read it find it through them"
                        .into(),
                    FORCE,
                ))
            } else if let Some(name) = payloads.first() {
                Some((
                    format!("{name} stays, and the program would find it through them"),
                    FORCE,
                ))
            } else if elf.is_library() && !matches!(env, Env::Glibc | Env::Musl) {
                Some((
                    format!(
                        "shared library for {env}: whether its loader needs the section headers is not known"
                    ),
                    FORCE,
                ))
            } else if keep_layout {
                Some((
                    "data no section covers (appended or between sections) would move".into(),
                    " (enable elf.trailing-data to remove it, or force this pass)",
                ))
            } else {
                None
            };
            match decline {
                Some((why, hint)) if !cfg.forced(pass) => {
                    skips.push((pass, format!("{why}{hint}")))
                }
                Some((why, _)) => {
                    forced.push((pass, why));
                    drop_headers = true;
                }
                None => drop_headers = true,
            }
        }
        if drop_headers {
            // Without headers nothing can reach unloaded sections; they all go.
            // That includes a loaded section no segment covers: nothing loads it.
            for (i, s) in elf.shdrs.iter().enumerate().skip(1) {
                let unloaded = !s.alloc() || (!s.data.is_empty() && !in_segment(s));
                if unloaded && removable(s) {
                    remove[i] = true;
                }
            }
        }
        if table_in_image && elf.shoff as usize + table_len > fixed_end {
            skips.push((
                PassId::ElfSectionHeaders,
                "the section header table straddles the end of the loaded image".into(),
            ));
            return plan(skips, forced, Action::Keep);
        }

        let any_removed = remove.iter().any(|&r| r);
        if !any_removed && !drop_headers && !drop_trailing {
            return plan(skips, forced, Action::Keep);
        }
        if keep_layout && !drop_headers {
            let zero = (0..n)
                .filter(|&i| remove[i] && i != elf.shstrndx)
                .map(|i| (i, classify(&elf.shdrs[i].name, elf.shdrs[i].sh_type)))
                .collect();
            return plan(skips, forced, Action::ZeroInPlace(zero));
        }

        // Index map for kept sections.
        let mut map: Vec<Option<u32>> = vec![None; n];
        let mut next = 0u32;
        for i in 0..n {
            if !remove[i] {
                map[i] = Some(next);
                next += 1;
            }
        }
        let identity = (0..n).all(|i| remove[i] || map[i] == Some(i as u32));
        if !drop_headers && !identity {
            if let Some(s) = elf
                .shdrs
                .iter()
                .enumerate()
                .find(|(i, s)| !remove[*i] && s.sh_type == SHT_GROUP)
                .map(|x| x.1)
            {
                skips.push((
                    PassId::ElfOtherNonalloc,
                    format!(
                        "section group {} would need renumbering; sections not removed",
                        String::from_utf8_lossy(&s.name)
                    ),
                ));
                return plan(skips, forced, Action::Keep);
            }
        }

        let removals = elf
            .shdrs
            .iter()
            .enumerate()
            .filter(|&(i, _)| remove[i] && i != elf.shstrndx)
            .map(|(i, s)| {
                let pass = classify(&s.name, s.sh_type);
                if drop_headers && !cfg.on(pass) {
                    (i, PassId::ElfSectionHeaders)
                } else {
                    (i, pass)
                }
            })
            .collect();
        plan(
            skips,
            forced,
            Action::Rebuild(Rebuild {
                remove,
                map,
                identity,
                drop_headers,
                table_in_image,
                removals,
                trailing,
                gaps,
                drop_trailing,
            }),
        )
    }

    /// Whether the plan removes the section header table.
    pub(super) fn drops_headers(&self) -> bool {
        matches!(&self.action, Action::Rebuild(r) if r.drop_headers)
    }

    /// Carries out the plan. Returns the end of the preserved prefix.
    pub(super) fn apply(self, elf: &Elf, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
        for (pass, reason) in self.skips {
            ctx.skip(pass, reason);
        }
        for (pass, reason) in self.forced {
            ctx.overridden(pass, reason);
        }
        if self.kept_trailing {
            ctx.kept(
                PassId::ElfTrailingData,
                "data appended after the image",
                None,
            );
        }
        let fixed_end = self.fixed_end;
        match self.action {
            Action::Keep => {}
            Action::CutTrailing(at) => {
                ctx.change(
                    PassId::ElfTrailingData,
                    "removed data appended after the image",
                    p.len() - at,
                );
                p.replace_tail(at, &[]);
            }
            Action::ZeroInPlace(sections) => {
                for (i, pass) in sections {
                    let s = &elf.shdrs[i];
                    let mut n = 0;
                    n += p.zero(s.data.clone())?;
                    let at = elf.shoff as usize + i * elf.shentsize as usize;
                    n += p.zero(at..at + elf.shentsize as usize)?;
                    ctx.change(
                        pass,
                        format!(
                            "zeroed {} in place (appended data keeps its offset)",
                            String::from_utf8_lossy(&s.name)
                        ),
                        n,
                    );
                }
            }
            Action::Rebuild(r) => r.apply(elf, p, ctx, fixed_end)?,
        }
        Ok(fixed_end)
    }
}

impl Rebuild {
    fn apply(self, elf: &Elf, p: &mut Patcher, ctx: &mut Ctx, fixed_end: usize) -> Result<()> {
        let Rebuild {
            remove,
            map,
            identity,
            drop_headers,
            table_in_image,
            removals,
            trailing,
            gaps,
            drop_trailing,
        } = self;
        let n = elf.shdrs.len();
        let table_len = (elf.shentsize * n as u64) as usize;
        const SHN_ABS: u32 = 0xfff1;
        let remap = |idx: u32| -> u32 {
            if idx == 0 || idx >= SHN_LORESERVE || idx as usize >= n {
                idx
            } else {
                map[idx as usize].unwrap_or(0)
            }
        };

        for (i, pass) in removals {
            let s = &elf.shdrs[i];
            // In the preserved prefix (outside every segment): zeroed where it is.
            if in_fixed(s, fixed_end) {
                p.zero(s.data.clone())?;
            }
            ctx.change(
                pass,
                format!("removed {}", String::from_utf8_lossy(&s.name)),
                s.size.max(1) as usize,
            );
        }

        // .dynsym section indices are patched in place when the numbering changes (without
        // headers the old indices stay: nothing can resolve them). A dynamic symbol defined in
        // a removed section (rustc's `rust_metadata_*` in .rustc) moves to .shstrtab, another
        // unloaded section: the loader still sees it defined and not absolute (glibc adds the
        // load address to every defined symbol but an SHN_ABS one, and skips a symbol with
        // value 0 unless it is absolute).
        let ent = if elf.wide { 24 } else { 16 };
        let shndx_at = if elf.wide { 6 } else { 14 };
        let str_idx = map.get(elf.shstrndx).copied().flatten().unwrap_or(0);
        if !drop_headers && !identity {
            for s in elf.shdrs.iter().filter(|s| s.sh_type == SHT_DYNSYM) {
                for k in 0..(s.size as usize / ent) {
                    let at = (s.offset as usize).saturating_add(k * ent + shndx_at);
                    let old = u32::from(p.u16(at)?);
                    let gone = old != 0
                        && (old as usize) < n
                        && old < SHN_LORESERVE
                        && remove[old as usize];
                    let new = if gone && str_idx != 0 && str_idx < SHN_LORESERVE {
                        str_idx
                    } else if gone {
                        SHN_ABS
                    } else {
                        remap(old)
                    };
                    if new != old {
                        p.set_u16(at, new as u16)?;
                    }
                }
            }
            // A kept .symtab in the preserved prefix stays where it is; the tail loop below
            // renumbers only the ones it moves.
            for (i, s) in elf.shdrs.iter().enumerate() {
                if remove[i] || s.sh_type != SHT_SYMTAB || !in_fixed(s, fixed_end) {
                    continue;
                }
                for k in 0..s.data.len() / ent {
                    let at = s.data.start + k * ent + shndx_at;
                    let old = u32::from(p.u16(at)?);
                    let new = remap(old);
                    if new != old {
                        p.set_u16(at, new as u16)?;
                    }
                }
            }
        }

        // Build the tail. It is read straight from the patcher: everything it takes lies at or
        // after `fixed_end`, and every header edit below lies before it.
        let endian = p.endian();
        let src = p.bytes();
        let mut tail: Vec<u8> = Vec::new();
        let pos = |tail: &Vec<u8>| (fixed_end + tail.len()) as u64;
        let count = map.iter().flatten().count() as u64;
        let headers = if drop_headers {
            None
        } else {
            let mut order: Vec<usize> = (1..n)
                .filter(|&i| !remove[i] && i != elf.shstrndx)
                .collect();
            order.sort_by_key(|&i| elf.shdrs[i].offset);
            let mut placed: Vec<Option<u64>> = vec![None; n];
            for i in order {
                let s = &elf.shdrs[i];
                // A loaded section outside every segment moves with the tail like any other.
                if in_fixed(s, fixed_end) || (s.alloc() && s.data.is_empty()) {
                    continue;
                }
                if s.sh_type == SHT_NOBITS {
                    placed[i] = Some(pos(&tail));
                    continue;
                }
                let align = s.addralign.max(1);
                let at = align_up(pos(&tail), align);
                tail.resize((at - fixed_end as u64) as usize, 0);
                placed[i] = Some(at);
                // A moved section keeps its size field, so all of its data must be there.
                if s.data.len() as u64 != s.size {
                    return Err(malformed(
                        "ELF",
                        format!(
                            "section {} extends past the end of the file",
                            String::from_utf8_lossy(&s.name)
                        ),
                    ));
                }
                let start = tail.len();
                tail.extend_from_slice(&src[s.data.clone()]);
                if s.sh_type == SHT_SYMTAB && !identity {
                    for k in 0..((tail.len() - start) / ent) {
                        let at = start + k * ent + shndx_at;
                        let new = remap(u32::from(endian.u16(&tail, at)?));
                        tail[at..at + 2].copy_from_slice(&endian.bytes_u16(new as u16));
                    }
                }
            }
            // .shstrtab with only the kept names.
            let mut strtab = vec![0u8];
            let mut name_offs = vec![0u32; n];
            for i in 0..n {
                if remove[i] {
                    continue;
                }
                let name = &elf.shdrs[i].name;
                if name.is_empty() {
                    continue;
                }
                let found =
                    crate::bytes::find_iter(&strtab, &[name.as_slice(), b"\0"].concat()).next();
                name_offs[i] = match found {
                    Some(o) if o == 0 || strtab[o - 1] == 0 => o as u32,
                    _ => {
                        let o = strtab.len() as u32;
                        strtab.extend_from_slice(name);
                        strtab.push(0);
                        o
                    }
                };
            }
            let strtab_at = pos(&tail);
            tail.extend_from_slice(&strtab);
            let shoff = if table_in_image {
                elf.shoff
            } else {
                let shalign = if elf.wide { 8 } else { 4 };
                let at = align_up(pos(&tail), shalign);
                tail.resize((at - fixed_end as u64) as usize, 0);
                at
            };
            let mut table = Vec::with_capacity(table_len);
            for i in (0..n).filter(|&i| !remove[i]) {
                let mut s = elf.shdrs[i].clone();
                s.name_off = name_offs[i];
                if i == 0 {
                    // Extended numbering lives in section 0.
                    s.size = if count >= u64::from(SHN_LORESERVE) {
                        count
                    } else {
                        0
                    };
                    s.link = if str_idx >= SHN_LORESERVE { str_idx } else { 0 };
                } else if i == elf.shstrndx {
                    s.offset = strtab_at;
                    s.size = strtab.len() as u64;
                } else if let Some(at) = placed[i] {
                    s.offset = at;
                }
                if i != 0 {
                    s.link = remap(s.link);
                    if s.flags & SHF_INFO_LINK != 0 || is_reloc(&s) {
                        s.info = remap(s.info);
                    }
                }
                table.extend_from_slice(&s.to_bytes(endian, elf.wide));
            }
            if !table_in_image {
                tail.extend_from_slice(&table);
            }
            Some((shoff, table))
        };
        if !drop_trailing {
            tail.extend_from_slice(&src[trailing.clone()]);
        }

        let h = elf.hdr();
        match headers {
            Some((shoff, table)) => {
                if table_in_image {
                    // Fewer entries in the same place; the freed slots are zeroed.
                    let at = elf.shoff as usize;
                    p.overwrite(at, &table)?;
                    p.zero(at + table.len()..at + table_len)?;
                }
                p.set_word(h.shoff, shoff, elf.wide)?;
                let shnum = if count >= u64::from(SHN_LORESERVE) {
                    0
                } else {
                    count as u16
                };
                p.set_u16(h.shnum, shnum)?;
                let shstrndx = if str_idx >= SHN_LORESERVE {
                    0xffff
                } else {
                    str_idx as u16
                };
                p.set_u16(h.shstrndx, shstrndx)?;
            }
            None => {
                p.set_word(h.shoff, 0, elf.wide)?;
                p.set_u16(h.shnum, 0)?;
                p.set_u16(h.shstrndx, 0)?;
                p.set_u16(h.shentsize, 0)?;
                if table_in_image {
                    let at = elf.shoff as usize;
                    p.zero(at..at + table_len)?;
                }
                ctx.change(
                    PassId::ElfSectionHeaders,
                    "removed the section header table and .shstrtab",
                    table_len,
                );
            }
        }
        if drop_trailing {
            ctx.change(
                PassId::ElfTrailingData,
                "removed data appended after the image",
                trailing.len(),
            );
            ctx.change(
                PassId::ElfTrailingData,
                "removed data between sections that no section covers",
                gaps,
            );
        }

        // The prefix comes from the patcher so it includes the recorded header edits.
        p.replace_tail(fixed_end, &tail);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, SectionPlan, classify};
    use crate::config::{Config, Preset};
    use crate::elf::parse::Elf;
    use crate::env::Env;
    use crate::pass::PassId;

    fn fixture(rel: &str) -> Vec<u8> {
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin");
        std::fs::read(root.join(rel)).unwrap()
    }

    /// Appended data keeps the layout: sections are zeroed in place and the headers stay, with
    /// the reason recorded; with elf.trailing-data the tail is rebuilt without headers.
    #[test]
    fn appended_data_decides_the_layout() {
        let mut data = fixture("elf/hello");
        data.extend_from_slice(b"PAYLOAD");
        let elf = Elf::parse(&data).unwrap();
        let plan = SectionPlan::new(
            &elf,
            &data,
            &Config::preset(Preset::Default),
            Env::Unknown,
            None,
        );
        assert!(matches!(&plan.action, Action::ZeroInPlace(s) if !s.is_empty()));
        assert!(
            plan.skips
                .iter()
                .any(|(p, _)| *p == PassId::ElfSectionHeaders)
        );

        let mut cfg = Config::preset(Preset::Default);
        cfg.enable("elf.trailing-data").unwrap();
        let plan = SectionPlan::new(&elf, &data, &cfg, Env::Unknown, None);
        let Action::Rebuild(r) = &plan.action else {
            panic!("expected a rebuild: {plan:?}")
        };
        assert!(r.drop_headers && r.drop_trailing);
        assert_eq!(r.trailing.len(), b"PAYLOAD".len());
    }

    #[test]
    fn classification() {
        assert_eq!(classify(b".symtab", 2), PassId::ElfSymtab);
        assert_eq!(classify(b".strtab", 3), PassId::ElfSymtab);
        assert_eq!(classify(b".debug_info", 1), PassId::ElfDebug);
        assert_eq!(classify(b".zdebug_line", 1), PassId::ElfDebug);
        assert_eq!(classify(b".comment", 1), PassId::ElfComment);
        assert_eq!(classify(b".gnu_debuglink", 1), PassId::ElfDebuglink);
        assert_eq!(classify(b".GCC.command.line", 1), PassId::ElfBuildFlags);
        assert_eq!(classify(b".gnu_debugdata", 1), PassId::ElfOtherNonalloc);
    }
}
