//! Which loader runs an ELF file, and the checks Android's linker makes on what it loads.

use super::parse::{Elf, PT_DYNAMIC, PT_INTERP, SHT_DYNAMIC, SHT_STRTAB};
use super::{dynamic, notes};
use crate::bytes::cstr;
use crate::env::Env;
use crate::error::{Error, Result};
use crate::patcher::Patcher;

/// `.note.android.ident`: name "Android", type 1, descriptor starting with the API level.
const NT_ANDROID_IDENT: u32 = 1;
const NT_GNU_ABI_TAG: u32 = 1;
const ELFOSABI_FREEBSD: u8 = 9;

/// Detects the environment from, in order: the NDK's Android note, the program interpreter,
/// the C library among the DT_NEEDED entries, glibc's ABI tag note and the OS/ABI byte.
pub(super) fn detect(elf: &Elf, p: &Patcher) -> Env {
    let notes = notes::loaded_notes(elf, p);
    if let Some(n) = notes
        .iter()
        .find(|n| n.name == b"Android" && n.ntype == NT_ANDROID_IDENT)
    {
        let api = (n.desc.len() >= 4)
            .then(|| p.u32(n.desc.start).ok())
            .flatten();
        return Env::Android { api };
    }
    if let Some(ph) = elf.phdrs.iter().find(|ph| ph.p_type == PT_INTERP) {
        let interp = cstr(p.bytes(), ph.data.start, ph.data.end).unwrap_or_default();
        return from_interp(interp);
    }
    let needed = dynamic::needed(elf, p);
    let has = |f: &dyn Fn(&[u8]) -> bool| needed.iter().any(|n| f(n));
    if has(&|n| n == b"libc.so.6") {
        Env::Glibc
    } else if has(&|n| n.starts_with(b"libc.musl-")) {
        Env::Musl
    } else if has(&|n| n == b"libc.so.7") {
        Env::FreeBsd
    } else if notes
        .iter()
        .any(|n| n.name == b"GNU" && n.ntype == NT_GNU_ABI_TAG)
    {
        // glibc's crt1.o adds it, so static glibc programs carry it too.
        Env::Glibc
    } else if p.bytes().get(7) == Some(&ELFOSABI_FREEBSD) {
        Env::FreeBsd
    } else if !elf.is_library() && needed.is_empty() {
        Env::Static
    } else {
        // A library needing plain "libc.so" can be for musl or for Android.
        Env::Unknown
    }
}

fn from_interp(interp: &[u8]) -> Env {
    let base = interp.rsplit(|&b| b == b'/').next().unwrap_or(interp);
    if interp.starts_with(b"/system/bin/linker") {
        Env::Android { api: None }
    } else if base.starts_with(b"ld-musl-") {
        Env::Musl
    } else if base.starts_with(b"ld-linux") || base.starts_with(b"ld64.so.") || base == b"ld.so.1" {
        Env::Glibc
    } else if base.starts_with(b"ld-elf") {
        Env::FreeBsd
    } else {
        Env::Unknown
    }
}

/// The checks bionic's `ElfReader` makes before it loads a library (`VerifyElfHeader`,
/// `ReadSectionHeaders`, `ReadDynamicSection` in `linker/linker_phdr.cpp`), on a file that keeps
/// its section headers. A file without them was stripped on request, with a warning.
pub(crate) fn check_bionic(out: &[u8]) -> Result<()> {
    let elf = Elf::parse(out)?;
    if elf.shdrs.is_empty() {
        return Ok(());
    }
    let fail = |what: &str| {
        Err(Error::Validation(format!(
            "Android's linker would refuse the output: {what}"
        )))
    };
    if elf.shstrndx == 0 {
        return fail("e_shstrndx is 0");
    }
    let Some(dynamic) = elf.phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC) else {
        return Ok(());
    };
    let Some(sh) = elf.shdrs.iter().find(|s| s.sh_type == SHT_DYNAMIC) else {
        return fail(".dynamic section header missing");
    };
    if sh.offset != dynamic.offset || sh.size != dynamic.filesz {
        return fail(".dynamic section header does not match PT_DYNAMIC");
    }
    match elf.shdrs.get(sh.link as usize) {
        Some(l) if l.sh_type == SHT_STRTAB && sh.link != 0 => Ok(()),
        _ => fail(".dynamic section does not link to a string table"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpreters() {
        for (interp, env) in [
            (&b"/system/bin/linker64"[..], Env::Android { api: None }),
            (b"/system/bin/linker", Env::Android { api: None }),
            (b"/lib/ld-musl-x86_64.so.1", Env::Musl),
            (b"/lib/ld-musl-aarch64.so.1", Env::Musl),
            (b"/lib64/ld-linux-x86-64.so.2", Env::Glibc),
            (b"/lib/ld-linux-aarch64.so.1", Env::Glibc),
            (b"/lib/ld-linux.so.2", Env::Glibc),
            (b"/lib64/ld64.so.2", Env::Glibc),
            (b"/libexec/ld-elf.so.1", Env::FreeBsd),
            (b"/nix/store/x/lib/ld-linux-x86-64.so.2", Env::Glibc),
            (b"/opt/custom/loader", Env::Unknown),
        ] {
            assert_eq!(
                from_interp(interp),
                env,
                "{}",
                String::from_utf8_lossy(interp)
            );
        }
    }
}
