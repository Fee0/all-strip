//! Which loader runs an ELF file, and the checks Android's linker makes on what it loads.

use super::parse::{Elf, PT_DYNAMIC, PT_INTERP, SHT_DYNAMIC, SHT_STRTAB};
use super::{dynamic, notes};
use crate::bytes::cstr;
use crate::env::Env;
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

/// The first check of bionic's `ElfReader` that `d` fails, among those an edit to a file can
/// affect (`VerifyElfHeader`, `ReadSectionHeaders`, `ReadDynamicSection` in
/// `linker/linker_phdr.cpp`): a section header table with entries of the right size, a non-zero
/// `e_shstrndx`, and a `.dynamic` section header that matches `PT_DYNAMIC` and links to a string
/// table the file holds. A file without section headers passes: ustrip removes them only when
/// asked to by name, and warns. The other refusals concern data ustrip never edits.
pub(crate) fn bionic_problem(d: &[u8]) -> Option<String> {
    let elf = match Elf::parse(d) {
        Ok(elf) => elf,
        Err(e) => return Some(e.to_string()),
    };
    if elf.shdrs.is_empty() {
        return None;
    }
    if elf.shstrndx == 0 {
        return Some("e_shstrndx is 0".into());
    }
    let dynamic = elf.phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC)?;
    let Some(sh) = elf.shdrs.iter().find(|s| s.sh_type == SHT_DYNAMIC) else {
        return Some(".dynamic section header missing".into());
    };
    if sh.offset != dynamic.offset || sh.size != dynamic.filesz {
        return Some(".dynamic section header does not match PT_DYNAMIC".into());
    }
    match elf.shdrs.get(sh.link as usize) {
        Some(l) if sh.link != 0 && l.sh_type == SHT_STRTAB => (l.data.len() as u64 != l.size)
            .then(|| "the string table of .dynamic extends past the end of the file".into()),
        _ => Some(".dynamic section does not link to a string table".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Android library fixture with its .dynamic section header shifted by 8 bytes.
    fn android_lib(shift: u64) -> Vec<u8> {
        let mut d = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/bin/elf/android-libfix-aarch64.so"
        ))
        .unwrap();
        let le = |d: &[u8], at: usize, n: usize| {
            d[at..at + n]
                .iter()
                .rev()
                .fold(0u64, |v, &b| v << 8 | u64::from(b))
        };
        let (shoff, shnum) = (le(&d, 40, 8) as usize, le(&d, 60, 2) as usize);
        let at = (0..shnum)
            .map(|i| shoff + 64 * i)
            .find(|&at| le(&d, at + 4, 4) == u64::from(SHT_DYNAMIC))
            .unwrap();
        let off = le(&d, at + 24, 8) + shift;
        d[at + 24..at + 32].copy_from_slice(&off.to_le_bytes());
        d
    }

    #[test]
    fn bionic_checks() {
        assert_eq!(bionic_problem(&android_lib(0)), None);
        assert_eq!(
            bionic_problem(&android_lib(8)).as_deref(),
            Some(".dynamic section header does not match PT_DYNAMIC")
        );
        let mut d = android_lib(0);
        d[62..64].fill(0); // e_shstrndx
        assert_eq!(bionic_problem(&d).as_deref(), Some("e_shstrndx is 0"));
    }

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
