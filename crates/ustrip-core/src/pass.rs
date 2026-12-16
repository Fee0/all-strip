//! The pass registry: the single source for CLI switches, `--list-passes` and documentation.

use serde::Serialize;

/// How noticeable removing an item can be. Presets and defaults are derived from this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Nothing reads the data, at run time or in common tooling.
    Safe,
    /// Only debuggers, crash reporters, profilers or linkers notice.
    Tooling,
    /// Changes text the program itself may print (panic locations, version output).
    Diagnostic,
    /// Can change behaviour, weaken hardening, or break some programs.
    Risky,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::Safe => "safe",
            Risk::Tooling => "tooling",
            Risk::Diagnostic => "diagnostic",
            Risk::Risky => "risky",
        }
    }
}

/// Which input format a pass applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    Elf,
    Pe,
    #[serde(rename = "macho")]
    MachO,
    /// Runs on every format (string scrubbing, language payloads).
    Any,
}

impl Target {
    pub fn as_str(self) -> &'static str {
        match self {
            Target::Elf => "elf",
            Target::Pe => "pe",
            Target::MachO => "macho",
            Target::Any => "any",
        }
    }
}

/// Static description of one pass.
#[derive(Debug, Serialize)]
pub struct PassInfo {
    /// Stable id used on the command line, e.g. `elf.build-id`.
    pub id: &'static str,
    pub target: Target,
    pub risk: Risk,
    /// What the data reveals.
    pub leaks: &'static str,
    /// What the pass does.
    pub action: &'static str,
    /// Modes the pass accepts; the first one is the default. Empty when the pass has none.
    pub modes: &'static [&'static str],
}

impl PassInfo {
    /// Whether the `default` preset enables this pass.
    pub fn default_on(&self) -> bool {
        self.risk <= Risk::Tooling
    }
}

macro_rules! pass {
    ($id:literal, $t:ident, $r:ident, $leaks:literal, $action:literal) => {
        pass!($id, $t, $r, $leaks, $action, [])
    };
    ($id:literal, $t:ident, $r:ident, $leaks:literal, $action:literal, [$($m:literal),*]) => {
        PassInfo {
            id: $id,
            target: Target::$t,
            risk: Risk::$r,
            leaks: $leaks,
            action: $action,
            modes: &[$($m),*],
        }
    };
}

/// Every pass ustrip knows, grouped by format.
pub static PASSES: &[PassInfo] = &[
    // ---- ELF ----
    pass!(
        "elf.symtab",
        Elf,
        Safe,
        "function, variable and source file names",
        "remove .symtab, .strtab and .symtab_shndx"
    ),
    pass!(
        "elf.debug",
        Elf,
        Safe,
        "source paths, compiler flags, type and variable names",
        "remove DWARF (.debug_*, .zdebug_*), .gdb_index and stabs sections"
    ),
    pass!(
        "elf.comment",
        Elf,
        Safe,
        "compiler and linker name and exact version",
        "remove .comment"
    ),
    pass!(
        "elf.debuglink",
        Elf,
        Tooling,
        "separate debug file name and CRC, dwz file build-id",
        "remove .gnu_debuglink and .gnu_debugaltlink"
    ),
    pass!(
        "elf.build-flags",
        Elf,
        Safe,
        "full compiler command line and hardening flags",
        "remove .GCC.command.line and annobin build notes"
    ),
    pass!(
        "elf.other-nonalloc",
        Elf,
        Tooling,
        "toolchain-specific metadata in unloaded sections (.gnu_debugdata, attributes, notes)",
        "remove every remaining section the loader never maps"
    ),
    pass!(
        "elf.build-id",
        Elf,
        Tooling,
        "a per-build ID that links the binary to its debug info and build",
        "overwrite the NT_GNU_BUILD_ID note in place",
        ["hash", "zero", "random"]
    ),
    pass!(
        "elf.package-note",
        Elf,
        Tooling,
        "distribution, package name and exact version (.note.package)",
        "blank the FDO package metadata note in place"
    ),
    pass!(
        "elf.section-headers",
        Elf,
        Tooling,
        "section inventory and section names",
        "remove the section header table and .shstrtab (executables only unless enabled explicitly)"
    ),
    pass!(
        "elf.dynstr-slack",
        Elf,
        Safe,
        "stale strings in .dynstr, such as old RPATHs left by patchelf",
        "zero .dynstr bytes that no dynamic entry, symbol or version record references"
    ),
    pass!(
        "elf.trailing-data",
        Elf,
        Risky,
        "data appended after the last segment and section",
        "truncate bytes that no segment or section covers (breaks self-extracting payloads)"
    ),
    pass!(
        "elf.rpath",
        Elf,
        Risky,
        "build directories and user names in RPATH/RUNPATH",
        "drop absolute RPATH/RUNPATH components, or the whole entry, and zero the string",
        ["drop-absolute", "remove"]
    ),
    pass!(
        "elf.abi-note",
        Elf,
        Risky,
        "minimum kernel version from the toolchain (.note.ABI-tag)",
        "zero the kernel version in the ABI tag note"
    ),
    pass!(
        "elf.gnu-property",
        Elf,
        Risky,
        "CET/BTI marking and ISA level (compiler flags)",
        "neutralise .note.gnu.property and PT_GNU_PROPERTY (disables shadow stack / BTI enforcement)"
    ),
    // ---- PE ----
    pass!(
        "pe.rich-header",
        Pe,
        Safe,
        "MSVC tool build numbers and object counts (build-environment fingerprint)",
        "zero the Rich header"
    ),
    pass!(
        "pe.dos-stub",
        Pe,
        Safe,
        "linker family via a custom or non-standard DOS stub",
        "replace the DOS header and stub with the canonical Microsoft ones (e_lfanew kept)"
    ),
    pass!(
        "pe.timestamp",
        Pe,
        Tooling,
        "build time in the COFF header",
        "replace the COFF TimeDateStamp (a hash of the output keeps DLL bound-import checks meaningful)",
        ["hash", "zero"]
    ),
    pass!(
        "pe.dir-timestamps",
        Pe,
        Safe,
        "build time in export, resource, debug, load-config and delay-import structures",
        "zero the timestamps in those directories"
    ),
    pass!(
        "pe.debug-directory",
        Pe,
        Tooling,
        "PDB path (often with user name), PDB GUID/age, POGO and VC feature data, REPRO hash",
        "remove debug directory entries and zero their payloads (the CET entry is kept)"
    ),
    pass!(
        "pe.linker-version",
        Pe,
        Safe,
        "linker family and version",
        "set the linker version to 14.0 (0.0 breaks Authenticode on Windows 7)"
    ),
    pass!(
        "pe.coff-symbols",
        Pe,
        Tooling,
        "function and file names from MinGW/GCC builds, DWARF debug info",
        "remove the COFF symbol and string tables and MinGW .debug_* sections"
    ),
    pass!(
        "pe.checksum",
        Pe,
        Safe,
        "a stale checksum shows the file was edited after linking",
        "recompute the optional-header checksum (only when it was non-zero, unless enabled explicitly)"
    ),
    pass!(
        "pe.image-base",
        Pe,
        Tooling,
        "DLL image base chosen by GNU ld from a hash of the output path (which names the build directory)",
        "rebase ASLR DLLs to the standard base by applying their base relocations"
    ),
    pass!(
        "pe.authenticode",
        Pe,
        Risky,
        "signer identity, certificate chain and signing time",
        "remove the Authenticode certificate table (the file becomes unsigned)"
    ),
    pass!(
        "pe.version-info",
        Pe,
        Diagnostic,
        "company, product, original file name and version strings",
        "remove the VS_VERSIONINFO resource"
    ),
    pass!(
        "pe.overlay",
        Pe,
        Risky,
        "data appended after the image (installer payloads, debug data)",
        "truncate the overlay (breaks self-extracting installers)"
    ),
    pass!(
        "pe.image-version",
        Pe,
        Diagnostic,
        "user-set image version",
        "zero the image version in the optional header"
    ),
    pass!(
        "pe.cet-debug-entry",
        Pe,
        Risky,
        "CET compatibility flag",
        "remove the EX_DLLCHARACTERISTICS debug entry (drops the CET shadow-stack opt-in)"
    ),
    // ---- Mach-O ----
    pass!(
        "macho.stabs",
        MachO,
        Tooling,
        "absolute source and object file paths and their modification times (debug map)",
        "remove STAB symbol table entries"
    ),
    pass!(
        "macho.local-symbols",
        MachO,
        Tooling,
        "internal function and variable names",
        "remove local (non-external) symbols that nothing references"
    ),
    pass!(
        "macho.dwarf",
        MachO,
        Tooling,
        "DWARF debug info: source paths, types, compiler flags",
        "zero the contents of __DWARF sections"
    ),
    pass!(
        "macho.bitcode",
        MachO,
        Safe,
        "embedded LLVM bitcode and compiler command lines",
        "zero the contents of __LLVM sections"
    ),
    pass!(
        "macho.uuid",
        MachO,
        Tooling,
        "a stable per-build UUID that links the binary to its dSYM",
        "replace LC_UUID in place (it is not removed: macOS 15 needs it for local network access)",
        ["hash", "random", "zero"]
    ),
    pass!(
        "macho.tool-versions",
        MachO,
        Safe,
        "exact clang, swift and ld versions in LC_BUILD_VERSION",
        "drop the tool entries from LC_BUILD_VERSION"
    ),
    pass!(
        "macho.source-version",
        MachO,
        Safe,
        "project source version",
        "zero LC_SOURCE_VERSION"
    ),
    pass!(
        "macho.dylib-timestamps",
        MachO,
        Safe,
        "build times of linked libraries",
        "set dylib load command timestamps to the values modern ld64 writes"
    ),
    pass!(
        "macho.header-padding",
        MachO,
        Safe,
        "stale bytes left in the header slack by earlier edits",
        "zero the padding between the load commands and the first section"
    ),
    pass!(
        "macho.function-starts",
        MachO,
        Risky,
        "function boundaries",
        "remove LC_FUNCTION_STARTS and zero its data (profilers and some crash tools use it)"
    ),
    pass!(
        "macho.data-in-code",
        MachO,
        Risky,
        "locations of data embedded in code",
        "remove LC_DATA_IN_CODE and zero its data"
    ),
    pass!(
        "macho.code-signature",
        MachO,
        Risky,
        "signing identifier, Team ID, certificate chain, entitlements",
        "remove LC_CODE_SIGNATURE and the signature (arm64 binaries will not run until re-signed)"
    ),
    pass!(
        "macho.adhoc-signature",
        MachO,
        Safe,
        "nothing; keeps edited arm64 binaries launchable",
        "recompute the page hashes of an ad-hoc (linker) signature after other edits; other signatures are left invalid with a warning"
    ),
    pass!(
        "macho.rpath",
        MachO,
        Risky,
        "build directories and user names in LC_RPATH",
        "remove absolute LC_RPATH entries, or all of them",
        ["drop-absolute", "remove"]
    ),
    pass!(
        "macho.exported-symbols",
        MachO,
        Risky,
        "names of exported functions in executables",
        "remove external symbols from the symbol table of executables (dlsym from plugins may break)"
    ),
    // ---- cross-format ----
    pass!(
        "scrub.paths",
        Any,
        Diagnostic,
        "user names and directory layout in embedded source paths (panic locations, __FILE__)",
        "overwrite home-directory prefixes and --scrub-path strings in read-only data, same length (a program that opens files under a hard-coded home path stops finding them)",
        ["auto", "explicit"]
    ),
    pass!(
        "scrub.compiler-ident",
        Any,
        Tooling,
        "exact GCC version (`GCC: (GNU) 13.2.0` ident strings MinGW links into .rdata)",
        "zero the unreferenced compiler ident strings in read-only data"
    ),
    pass!(
        "scrub.rustc-commit",
        Any,
        Diagnostic,
        "exact Rust compiler commit in /rustc/<hash>/ paths",
        "replace the commit hash with zeros in read-only data"
    ),
    pass!(
        "go.buildid",
        Any,
        Tooling,
        "Go build ID (action and content hashes of the build)",
        "overwrite the Go build ID string and note in place"
    ),
    pass!(
        "go.buildinfo",
        Any,
        Diagnostic,
        "Go main module path, every dependency and version, VCS revision, build flags",
        "blank the module info in place (runtime/debug.ReadBuildInfo returns an empty result)"
    ),
];

/// Looks up a pass by exact id.
pub fn find_pass(id: &str) -> Option<&'static PassInfo> {
    PASSES.iter().find(|p| p.id == id)
}

/// Matches a pass id against a pattern where `*` matches any run of characters.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] != b'*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_prefixed() {
        let mut seen = std::collections::HashSet::new();
        for p in PASSES {
            assert!(seen.insert(p.id), "duplicate pass id {}", p.id);
            let prefix = p.id.split('.').next().unwrap();
            let ok = match p.target {
                Target::Elf => prefix == "elf",
                Target::Pe => prefix == "pe",
                Target::MachO => prefix == "macho",
                Target::Any => prefix == "scrub" || prefix == "go",
            };
            assert!(ok, "pass {} has the wrong prefix for its target", p.id);
        }
    }

    #[test]
    fn glob() {
        assert!(glob_match("pe.*", "pe.rich-header"));
        assert!(glob_match("*", "elf.symtab"));
        assert!(glob_match("*.rpath", "macho.rpath"));
        assert!(!glob_match("pe.*", "elf.symtab"));
        assert!(glob_match("elf.symtab", "elf.symtab"));
        assert!(!glob_match("elf.sym", "elf.symtab"));
    }
}
