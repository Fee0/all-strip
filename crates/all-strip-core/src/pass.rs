//! The pass registry: the single source for CLI switches, `--list-passes` and documentation.

/// How noticeable removing an item can be. Presets and defaults are derived from this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "lowercase")
)]
#[non_exhaustive]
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
    /// Whether the `default` preset includes passes of this tier.
    pub fn in_default(self) -> bool {
        self <= Risk::Tooling
    }

    /// The tier's name: `safe`, `tooling`, `diagnostic` or `risky`.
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "lowercase")
)]
#[non_exhaustive]
pub enum Target {
    /// ELF files.
    Elf,
    /// PE files.
    Pe,
    /// Mach-O files, thin or fat.
    #[cfg_attr(feature = "serde", serde(rename = "macho"))]
    MachO,
    /// WebAssembly modules.
    Wasm,
    /// Runs on every format (string scrubbing, language payloads).
    Any,
}

impl Target {
    /// The name used in pass lists: `elf`, `pe`, `macho`, `wasm` or `any`.
    pub fn as_str(self) -> &'static str {
        match self {
            Target::Elf => "elf",
            Target::Pe => "pe",
            Target::MachO => "macho",
            Target::Wasm => "wasm",
            Target::Any => "any",
        }
    }
}

/// Static description of one pass.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct PassInfo {
    /// Stable id used on the command line, e.g. `elf.build-id`.
    pub id: &'static str,
    /// The format the pass applies to.
    pub target: Target,
    /// Its tier, which decides the presets that include it.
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
        self.risk.in_default()
    }
}

/// The modes of one pass, as a closed set. The registry takes the mode names from here, and a
/// pass reads its configured mode as this type, so neither can name a mode the other lacks.
pub(crate) trait Mode: Copy + 'static {
    const PASS: PassId;
    /// Mode names as given on the command line; the first is the default.
    const NAMES: &'static [&'static str];
    fn from_index(i: usize) -> Self;
    /// The name of this mode.
    fn name(self) -> &'static str;
}

macro_rules! modes {
    ($(#[$doc:meta])* $name:ident for $pass:ident { $($var:ident = $s:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum $name {
            $($var),+
        }
        impl Mode for $name {
            const PASS: PassId = PassId::$pass;
            const NAMES: &'static [&'static str] = &[$($s),+];
            fn from_index(i: usize) -> Self {
                const ALL: &[$name] = &[$($name::$var),+];
                ALL[i]
            }
            fn name(self) -> &'static str {
                Self::NAMES[self as usize]
            }
        }
    };
}

modes!(
    /// How `elf.build-id` replaces the build ID.
    BuildIdMode for ElfBuildId { Hash = "hash", Zero = "zero", Random = "random" }
);
modes!(
    /// Which RPATH/RUNPATH components `elf.rpath` removes.
    ElfRpathMode for ElfRpath { DropAbsolute = "drop-absolute", Remove = "remove" }
);
modes!(
    /// What `pe.timestamp` writes.
    TimestampMode for PeTimestamp { Hash = "hash", Zero = "zero" }
);
modes!(
    /// What `macho.uuid` writes.
    UuidMode for MachoUuid { Hash = "hash", Random = "random", Zero = "zero" }
);
modes!(
    /// Which LC_RPATH commands `macho.rpath` removes.
    MachoRpathMode for MachoRpath { DropAbsolute = "drop-absolute", Remove = "remove" }
);
modes!(
    /// What `macho.dylib-paths` puts in front of a rewritten dependency's name.
    DylibPathsMode for MachoDylibPaths { Rpath = "rpath", LoaderPath = "loader-path" }
);
modes!(
    /// Which paths `scrub.paths` overwrites: home directories and `--scrub-path` strings, or
    /// only the latter.
    ScrubPathsMode for ScrubPaths { Auto = "auto", Explicit = "explicit" }
);

/// Defines [`PassId`] and [`PASSES`] from one list, in the same order, so every id has exactly
/// one registry entry and code can only name registered passes.
macro_rules! passes {
    ($($var:ident: ($id:literal, $t:ident, $r:ident, $leaks:literal, $action:literal $(, $modes:ty)? $(,)?)),+ $(,)?) => {
        /// A registered pass. Its string form is the id used on the command line and in reports.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum PassId {
            $(
                #[doc = concat!("`", $id, "`: ", $action)]
                $var
            ),+
        }

        impl PassId {
            /// Every pass, in registry order.
            pub const ALL: &'static [PassId] = &[$(PassId::$var),+];

            /// The stable id, e.g. `elf.build-id`.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(PassId::$var => $id),+
                }
            }
        }

        /// Every pass all-strip knows, grouped by format.
        pub static PASSES: &[PassInfo] = &[
            $(PassInfo {
                id: $id,
                target: Target::$t,
                risk: Risk::$r,
                leaks: $leaks,
                action: $action,
                modes: passes!(@modes $($modes)?),
            }),+
        ];
    };
    (@modes) => { &[] };
    (@modes $m:ty) => { <$m as Mode>::NAMES };
}

impl PassId {
    /// The registry entry of this pass.
    pub fn info(self) -> &'static PassInfo {
        &PASSES[self as usize]
    }

    /// Looks up a pass by exact id.
    pub fn from_id(id: &str) -> Option<PassId> {
        PassId::ALL.iter().copied().find(|p| p.as_str() == id)
    }

    /// Whether the pass edits files of `target`: its own passes and the cross-format ones.
    pub(crate) fn applies_to(self, target: Target) -> bool {
        matches!(self.info().target, t if t == target || t == Target::Any)
    }
}

impl std::fmt::Display for PassId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

impl PartialEq<str> for PassId {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for PassId {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for PassId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

passes! {
    // ---- ELF ----
    ElfSymtab: (
        "elf.symtab",
        Elf,
        Safe,
        "function, variable and source file names",
        "remove .symtab, .strtab and .symtab_shndx (backtraces a program prints itself, such as Rust's with RUST_BACKTRACE set, then name no functions)"
    ),
    ElfDebug: (
        "elf.debug",
        Elf,
        Safe,
        "source paths, compiler flags, type and variable names",
        "remove DWARF (.debug_*, .zdebug_*), .gdb_index and stabs sections"
    ),
    ElfComment: (
        "elf.comment",
        Elf,
        Safe,
        "compiler and linker name and exact version",
        "remove .comment"
    ),
    ElfDebuglink: (
        "elf.debuglink",
        Elf,
        Tooling,
        "separate debug file name and CRC, dwz file build-id",
        "remove .gnu_debuglink and .gnu_debugaltlink"
    ),
    ElfBuildFlags: (
        "elf.build-flags",
        Elf,
        Safe,
        "full compiler command line and hardening flags",
        "remove .GCC.command.line and annobin build notes"
    ),
    ElfOtherNonalloc: (
        "elf.other-nonalloc",
        Elf,
        Tooling,
        "toolchain-specific metadata in unloaded sections (.gnu_debugdata, attributes, notes)",
        "remove the remaining unloaded sections known as toolchain metadata (others, such as a packer's archive, stay unless forced)"
    ),
    ElfRustMetadata: (
        "elf.rust-metadata",
        Elf,
        Tooling,
        "item names, source file names and crate hashes of a Rust dylib (.rustc)",
        "remove the crate metadata of Rust dylibs, which only rustc reads to compile against them (proc-macro libraries keep it: rustc loads them)"
    ),
    ElfBuildId: (
        "elf.build-id",
        Elf,
        Tooling,
        "a per-build ID that links the binary to its debug info and build",
        "overwrite the NT_GNU_BUILD_ID note in place (zero gives every build one ID, which caches keyed on it confuse)",
        BuildIdMode
    ),
    ElfPackageNote: (
        "elf.package-note",
        Elf,
        Tooling,
        "distribution, package name and exact version (.note.package)",
        "blank the FDO package metadata note in place"
    ),
    ElfGdbScripts: (
        "elf.gdb-scripts",
        Elf,
        Tooling,
        "gdb script names, such as Rust's pretty-printer loader (.debug_gdb_scripts)",
        "zero a loaded .debug_gdb_scripts in place (gdb then loads no pretty-printers for the program, and warns of an invalid entry while the section headers remain)"
    ),
    ElfSectionHeaders: (
        "elf.section-headers",
        Elf,
        Tooling,
        "section inventory and section names",
        "remove the section header table and .shstrtab (kept unless forced where something reads them at run time: Android, Qt 5 plugins, Rust proc-macros, and libraries for an unidentified C library)"
    ),
    ElfDynstrSlack: (
        "elf.dynstr-slack",
        Elf,
        Safe,
        "stale strings in .dynstr, such as old RPATHs left by patchelf",
        "zero .dynstr bytes that no dynamic entry, symbol or version record references"
    ),
    ElfTrailingData: (
        "elf.trailing-data",
        Elf,
        Risky,
        "data appended after the last segment and section",
        "truncate bytes that no segment or section covers (breaks self-extracting payloads; held for AppImages, .NET single-file apps and PyInstaller bundles)"
    ),
    ElfRpath: (
        "elf.rpath",
        Elf,
        Risky,
        "build directories and user names in RPATH/RUNPATH",
        "drop absolute RPATH/RUNPATH components, or the whole entry, and zero the string (relative and empty components stay: glibc reads an empty one as the current directory; an RPATH next to RUNPATH, which the loader ignores, goes whole)",
        ElfRpathMode
    ),
    ElfAbiNote: (
        "elf.abi-note",
        Elf,
        Tooling,
        "minimum kernel version from the toolchain (.note.ABI-tag)",
        "zero the kernel version in the ABI tag note"
    ),
    ElfGnuProperty: (
        "elf.gnu-property",
        Elf,
        Risky,
        "CET/BTI marking and ISA level (compiler flags)",
        "neutralise .note.gnu.property and PT_GNU_PROPERTY (disables shadow stack, BTI and GCS; where GCS is enforced, glibc refuses unmarked objects)"
    ),
    // ---- PE ----
    PeRichHeader: (
        "pe.rich-header",
        Pe,
        Safe,
        "MSVC tool build numbers and object counts (build-environment fingerprint)",
        "zero the Rich header"
    ),
    PeDosStub: (
        "pe.dos-stub",
        Pe,
        Safe,
        "linker family via a custom or non-standard DOS stub",
        "replace a linker's DOS header and stub with Microsoft's (e_lfanew, reserved words and any other data there kept)"
    ),
    PeTimestamp: (
        "pe.timestamp",
        Pe,
        Tooling,
        "build time in the COFF header",
        "replace the COFF TimeDateStamp (a hash of the output keeps DLL bound-import checks meaningful)",
        TimestampMode
    ),
    PeDirTimestamps: (
        "pe.dir-timestamps",
        Pe,
        Safe,
        "build time in export, resource, debug, load-config and delay-import structures",
        "zero the timestamps in the export, resource, debug, load-config and delay-import directories"
    ),
    PeDebugDirectory: (
        "pe.debug-directory",
        Pe,
        Tooling,
        "PDB path (often with user name), PDB GUID/age, POGO and VC feature data, REPRO hash",
        "remove debug directory entries and zero their loaded payloads (the CET entry is kept; backtraces then cannot find the PDB to name functions)"
    ),
    PeLinkerVersion: (
        "pe.linker-version",
        Pe,
        Safe,
        "linker family and version",
        "set the linker version to 14.0 (0.0 breaks Authenticode on Windows 7)"
    ),
    PeCoffSymbols: (
        "pe.coff-symbols",
        Pe,
        Tooling,
        "function and file names from MinGW/GCC builds, DWARF debug info",
        "remove the COFF symbol and string tables and MinGW .debug_* sections (backtraces a MinGW program prints itself then name no functions)"
    ),
    PeChecksum: (
        "pe.checksum",
        Pe,
        Safe,
        "a stale checksum shows the file was edited after linking",
        "recompute the optional-header checksum (only when it was non-zero, unless forced)"
    ),
    PeImageBase: (
        "pe.image-base",
        Pe,
        Tooling,
        "DLL image base chosen by GNU ld from a hash of the output path (which names the build directory)",
        "move ASLR DLLs to the standard base (0x180000000, or 0x10000000 below 4 GB) by applying their base relocations"
    ),
    PeAuthenticode: (
        "pe.authenticode",
        Pe,
        Risky,
        "signer identity, certificate chain and signing time",
        "remove the Authenticode certificate table (the file becomes unsigned)"
    ),
    PeVersionInfo: (
        "pe.version-info",
        Pe,
        Diagnostic,
        "company, product, original file name and version strings",
        "remove the VS_VERSIONINFO resource"
    ),
    PeOverlay: (
        "pe.overlay",
        Pe,
        Risky,
        "data appended after the image (installer payloads, debug data)",
        "truncate the overlay (breaks self-extracting installers; held for NSIS and Inno Setup installers, .NET single-file apps and PyInstaller bundles)"
    ),
    PeImageVersion: (
        "pe.image-version",
        Pe,
        Safe,
        "user-set image version",
        "zero the image version in the optional header"
    ),
    PeCetDebugEntry: (
        "pe.cet-debug-entry",
        Pe,
        Risky,
        "CET compatibility flag",
        "remove the EX_DLLCHARACTERISTICS debug entry (drops the CET shadow-stack opt-in)"
    ),
    PeRustMetadata: (
        "pe.rust-metadata",
        Pe,
        Tooling,
        "item names, source file names and crate hashes of a Rust dylib (.rustc)",
        "zero the crate metadata of Rust dylibs in place, which only rustc reads to compile against them (proc-macro libraries keep it: rustc loads them)"
    ),
    // ---- Mach-O ----
    MachoStabs: (
        "macho.stabs",
        MachO,
        Tooling,
        "absolute source and object file paths and their modification times (debug map)",
        "remove STAB symbol table entries"
    ),
    MachoLocalSymbols: (
        "macho.local-symbols",
        MachO,
        Tooling,
        "internal function and variable names",
        "remove local (non-external) symbols that nothing references (dladdr and crash backtraces then name the nearest exported one)"
    ),
    MachoDwarf: (
        "macho.dwarf",
        MachO,
        Tooling,
        "DWARF debug info: source paths, types, compiler flags",
        "zero the contents of __DWARF sections"
    ),
    MachoBitcode: (
        "macho.bitcode",
        MachO,
        Safe,
        "embedded LLVM bitcode and compiler command lines",
        "zero the contents of __LLVM sections"
    ),
    MachoUuid: (
        "macho.uuid",
        MachO,
        Tooling,
        "a stable per-build UUID that links the binary to its dSYM",
        "replace LC_UUID in place (not removed: dyld refuses some images without one; zero gives every app the same UUID, and macOS keys local network permission on it)",
        UuidMode
    ),
    MachoToolVersions: (
        "macho.tool-versions",
        MachO,
        Safe,
        "exact clang, swift and ld versions in LC_BUILD_VERSION",
        "drop the tool entries from LC_BUILD_VERSION"
    ),
    MachoSourceVersion: (
        "macho.source-version",
        MachO,
        Safe,
        "project source version",
        "zero LC_SOURCE_VERSION"
    ),
    MachoDylibTimestamps: (
        "macho.dylib-timestamps",
        MachO,
        Safe,
        "build times of linked libraries",
        "set dylib load command timestamps to the values modern ld64 writes"
    ),
    MachoHeaderPadding: (
        "macho.header-padding",
        MachO,
        Safe,
        "stale bytes left in the header slack by earlier edits",
        "zero the padding between the load commands and the first section"
    ),
    MachoFunctionStarts: (
        "macho.function-starts",
        MachO,
        Tooling,
        "function boundaries",
        "remove LC_FUNCTION_STARTS and zero its data (profilers and crash tools use it; ld64 omits it with -no_function_starts)"
    ),
    MachoDataInCode: (
        "macho.data-in-code",
        MachO,
        Tooling,
        "locations of data embedded in code",
        "remove LC_DATA_IN_CODE and zero its data (disassemblers use it; ld64 omits it with -no_data_in_code_info)"
    ),
    MachoCodeSignature: (
        "macho.code-signature",
        MachO,
        Risky,
        "signing identifier, Team ID, certificate chain, entitlements",
        "remove LC_CODE_SIGNATURE and the signature (arm64 binaries, and any built for iOS, tvOS, watchOS or visionOS, will not run until re-signed)"
    ),
    MachoAdhocSignature: (
        "macho.adhoc-signature",
        MachO,
        Safe,
        "nothing (it keeps edited arm64 binaries launchable)",
        "recompute the page hashes of an ad-hoc (linker) signature after other edits; other signatures are left invalid with a warning"
    ),
    MachoRpath: (
        "macho.rpath",
        MachO,
        Risky,
        "build directories and user names in LC_RPATH",
        "remove absolute LC_RPATH entries outside the system directories (/usr/lib/swift and the like stay), or all of them",
        MachoRpathMode
    ),
    MachoInstallName: (
        "macho.install-name",
        MachO,
        Risky,
        "build directory and user name in a dylib's install name (copied into every program linked against it)",
        "rewrite an absolute LC_ID_DYLIB outside the system directories to @rpath/ plus the file name (dyld also matches load requests against it, so an image that asks for the old name may stop finding the loaded library; programs linked later need a matching rpath)"
    ),
    MachoDylibPaths: (
        "macho.dylib-paths",
        MachO,
        Risky,
        "build directories and user names in the paths of linked dylibs",
        "rewrite dependency paths in a home directory to @rpath/ or @loader_path/ plus the file name (dyld then looks there instead)",
        DylibPathsMode
    ),
    MachoExportedSymbols: (
        "macho.exported-symbols",
        MachO,
        Risky,
        "names of exported functions in executables",
        "remove external symbols from the symbol table of executables (dlsym, plugins that bind to the executable, and flat lookups may break)"
    ),
    MachoRustMetadata: (
        "macho.rust-metadata",
        MachO,
        Tooling,
        "item names, source file names and crate hashes of a Rust dylib (__DATA,.rustc)",
        "zero the crate metadata of Rust dylibs in place, which only rustc reads to compile against them (proc-macro libraries keep it: rustc loads them)"
    ),
    // ---- WebAssembly ----
    WasmDebug: (
        "wasm.debug",
        Wasm,
        Safe,
        "source paths, compiler flags, type and variable names",
        "remove DWARF (.debug_* custom sections)"
    ),
    WasmDebuglink: (
        "wasm.debuglink",
        Wasm,
        Tooling,
        "where the separate debug information or source map is, and a build ID linking to it",
        "remove the sourceMappingURL, external_debug_info and build_id custom sections (browser devtools then find no source map)"
    ),
    WasmNames: (
        "wasm.names",
        Wasm,
        Tooling,
        "function, local, global and module names",
        "remove the name custom section (stack traces then show function indexes instead of names)"
    ),
    WasmProducers: (
        "wasm.producers",
        Wasm,
        Safe,
        "source language, compiler and tool names with exact versions",
        "remove the producers custom section"
    ),
    WasmOtherCustom: (
        "wasm.other-custom",
        Wasm,
        Tooling,
        "toolchain metadata in other custom sections (target_features)",
        "remove the remaining custom sections known as toolchain metadata (wasm-opt reads target_features: strip after optimizing; others, which a host or tool may read, such as wasm-bindgen's, stay unless forced; dylink.0 always stays)"
    ),
    // ---- cross-format ----
    ScrubPaths: (
        "scrub.paths",
        Any,
        Diagnostic,
        "user names and directory layout in embedded source paths (panic locations, __FILE__): home directories, CI runners' home and checkout directories (with the repository name), private registry hosts, git dependency names and revisions, path dependency and OUT_DIR directories",
        "overwrite home-directory prefixes and those of CI runners (GitHub Actions' homes and checkouts), the build directories in front of source paths in Rust binaries (Rust files, and the C and C++ files of -sys crates in NUL-terminated 8-bit or UTF-16 strings: Cargo registry, git checkouts, OUT_DIR, rustup, path dependencies in a home directory; the crate directory and what follows stay) and --scrub-path strings in read-only data and in the strings of writable data that no relocation touches (PE `.data`, where MSVC may put C string literals), same length (a program that opens files under a hard-coded home or build directory stops finding them, which only works on the build machine anyway)",
        ScrubPathsMode
    ),
    ScrubCrateDirs: (
        "scrub.crate-dirs",
        Any,
        Diagnostic,
        "every dependency with its exact version, in the crate directories of source paths (`regex-1.10.2/src/lib.rs`, `aws-lc-sys-0.30.0/aws-lc/crypto/bn/add.c`), and the standard library's, which narrow down the toolchain",
        "overwrite the crate directory of the source paths scrub.paths finds and of the standard library's dependencies (/rust/deps/), same length, where scrub.paths looks (panic messages then name the file inside the crate only)"
    ),
    ScrubCompilerIdent: (
        "scrub.compiler-ident",
        Any,
        Tooling,
        "exact GCC version (`GCC: (GNU) 13.2.0` ident strings MinGW links into .rdata)",
        "zero the unreferenced compiler ident strings in read-only data"
    ),
    ScrubRustcCommit: (
        "scrub.rustc-commit",
        Any,
        Diagnostic,
        "exact Rust compiler commit in /rustc/<hash>/ paths",
        "replace the commit hash in /rustc/ paths with zeros, in read-only data"
    ),
    RustAuditData: (
        "rust.audit-data",
        Any,
        Tooling,
        "every crate in the build with its exact version and source kind, private ones included (cargo-auditable's .dep-v0)",
        "remove cargo-auditable's dependency list, or zero it in place where it is loaded (PE, Mach-O; WebAssembly keeps it in a custom section, which goes); only SBOM and vulnerability scanners read it"
    ),
    GoBuildid: (
        "go.buildid",
        Any,
        Tooling,
        "Go build ID (action and content hashes of the build)",
        "overwrite the Go build ID string and note in place"
    ),
    GoBuildinfo: (
        "go.buildinfo",
        Any,
        Diagnostic,
        "Go main module path, every dependency and version, VCS revision, build flags",
        "blank the module info in place (runtime/debug.ReadBuildInfo returns an empty result)"
    ),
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
    fn ids_match_registry_entries() {
        assert_eq!(PassId::ALL.len(), PASSES.len());
        for (id, info) in PassId::ALL.iter().zip(PASSES) {
            assert_eq!(id.as_str(), info.id);
            assert!(std::ptr::eq(id.info(), info));
        }
    }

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
                Target::Wasm => prefix == "wasm",
                Target::Any => matches!(prefix, "scrub" | "go" | "rust"),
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
