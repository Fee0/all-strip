//! Toolchains and runtimes recognisable from the file contents, for the report.

use crate::bytes::{Endian, contains, find_iter};
use crate::ctx::Ctx;
use crate::detect::Format;
use crate::pass::PassId;

/// A toolchain or runtime recognised in the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "lowercase")
)]
#[non_exhaustive]
pub enum Toolchain {
    /// Rust: strings rustc and its standard library leave.
    Rust,
    /// Go: Go's build info or build ID.
    Go,
    /// Microsoft's linker: a PE file with a Rich header.
    Msvc,
    /// MinGW: a PE file with a `.CRT` section and GCC's version string.
    Mingw,
    /// .NET: a PE file with a CLR header, or an apphost with a single-file bundle.
    Dotnet,
    /// Swift: a Mach-O file with Swift metadata sections.
    Swift,
    /// Objective-C: a Mach-O file with Objective-C metadata sections.
    Objc,
    /// A PyInstaller bundle: Python modules archived inside the program.
    Pyinstaller,
    /// An NSIS installer.
    Nsis,
    /// An Inno Setup installer.
    Inno,
    /// An AppImage: an ELF runtime followed by the application's file system image.
    Appimage,
}

impl Toolchain {
    /// The name used in reports, such as `rust` or `pyinstaller`.
    pub fn as_str(self) -> &'static str {
        match self {
            Toolchain::Rust => "rust",
            Toolchain::Go => "go",
            Toolchain::Msvc => "msvc",
            Toolchain::Mingw => "mingw",
            Toolchain::Dotnet => "dotnet",
            Toolchain::Swift => "swift",
            Toolchain::Objc => "objc",
            Toolchain::Pyinstaller => "pyinstaller",
            Toolchain::Nsis => "nsis",
            Toolchain::Inno => "inno",
            Toolchain::Appimage => "appimage",
        }
    }
}

impl std::fmt::Display for Toolchain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

impl PartialEq<str> for Toolchain {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Toolchain {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
const PYINSTALLER_COOKIE: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

/// Where a PyInstaller archive is, found by its cookie with plausible fields (magic, archive
/// length, TOC offset and length, Python version, all big-endian): `Some(true)` in data
/// appended after the image (Windows), `Some(false)` inside it (Linux keeps it in the section
/// `pydata`), `None` without one.
fn pyinstaller_cookie(data: &[u8], appended: &dyn Fn(usize) -> bool) -> Option<bool> {
    let mut found = None;
    for at in find_iter(data, PYINSTALLER_COOKIE) {
        let f = |k: usize| Endian::Big.u32(data, at + 8 + 4 * k).ok();
        let (Some(len), Some(toc), Some(toc_len), Some(pyver)) = (f(0), f(1), f(2), f(3)) else {
            continue;
        };
        // The archive ends with the cookie (24 bytes, plus a 64-byte library name since 2.1).
        if (len as usize) <= at + 88 && toc < len && toc_len <= len && (20..1000).contains(&pyver) {
            if appended(at) {
                return Some(true);
            }
            found = Some(false);
        }
    }
    found
}

/// The signature a .NET apphost keeps after its bundle's header offset: SHA-256 of ".net core
/// bundle" (`bundle_marker.cpp` in dotnet/runtime).
const DOTNET_BUNDLE_SIGNATURE: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// Whether `data` is a .NET apphost with a single-file bundle: the offset before the signature
/// is the bundle header's (0 in an apphost without one), which lies in the data appended after
/// the image, and the header starts with a plausible major version. The apphost reads the
/// bundle at that file offset.
fn dotnet_bundle(data: &[u8], appended: &dyn Fn(usize) -> bool) -> bool {
    find_iter(data, &DOTNET_BUNDLE_SIGNATURE).any(|at| {
        let header = at
            .checked_sub(8)
            .and_then(|o| Endian::Little.u64(data, o).ok())
            .and_then(|h| usize::try_from(h).ok())
            .filter(|&h| h != 0 && appended(h));
        header
            .and_then(|h| Endian::Little.u32(data, h).ok())
            .is_some_and(|major| (1..=32).contains(&major))
    })
}

/// Holds the pass that cuts data appended after the image (a bundled program's) in this
/// file's format. Returns whether the data stays: false when a forced pass cuts it.
fn hold_tail(ctx: &mut Ctx, why: &str) -> bool {
    let pass = match ctx.report.format {
        Format::Pe => PassId::PeOverlay,
        Format::Elf => PassId::ElfTrailingData,
        Format::MachO | Format::MachOFat | Format::Wasm => return true,
    };
    ctx.hold(pass, why);
    ctx.held(pass)
}

/// Records toolchains and runtimes recognisable from the file contents. `appended` tells
/// whether an offset lies in data appended after the image.
pub(crate) fn detect(data: &[u8], appended: &dyn Fn(usize) -> bool, ctx: &mut Ctx) {
    let has = |needle: &[u8]| contains(data, needle);
    if has(b"/rustc/") || has(b"rustc version") || has(b"RUST_BACKTRACE") {
        ctx.toolchain(Toolchain::Rust);
    }
    if crate::go::present(data) {
        ctx.toolchain(Toolchain::Go);
        ctx.residue(
            "Go function and file names (pclntab), Go version",
            "the Go runtime reads them for stack traces and garbage collection",
        );
    }
    if dotnet_bundle(data, appended) {
        ctx.toolchain(Toolchain::Dotnet);
        if hold_tail(
            ctx,
            ".NET single-file app: the data after the image is the program, which the apphost reads at a file offset it stores",
        ) {
            ctx.residue(
                "the bundled .NET program (its assemblies and their metadata)",
                "the program itself; strip its parts before bundling",
            );
        }
    }
    if let Some(appended) = pyinstaller_cookie(data, appended) {
        ctx.toolchain(Toolchain::Pyinstaller);
        // In a section, the archive stays with it (elf.other-nonalloc keeps it as a payload).
        if !appended
            || hold_tail(
                ctx,
                "PyInstaller bundle: the data after the image is the program, which the bootloader finds from the end of the file",
            )
        {
            ctx.residue(
                "PyInstaller archive (bundled Python modules and their paths)",
                "the program itself; extract and clean it separately",
            );
        }
    }
}
