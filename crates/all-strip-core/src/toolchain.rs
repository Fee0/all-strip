//! Toolchains and runtimes recognisable from the file contents, for the report.

use crate::bytes::{Endian, contains, find_iter};
use crate::ctx::Ctx;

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
    /// .NET: a PE file with a CLR header.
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

/// A PyInstaller archive cookie with plausible fields (magic, archive length, TOC offset and
/// length, Python version), all big-endian.
fn pyinstaller_cookie(data: &[u8]) -> bool {
    find_iter(data, PYINSTALLER_COOKIE).any(|at| {
        let f = |k: usize| Endian::Big.u32(data, at + 8 + 4 * k).ok();
        let (Some(len), Some(toc), Some(toc_len), Some(pyver)) = (f(0), f(1), f(2), f(3)) else {
            return false;
        };
        // The archive ends with the cookie (24 bytes, plus a 64-byte library name since 2.1).
        (len as usize) <= at + 88 && toc < len && toc_len <= len && (20..1000).contains(&pyver)
    })
}

/// Records toolchains and runtimes recognisable from the file contents.
pub(crate) fn detect(data: &[u8], ctx: &mut Ctx) {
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
    if pyinstaller_cookie(data) {
        ctx.toolchain(Toolchain::Pyinstaller);
        ctx.residue(
            "PyInstaller archive (bundled Python modules and their paths)",
            "the program itself; extract and clean it separately",
        );
    }
}
