//! The phases of a strip run, in their fixed order, for every container format.
//!
//! A whole input file is an [`Input`]. A thin binary format implements [`Container`] and is an
//! input through [`run`], which drives the phases; a file that wraps several binaries (a fat
//! Mach-O) implements [`Input`] itself and runs its members as containers. The order matters: in-place passes run
//! while the original headers still describe the file, string scrubbing runs on read-only data
//! (and paths in the strings of writable data no relocation touches) and the language passes on the places their toolchain uses (never on the whole file, which
//! may embed other binaries as data; what they look for in read-only data is found before string
//! scrubbing rewrites it), the unloaded tail is rebuilt after that,
//! and values derived from the output (hashes, checksums, signatures) are computed last, on the
//! final bytes.

use std::ops::Range;

use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::Result;
use crate::go::GoPlaces;
use crate::patcher::Patcher;
use crate::rust::RustSections;

/// One thin binary of a given format, as a strip run sees it.
pub(crate) trait Container: Sized {
    /// Parses the input. Fails for malformed input and for kinds of file all-strip does not
    /// handle (object files, core dumps).
    fn parse(data: &[u8], ctx: &Ctx) -> Result<Self>;

    /// The byte order of multi-byte fields.
    fn endian(&self) -> Endian;

    /// Short description for the report, such as `ELF64 LE x86_64 PIE executable`.
    fn describe(&self) -> String;

    /// Records toolchains, and residue known from the structure alone, before any edit.
    fn inspect(&mut self, p: &Patcher, ctx: &mut Ctx);

    /// Passes that overwrite data in place, before string scrubbing.
    fn in_place(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()>;

    /// Loaded, read-only, non-code data: where string scrubbing looks, and where Go keeps
    /// `runtime.modinfo`.
    fn readonly_ranges(&self, p: &Patcher) -> Vec<Range<usize>>;

    /// Loaded, writable, non-code data in which path strings may be scrubbed too: only bytes
    /// that neither the loader nor a relocation touches (empty where that cannot be told). MSVC
    /// may put C string literals, `__FILE__` among them, there.
    fn writable_ranges(&self, _p: &Patcher) -> Vec<Range<usize>> {
        Vec::new()
    }

    /// Sections where the linker collects compiler ident strings into loaded data (MinGW's
    /// `.rdata`). Other formats keep idents in unloaded sections.
    fn ident_ranges(&self, _p: &Patcher) -> Vec<Range<usize>> {
        Vec::new()
    }

    /// The machine code, which no pass may change (data that lies in it and that a pass edits
    /// on purpose is declared with [`Patcher::data_in_code`]).
    fn code_ranges(&self, p: &Patcher) -> Vec<Range<usize>>;

    /// Where the Go toolchain keeps this binary's own build ID and build info.
    fn go_places(&self, p: &Patcher) -> GoPlaces;

    /// Whether the byte at `at` lies in data appended after the image, outside every section:
    /// where a bundled program (.NET, PyInstaller) lives if the pass that cuts such data would
    /// cut it. True where that cannot be told, so such a bundle is kept.
    fn appended(&self, _at: usize) -> bool {
        true
    }

    /// The Rust sections the loader maps (`.rustc`, `.dep-v0`), which are zeroed in place.
    /// ELF keeps both unloaded and removes them in [`Container::rebuild`].
    fn rust_sections(&self, _p: &Patcher) -> RustSections {
        RustSections::default()
    }

    /// Structural passes on what follows the loaded image. Returns the length of the prefix
    /// that kept its position (the validator compares it with the input).
    fn rebuild(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize>;

    /// Values derived from the final output: content hashes, checksums, signatures.
    fn finalize(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()>;

    /// Metadata that always remains, with the reason (string literals and code are
    /// added for every format).
    fn residue(&self, ctx: &mut Ctx);

    /// The checks of the loader for `env` that an edit can make a file fail, on a changed
    /// output that passed validation. An error refuses the output; a message is a warning
    /// (for a check the input failed already). `edits` are the in-place edits the passes
    /// recorded, at the input's offsets, for a format whose rebuilt tail holds edited data.
    fn check_output(
        _env: Option<Env>,
        _input: &[u8],
        _output: &[u8],
        _edits: &[Range<usize>],
    ) -> Result<Option<String>> {
        Ok(None)
    }
}

/// The result of stripping one input.
pub(crate) struct Stripped {
    pub patcher: Patcher,
    /// Length of the prefix that kept its position (the validator compares it with the input).
    pub preserved: usize,
    /// Short description of the input, for the report.
    pub kind: String,
}

/// A whole input file of one format.
pub(crate) trait Input {
    fn strip(data: Vec<u8>, ctx: &mut Ctx) -> Result<Stripped>;

    /// See [`Container::check_output`].
    fn check_output(
        _env: Option<Env>,
        _input: &[u8],
        _output: &[u8],
        _edits: &[Range<usize>],
    ) -> Result<Option<String>> {
        Ok(None)
    }
}

impl<C: Container> Input for C {
    fn strip(data: Vec<u8>, ctx: &mut Ctx) -> Result<Stripped> {
        run::<C>(data, ctx)
    }

    fn check_output(
        env: Option<Env>,
        input: &[u8],
        output: &[u8],
        edits: &[Range<usize>],
    ) -> Result<Option<String>> {
        <C as Container>::check_output(env, input, output, edits)
    }
}

/// Runs every phase of `C` on `data`.
fn run<C: Container>(data: Vec<u8>, ctx: &mut Ctx) -> Result<Stripped> {
    let mut c = C::parse(&data, ctx)?;
    let mut p = Patcher::new(data, c.endian());
    c.inspect(&p, ctx);
    crate::toolchain::detect(p.bytes(), &|at| c.appended(at), ctx);
    let code = c.code_ranges(&p);
    p.protect_code(code);
    c.in_place(&mut p, ctx)?;
    let ranges = c.readonly_ranges(&p);
    // Go's writable data is its runtime's.
    let writable = if ctx.has_toolchain(crate::toolchain::Toolchain::Go) {
        Vec::new()
    } else {
        c.writable_ranges(&p)
    };
    let (idents, go, rust) = (c.ident_ranges(&p), c.go_places(&p), c.rust_sections(&p));
    rust.detect(ctx);
    // Before scrubbing, which may rewrite runtime.modinfo's copy in read-only data.
    let modinfo = crate::go::modinfo(&p, &go, &ranges);
    crate::scrub::run(&mut p, ctx, &ranges, &writable, &idents)?;
    crate::go::run(&mut p, ctx, &go, &modinfo)?;
    crate::rust::run(&mut p, ctx, &rust)?;
    let preserved = c.rebuild(&mut p, ctx)?;
    c.finalize(&mut p, ctx)?;
    c.residue(ctx);
    ctx.required("string literals and code", "part of the program");
    Ok(Stripped {
        patcher: p,
        preserved,
        kind: c.describe(),
    })
}
