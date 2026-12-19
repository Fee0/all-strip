//! WebAssembly modules: custom sections and the strings in data segments.
//!
//! A module is a header and a list of sections, each an id, a LEB128 size and its contents.
//! Nothing in a module refers to a file offset, so a custom section can go without moving
//! anything a runtime reads: the other sections are copied unchanged. String literals live in
//! the data segments, which the runtime copies into memory; they are scrubbed in place, same
//! length. The code section is never touched.

use std::ops::Range;

use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::{Error, Result, malformed};
use crate::go::GoPlaces;
use crate::pass::PassId;
use crate::patcher::Patcher;
use crate::pipeline::Container;

const MAGIC: &[u8; 8] = b"\0asm\x01\0\0\0";
const CUSTOM: u8 = 0;
const CODE: u8 = 10;
const DATA: u8 = 11;

/// One section of a module.
#[derive(Debug)]
struct Section {
    id: u8,
    /// The whole section, from its id byte.
    whole: Range<usize>,
    /// Its contents (for a custom section, after the name).
    data: Range<usize>,
    /// The name of a custom section.
    name: Vec<u8>,
}

impl Section {
    fn name(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }
}

/// An unsigned LEB128 number of at most 32 bits at `*at`, which moves past it.
fn uleb(d: &[u8], at: &mut usize) -> Option<u32> {
    let mut v: u64 = 0;
    for i in 0..5 {
        let b = *d.get(*at)?;
        *at += 1;
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return u32::try_from(v).ok();
        }
    }
    None
}

/// Skips a signed LEB128 number of at most 64 bits.
fn skip_sleb(d: &[u8], at: &mut usize) -> Option<()> {
    for _ in 0..10 {
        let b = *d.get(*at)?;
        *at += 1;
        if b & 0x80 == 0 {
            return Some(());
        }
    }
    None
}

/// `n` bytes from `at`, if the file holds them, as a range.
fn span(d: &[u8], at: usize, n: u32) -> Option<Range<usize>> {
    let end = at.checked_add(n as usize)?;
    (end <= d.len()).then_some(at..end)
}

/// The sections of a module, in order.
fn sections(d: &[u8]) -> Result<Vec<Section>> {
    let bad = |msg: &str| malformed("WebAssembly", msg);
    if d.get(..8) != Some(&MAGIC[..]) {
        return Err(bad("no WebAssembly 1.0 module header"));
    }
    let mut out = Vec::new();
    let mut at = 8;
    while at < d.len() {
        let start = at;
        let id = d[at];
        at += 1;
        let size = uleb(d, &mut at).ok_or_else(|| bad("section size"))?;
        let data = span(d, at, size).ok_or_else(|| bad("section past the end of the file"))?;
        at = data.end;
        let mut section = Section {
            id,
            whole: start..data.end,
            data: data.clone(),
            name: Vec::new(),
        };
        if id == CUSTOM {
            let mut n = data.start;
            let len = uleb(d, &mut n).ok_or_else(|| bad("custom section name"))?;
            let name = span(d, n, len)
                .filter(|r| r.end <= data.end)
                .ok_or_else(|| bad("custom section name past the section"))?;
            section.name = d[name.clone()].to_vec();
            section.data = name.end..data.end;
        }
        out.push(section);
    }
    Ok(out)
}

/// Skips a constant expression (a data segment's offset) up to its `end`. None for an
/// instruction a constant expression cannot hold.
fn skip_const_expr(d: &[u8], at: &mut usize) -> Option<()> {
    loop {
        let op = *d.get(*at)?;
        *at += 1;
        match op {
            0x0b => return Some(()),
            // i32.const, i64.const
            0x41 | 0x42 => skip_sleb(d, at)?,
            // global.get, ref.func
            0x23 | 0xd2 => {
                uleb(d, at)?;
            }
            // ref.null <heap type>
            0xd0 => *at += 1,
            // Extended constant expressions: add, sub, mul.
            0x6a..=0x6c | 0x7c..=0x7e => {}
            _ => return None,
        }
    }
}

/// The payloads of the data segments in the data section `s`: as many as parse.
fn segments(d: &[u8], s: &Section) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut at = s.data.start;
    let Some(n) = uleb(d, &mut at) else {
        return out;
    };
    for _ in 0..n {
        let Some(flags) = uleb(d, &mut at) else {
            break;
        };
        let ok = match flags {
            // Active in memory 0, passive, active in a given memory.
            0 => skip_const_expr(d, &mut at),
            1 => Some(()),
            2 => uleb(d, &mut at).and_then(|_| skip_const_expr(d, &mut at)),
            _ => None,
        };
        let Some(len) = ok.and_then(|()| uleb(d, &mut at)) else {
            break;
        };
        match span(d, at, len).filter(|r| r.end <= s.data.end) {
            Some(r) => {
                at = r.end;
                out.push(r);
            }
            None => break,
        }
    }
    out
}

/// What a custom section holds, as the pass that removes it.
fn classify(name: &[u8]) -> Option<PassId> {
    Some(match name {
        b"name" => PassId::WasmNames,
        b"producers" => PassId::WasmProducers,
        b"sourceMappingURL" | b"external_debug_info" | b"build_id" => PassId::WasmDebuglink,
        b"target_features" => PassId::WasmOtherCustom,
        b".dep-v0" => PassId::RustAuditData,
        // Read by the loader of a shared module.
        b"dylink" | b"dylink.0" => return None,
        n if n.starts_with(b".debug_") => PassId::WasmDebug,
        _ => PassId::WasmOtherCustom,
    })
}

/// What `pass` removes, for the report.
fn describe(pass: PassId) -> &'static str {
    match pass {
        PassId::WasmNames => "function, local and module names (name section)",
        PassId::WasmProducers => "language and tool versions (producers section)",
        PassId::WasmDebuglink => "the location of separate debug information or a source map",
        PassId::WasmDebug => "DWARF debug information (.debug_* sections)",
        PassId::RustAuditData => crate::rust::AUDIT,
        _ => "toolchain metadata (target_features)",
    }
}

/// A WebAssembly module being stripped.
pub(crate) struct Module {
    sections: Vec<Section>,
}

impl Module {
    /// Custom sections that no runtime reads but no toolchain is known to write either: a host
    /// or a tool may read them (wasm-bindgen's, a component's type).
    fn unknown(s: &Section) -> bool {
        s.id == CUSTOM
            && classify(&s.name) == Some(PassId::WasmOtherCustom)
            && s.name != b"target_features"
    }
}

impl Container for Module {
    fn parse(data: &[u8], _: &Ctx) -> Result<Self> {
        let sections = sections(data)?;
        if let Some(s) = sections
            .iter()
            .find(|s| s.id == CUSTOM && (s.name == b"linking" || s.name.starts_with(b"reloc.")))
        {
            return Err(Error::Unsupported(format!(
                "WebAssembly object file (it has a {} section): only linked modules are supported",
                s.name()
            )));
        }
        Ok(Module { sections })
    }

    fn endian(&self) -> Endian {
        Endian::Little
    }

    fn describe(&self) -> String {
        "WebAssembly module".into()
    }

    /// The host that runs a module is not recorded in it: no environment is set.
    fn inspect(&mut self, _: &Patcher, _: &mut Ctx) {}

    fn in_place(&mut self, _: &mut Patcher, _: &mut Ctx) -> Result<()> {
        Ok(())
    }

    /// The data segments' payloads: string literals, copied into memory as they are.
    fn readonly_ranges(&self, p: &Patcher) -> Vec<Range<usize>> {
        self.sections
            .iter()
            .filter(|s| s.id == DATA)
            .flat_map(|s| segments(p.bytes(), s))
            .collect()
    }

    fn code_ranges(&self, _: &Patcher) -> Vec<Range<usize>> {
        self.sections
            .iter()
            .filter(|s| s.id == CODE)
            .map(|s| s.data.clone())
            .collect()
    }

    fn go_places(&self, _: &Patcher) -> GoPlaces {
        GoPlaces::default()
    }

    /// Custom sections go whole; everything after the first one that goes is copied after it.
    fn rebuild(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
        // The pass that removes each section that goes.
        let mut gone: Vec<Option<PassId>> = vec![None; self.sections.len()];
        for (i, s) in self.sections.iter().enumerate() {
            if s.id != CUSTOM {
                continue;
            }
            let Some(pass) = classify(&s.name) else {
                continue;
            };
            let name = s.name();
            if !ctx.on(pass) {
                if Module::unknown(s) {
                    ctx.kept_unless_forced(
                        pass,
                        format!("custom section {name}"),
                        Some("a host may read it"),
                    );
                } else {
                    ctx.kept(pass, describe(pass), None);
                }
                continue;
            }
            if Module::unknown(s) {
                let why = format!(
                    "{name} is no toolchain section, and the host or a tool may read it (wasm-bindgen's, a component's type)"
                );
                if !ctx.check(pass, Some(&why), " (force the pass to remove it)") {
                    continue;
                }
            }
            gone[i] = Some(pass);
        }
        let Some(first) = gone.iter().position(Option::is_some) else {
            return Ok(p.len());
        };
        // A source map addresses instructions by their offset in the file, which moves when a
        // section in front of the code goes.
        let code = self.sections.iter().position(|s| s.id == CODE);
        let map_kept = self
            .sections
            .iter()
            .zip(&gone)
            .any(|(s, g)| g.is_none() && s.id == CUSTOM && s.name == b"sourceMappingURL");
        if map_kept && code.is_some_and(|c| first < c) {
            ctx.warn(
                "a custom section in front of the code was removed: the source map the module names (kept) no longer matches its offsets",
            );
        }
        let keep = self.sections[first].whole.start;
        let mut tail = Vec::new();
        for (s, &g) in self.sections.iter().zip(&gone).skip(first) {
            match g {
                Some(pass) => {
                    let what = match pass {
                        PassId::RustAuditData => "removed .dep-v0".to_string(),
                        _ => format!("removed custom section {}", s.name()),
                    };
                    ctx.change(pass, what, s.whole.len());
                }
                None => tail.extend_from_slice(&p.bytes()[s.whole.clone()]),
            }
        }
        p.replace_tail(keep, &tail);
        Ok(keep)
    }

    fn finalize(&mut self, _: &mut Patcher, _: &mut Ctx) -> Result<()> {
        Ok(())
    }

    fn residue(&self, ctx: &mut Ctx) {
        ctx.required(
            "the names of imports and exports",
            "the module's interface: the host links them by name",
        );
        if self
            .sections
            .iter()
            .any(|s| s.id == CUSTOM && classify(&s.name).is_none())
        {
            ctx.required(
                "dynamic linking information (dylink.0)",
                "the loader of a shared module reads it",
            );
        }
    }

    /// Every section but the custom ones must come out as it went in, apart from the edits
    /// recorded in the data segments' payloads (scrubbed in place, then perhaps moved with
    /// their section); custom sections may only go.
    fn check_output(
        _: Option<Env>,
        input: &[u8],
        output: &[u8],
        edits: &[Range<usize>],
    ) -> Result<Option<String>> {
        let fail = |msg: String| Err(Error::Validation(msg));
        let (a, b) = (sections(input)?, sections(output)?);
        let kept = |v: &[Section]| -> Vec<(u8, Range<usize>)> {
            v.iter()
                .filter(|s| s.id != CUSTOM || classify(&s.name).is_none())
                .map(|s| (s.id, s.whole.clone()))
                .collect()
        };
        let (ka, kb) = (kept(&a), kept(&b));
        // A byte may differ where a recorded edit lies in a payload, at the input's offsets.
        let payloads: Vec<Range<usize>> = a
            .iter()
            .filter(|s| s.id == DATA)
            .flat_map(|s| segments(input, s))
            .collect();
        let edited = crate::bytes::subtract(&payloads, &crate::bytes::subtract(&payloads, edits));
        let may_differ = |at: usize| {
            let i = edited.partition_point(|r| r.end <= at);
            edited.get(i).is_some_and(|r| r.start <= at)
        };
        let same = ka.len() == kb.len()
            && ka.iter().zip(&kb).all(|((ia, ra), (ib, rb))| {
                let (x, y) = (&input[ra.clone()], &output[rb.clone()]);
                ia == ib
                    && x.len() == y.len()
                    && (x == y || (0..x.len()).all(|i| x[i] == y[i] || may_differ(ra.start + i)))
            });
        if !same {
            return fail(
                "a section other than a custom one changed outside any recorded edit".into(),
            );
        }
        let names = |v: &[Section]| -> Vec<Vec<u8>> {
            v.iter()
                .filter(|s| s.id == CUSTOM)
                .map(|s| s.name.clone())
                .collect()
        };
        let (before, mut left) = (names(&a), names(&b).into_iter());
        // The custom sections left are some of the input's, in order.
        let mut next = left.next();
        for n in &before {
            if next.as_ref() == Some(n) {
                next = left.next();
            }
        }
        if next.is_some() {
            return fail("a custom section was added or reordered".into());
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A section with `id` and `body`.
    fn section(id: u8, body: &[u8]) -> Vec<u8> {
        let mut s = vec![id, body.len() as u8];
        s.extend_from_slice(body);
        s
    }

    fn custom(name: &str, body: &[u8]) -> Vec<u8> {
        let mut b = vec![name.len() as u8];
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(body);
        section(CUSTOM, &b)
    }

    #[test]
    fn parses_sections_and_segments() {
        let mut m = MAGIC.to_vec();
        // One active segment at i32.const 16, one passive.
        let data = [&[2, 0, 0x41, 16, 0x0b, 3][..], b"abc", &[1, 2], b"de"].concat();
        m.extend(section(DATA, &data));
        m.extend(custom("name", b"xyz"));
        let s = sections(&m).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].name, b"name");
        assert_eq!(&m[s[1].data.clone()], b"xyz");
        let segs: Vec<&[u8]> = segments(&m, &s[0]).iter().map(|r| &m[r.clone()]).collect();
        assert_eq!(segs, [&b"abc"[..], b"de"]);
    }

    #[test]
    #[allow(clippy::single_range_in_vec_init)]
    fn output_check() {
        let module = |code: &[u8], data: &[u8], customs: &[&str]| {
            let mut m = MAGIC.to_vec();
            m.extend(section(CODE, code));
            m.extend(section(
                DATA,
                &[&[1, 0, 0x41, 0, 0x0b, 3][..], data].concat(),
            ));
            for c in customs {
                m.extend(custom(c, b"x"));
            }
            m
        };
        let input = module(b"\x01\x02\x00\x0b", b"abc", &["name", "producers"]);
        // The payload "abc", edited in place.
        let at = input.windows(3).position(|w| w == b"abc").unwrap();
        let edits = vec![at..at + 3];
        let check = |out: &[u8]| Module::check_output(None, &input, out, &edits).is_ok();
        // Custom sections may go and data payloads change where an edit was recorded, and
        // nowhere else.
        assert!(check(&module(b"\x01\x02\x00\x0b", b"xyz", &["producers"])));
        let out = module(b"\x01\x02\x00\x0b", b"xyz", &[]);
        assert!(Module::check_output(None, &input, &out, &[at..at + 2, at + 3..at + 4]).is_err());
        // The code may not change, nor may a custom section be added or reordered.
        assert!(!check(&module(b"\x01\x02\x01\x0b", b"abc", &[])));
        assert!(!check(&module(
            b"\x01\x02\x00\x0b",
            b"abc",
            &["producers", "name"]
        )));
        assert!(!check(&module(b"\x01\x02\x00\x0b", b"abc", &["name", "x"])));
    }

    #[test]
    fn malformed_modules() {
        for d in [
            &b"\0asm\x01\0\0\0\x0b\x05ab"[..],
            b"\0asm\x01\0\0\0\x00\x02\x05a",
            b"\0asm\x01\0\0\0\x01\xff\xff\xff\xff\xff",
            b"\0asm\x02\0\0\0",
        ] {
            assert!(sections(d).is_err(), "{d:?}");
        }
    }
}
