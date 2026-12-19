#![allow(dead_code)]

use std::path::{Path, PathBuf};

use all_strip_core::{Config, PASSES, Preset, Report};

/// The directory the fixture build scripts write to.
pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin")
}

pub fn fixture(rel: &str) -> Vec<u8> {
    let p = fixtures_dir().join(rel);
    std::fs::read(&p)
        .unwrap_or_else(|e| panic!("{}: {e} (run tests/fixtures/build.sh)", p.display()))
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

pub fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

pub fn u16le(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(d[o..o + 2].try_into().unwrap())
}

pub fn u32le(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}

pub fn u64le(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

pub fn set_u32le(d: &mut [u8], o: usize, v: u32) {
    d[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn strip_with(data: &[u8], cfg: &Config) -> (Vec<u8>, Report) {
    all_strip_core::strip(data, cfg).expect("strip failed")
}

/// Exactly these passes, forced: they run even where their own checks would decline.
pub fn only(passes: &[&str]) -> Config {
    let mut c = Config::empty();
    for p in passes {
        c.force(p).unwrap();
    }
    c
}

pub fn preset(p: Preset) -> Config {
    Config::preset(p)
}

pub fn passes_run(r: &Report) -> Vec<String> {
    let mut v: Vec<String> = r.changes.iter().map(|c| c.pass.to_string()).collect();
    v.dedup();
    v
}

/// Offset of the optional header and whether it is PE32+.
pub fn opt_header(d: &[u8]) -> (usize, bool) {
    let opt = u32le(d, 0x3c) as usize + 24;
    (opt, u16le(d, opt) == 0x20b)
}

/// The PE checksum as signing tools compute it: 16-bit one's-complement sum without the
/// checksum field, plus the file length.
pub fn pe_checksum(d: &[u8], field: usize) -> u32 {
    let mut sum: u64 = 0;
    for (i, ch) in d.chunks(2).enumerate() {
        if (field..field + 4).contains(&(i * 2)) {
            continue;
        }
        sum += u64::from(u16::from_le_bytes([ch[0], *ch.get(1).unwrap_or(&0)]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ((sum & 0xffff) + (sum >> 16)) as u32 + d.len() as u32
}

/// A thin Mach-O that looks like Objective-C: its `__cstring` section renamed `__objc_methname`.
pub fn as_objc(d: &[u8]) -> Vec<u8> {
    let mut d = d.to_vec();
    let at = d
        .windows(16)
        .position(|w| w == b"__cstring\0\0\0\0\0\0\0")
        .expect("no __cstring section");
    d[at..at + 16].copy_from_slice(b"__objc_methname\0");
    d
}

/// The name of a 64-bit little-endian Mach-O's load command at `at` (an `lc_str` at offset 8).
pub fn lc_name(d: &[u8], at: usize) -> Vec<u8> {
    let start = at + u32le(d, at + 8) as usize;
    d[start..at + u32le(d, at + 4) as usize]
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect()
}

/// `LC_ID_DYLIB` and the dylib loads (plain, weak, re-export, lazy, upward).
pub const DYLIB_CMDS: [u32; 6] = [0xd, 0xc, 0x8000_0018, 0x8000_001f, 0x20, 0x8000_0023];

/// A 64-bit little-endian Mach-O whose dylib command named `old` is renamed `new`, as
/// `install_name_tool` lays it out. The load commands may grow into the header padding.
pub fn rename_dylib(d: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut d = d.to_vec();
    let (ncmds, sizeofcmds) = (u32le(&d, 16) as usize, u32le(&d, 20) as usize);
    let mut area = Vec::new();
    let mut at = 32;
    let mut found = false;
    for _ in 0..ncmds {
        let len = u32le(&d, at + 4) as usize;
        let mut c = d[at..at + len].to_vec();
        if DYLIB_CMDS.contains(&u32le(&d, at)) && lc_name(&d, at) == old {
            found = true;
            c.truncate(24);
            c.extend_from_slice(new);
            c.resize(24 + (new.len() + 1).next_multiple_of(8), 0);
            let size = c.len() as u32;
            set_u32le(&mut c, 4, size);
            set_u32le(&mut c, 8, 24);
        }
        area.extend(c);
        at += len;
    }
    assert!(found, "no dylib command {}", String::from_utf8_lossy(old));
    let end = 32 + sizeofcmds.max(area.len());
    assert!(
        d[32 + sizeofcmds..end].iter().all(|&b| b == 0),
        "the header padding is too small"
    );
    set_u32le(&mut d, 20, area.len() as u32);
    area.resize(end - 32, 0);
    d[32..end].copy_from_slice(&area);
    d
}

/// A universal file of little-endian thin Mach-O slices, each at a 16 KiB boundary, as `lipo`
/// builds it.
pub fn fat(slices: &[&[u8]]) -> Vec<u8> {
    const ALIGN: usize = 14;
    let mut out = Vec::new();
    out.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut at = 1 << ALIGN;
    let mut body = Vec::new();
    for s in slices {
        // cputype and cpusubtype, then offset, size and alignment.
        out.extend_from_slice(&u32le(s, 4).to_be_bytes());
        out.extend_from_slice(&u32le(s, 8).to_be_bytes());
        for v in [at, s.len(), ALIGN] {
            out.extend_from_slice(&(v as u32).to_be_bytes());
        }
        body.resize(at - (1 << ALIGN), 0);
        body.extend_from_slice(s);
        at = (at + s.len()).next_multiple_of(1 << ALIGN);
    }
    out.resize(1 << ALIGN, 0);
    out.extend_from_slice(&body);
    out
}

/// What signtool and osslsigncode do: pad to 8 bytes, append a certificate table, point the
/// security directory at it and update the checksum.
pub fn sign(d: &[u8]) -> Vec<u8> {
    let mut out = d.to_vec();
    out.resize(out.len().next_multiple_of(8), 0);
    let at = out.len();
    let blob = b"fake PKCS#7 SignedData for the test";
    let len = (8 + blob.len()).next_multiple_of(8);
    out.extend_from_slice(&(len as u32).to_le_bytes());
    out.extend_from_slice(&0x0200u16.to_le_bytes());
    out.extend_from_slice(&0x0002u16.to_le_bytes());
    out.extend_from_slice(blob);
    out.resize(at + len, 0);
    let (opt, plus) = opt_header(&out);
    let dir = opt + if plus { 112 } else { 96 } + 4 * 8;
    set_u32le(&mut out, dir, at as u32);
    set_u32le(&mut out, dir + 4, len as u32);
    let sum = pe_checksum(&out, opt + 64);
    set_u32le(&mut out, opt + 64, sum);
    out
}

/// A copy of a thin little-endian 64-bit Mach-O file whose LC_BUILD_VERSION names another
/// platform (by its id) and minimum OS version.
pub fn set_platform(d: &[u8], platform: u32, minos: u32) -> Vec<u8> {
    let mut out = d.to_vec();
    let mut at = 32;
    for _ in 0..u32le(d, 16) {
        if u32le(d, at) == 0x32 {
            set_u32le(&mut out, at + 8, platform);
            set_u32le(&mut out, at + 12, minos);
            return out;
        }
        at += u32le(d, at + 4) as usize;
    }
    panic!("no LC_BUILD_VERSION");
}

/// A copy of a PE file with another subsystem in its optional header.
pub fn set_subsystem(d: &[u8], subsystem: u16) -> Vec<u8> {
    let mut out = d.to_vec();
    let at = opt_header(d).0 + 68;
    out[at..at + 2].copy_from_slice(&subsystem.to_le_bytes());
    out
}

/// Every fixture file, then the derived inputs, in the order golden.txt lists them.
pub fn inputs() -> Vec<(String, Vec<u8>)> {
    let mut out = fixture_files();
    out.extend(derived());
    out
}

/// Every fixture file as (`<format>/<name>`, bytes), by format and then by name.
pub fn fixture_files() -> Vec<(String, Vec<u8>)> {
    let root = fixtures_dir();
    let mut out = Vec::new();
    for dir in ["elf", "macho", "pe", "wasm"] {
        let mut files: Vec<_> = std::fs::read_dir(root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for f in files {
            let name = format!("{dir}/{}", f.file_name().unwrap().to_string_lossy());
            out.push((name, std::fs::read(&f).unwrap()));
        }
    }
    out
}

/// Inputs built from fixtures for layouts no fixture has: appended data and certificate tables in
/// different orders, a fat file whose slices differ, and dylib names in a home directory.
pub fn derived() -> Vec<(String, Vec<u8>)> {
    let overlay = |mut d: Vec<u8>| {
        d.extend_from_slice(b"OVERLAY-PAYLOAD-0123456789");
        d
    };
    let mingw = fixture("pe/hello.exe");
    vec![
        ("derived/pe-mingw+sig".into(), sign(&mingw)),
        ("derived/pe-mingw+sig+overlay".into(), overlay(sign(&mingw))),
        ("derived/pe-mingw+overlay+sig".into(), sign(&overlay(mingw))),
        ("derived/pe-dll+sig".into(), sign(&fixture("pe/fix.dll"))),
        (
            "derived/elf-hello+overlay".into(),
            overlay(fixture("elf/hello")),
        ),
        (
            "derived/elf-lib+overlay".into(),
            overlay(fixture("elf/libfix.so")),
        ),
        (
            "derived/fat-objc-x86_64+arm64".into(),
            fat(&[
                &as_objc(&fixture("macho/hello-x86_64")),
                &fixture("macho/hello-aarch64"),
            ]),
        ),
        (
            "derived/macho-lib+home-id".into(),
            rename_dylib(
                &fixture("macho/libfix-aarch64.dylib"),
                b"@rpath/libfix.dylib",
                b"/Users/al/libfix.dylib",
            ),
        ),
        (
            "derived/macho-hello+home-dep".into(),
            rename_dylib(
                &fixture("macho/hello-aarch64"),
                b"@rpath/libfix.dylib",
                b"/Users/al/libfix.dylib",
            ),
        ),
    ]
}

/// The presets, every pass forced at once, every pass forced alone in each non-random mode, and
/// explicit scrub paths.
pub fn configs() -> Vec<(String, Config)> {
    let mut v = vec![
        ("minimal".to_string(), Config::preset(Preset::Minimal)),
        ("default".to_string(), Config::preset(Preset::Default)),
        ("max".to_string(), Config::preset(Preset::Max)),
    ];
    let mut all = Config::empty();
    for p in PASSES {
        all.force(p.id).unwrap();
    }
    v.push(("all-forced".to_string(), all));
    for p in PASSES {
        let mut c = Config::empty();
        c.force(p.id).unwrap();
        v.push((p.id.to_string(), c));
        for m in p.modes.iter().skip(1).filter(|m| **m != "random") {
            let mut c = Config::empty();
            c.force(p.id).unwrap();
            c.set_mode(p.id, m).unwrap();
            v.push((format!("{}={m}", p.id), c));
        }
    }
    let mut c = Config::empty();
    c.force("scrub.paths").unwrap();
    c.add_scrub_path("/home/alice", "/src").unwrap();
    c.add_scrub_path("C:\\Users\\alice", "").unwrap();
    v.push(("scrub-path".to_string(), c));
    v
}

/// Every pass with a `random` mode in that mode, forced alone and within the max preset. Their
/// outputs differ per run, so `configs()` leaves them out.
pub fn random_configs() -> Vec<(String, Config)> {
    let mut v = Vec::new();
    for p in PASSES.iter().filter(|p| p.modes.contains(&"random")) {
        let mut alone = Config::empty();
        alone.force(p.id).unwrap();
        alone.set_mode(p.id, "random").unwrap();
        v.push((format!("{}=random", p.id), alone));
        let mut max = Config::preset(Preset::Max);
        max.set_mode(p.id, "random").unwrap();
        v.push((format!("max+{}=random", p.id), max));
    }
    v
}
