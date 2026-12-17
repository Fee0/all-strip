#![allow(dead_code)]

use std::path::{Path, PathBuf};

use ustrip_core::{Config, Preset, Report};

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
    ustrip_core::strip(data, cfg).expect("strip failed")
}

pub fn only(passes: &[&str]) -> Config {
    let mut c = Config::empty();
    for p in passes {
        c.enable(p).unwrap();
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
