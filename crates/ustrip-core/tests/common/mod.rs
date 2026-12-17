#![allow(dead_code)]

use std::path::Path;

use ustrip_core::{Config, Preset, Report};

pub fn fixture(rel: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/bin")
        .join(rel);
    std::fs::read(&p)
        .unwrap_or_else(|e| panic!("{}: {e} (run tests/fixtures/build.sh)", p.display()))
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

pub fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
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
    let lfanew = u32::from_le_bytes(d[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = lfanew + 24;
    (
        opt,
        u16::from_le_bytes(d[opt..opt + 2].try_into().unwrap()) == 0x20b,
    )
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
    out[dir..dir + 4].copy_from_slice(&(at as u32).to_le_bytes());
    out[dir + 4..dir + 8].copy_from_slice(&(len as u32).to_le_bytes());
    let sum = pe_checksum(&out, opt + 64);
    out[opt + 64..opt + 68].copy_from_slice(&sum.to_le_bytes());
    out
}
