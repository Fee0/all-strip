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
