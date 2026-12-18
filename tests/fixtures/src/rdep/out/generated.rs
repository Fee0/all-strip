// Stands in for code a build script writes to OUT_DIR (see rdep.rs).
#[inline(never)]
pub fn nth(v: &[u32], i: usize) -> u32 {
    v[i] * 2
}
