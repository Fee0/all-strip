// Stands in for a crate from a git checkout (see rdep.rs).
#[inline(never)]
pub fn nth(v: &[u32], i: usize) -> u32 {
    v[i] + 1
}
