// Stands in for a crate from the Cargo registry (see rdep.rs).
#[inline(never)]
pub fn nth(v: &[u32], i: usize) -> u32 {
    v[i]
}
