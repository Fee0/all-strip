//! Content hashes for neutral replacement values (build-id, timestamp, UUID).

use std::ops::Range;

use sha2::{Digest, Sha256};

/// SHA-256 of `data` with the given ranges treated as zero bytes, so a field can be derived
/// from the content that surrounds it.
pub(crate) fn digest_excluding(data: &[u8], zeroed: &[Range<usize>]) -> [u8; 32] {
    let mut ranges: Vec<Range<usize>> = zeroed
        .iter()
        .map(|r| r.start.min(data.len())..r.end.min(data.len()))
        .filter(|r| r.start < r.end)
        .collect();
    ranges.sort_by_key(|r| r.start);
    let mut h = Sha256::new();
    let mut pos = 0;
    for r in ranges {
        if r.start > pos {
            h.update(&data[pos..r.start]);
        }
        let from = r.start.max(pos);
        if r.end > from {
            h.update(vec![0u8; r.end - from]);
        }
        pos = pos.max(r.end);
    }
    h.update(&data[pos..]);
    h.finalize().into()
}

/// `data` without its trailing zero bytes (signing tools pad before appending a signature).
pub(crate) fn trim_trailing_zeros(data: &[u8]) -> &[u8] {
    let end = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &data[..end]
}

/// `n` random bytes from the operating system.
pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).expect("operating system random source unavailable");
    v
}

/// Repeats a digest to cover `n` bytes.
pub(crate) fn stretch(d: &[u8; 32], n: usize) -> Vec<u8> {
    d.iter().copied().cycle().take(n).collect()
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;

    #[test]
    fn excluded_ranges_hash_as_zero() {
        let a = [1u8, 2, 3, 4, 5, 6];
        let b = [1u8, 2, 0, 0, 5, 6];
        let c = [1u8, 2, 9, 9, 5, 6];
        assert_eq!(digest_excluding(&a, &[2..4]), digest_excluding(&b, &[]));
        assert_eq!(digest_excluding(&a, &[2..4]), digest_excluding(&c, &[2..4]));
        assert_ne!(digest_excluding(&a, &[]), digest_excluding(&c, &[]));
        assert_eq!(
            digest_excluding(&a, &[2..4, 3..5]),
            digest_excluding(&[1, 2, 0, 0, 0, 6], &[])
        );
    }
}
