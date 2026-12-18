//! Content hashes for neutral replacement values (build-id, timestamp, UUID).

use std::ops::Range;

use sha2::{Digest, Sha256};

/// SHA-256 of `data` with the given ranges treated as zero bytes, so a field can be derived
/// from the content that surrounds it.
pub(crate) fn digest_excluding(data: &[u8], zeroed: &[Range<usize>]) -> [u8; 32] {
    digest_parts_excluding(&[data], zeroed)
}

/// [`digest_excluding`] over the concatenation of `parts`, without copying them together.
pub(crate) fn digest_parts_excluding(parts: &[&[u8]], zeroed: &[Range<usize>]) -> [u8; 32] {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut ranges: Vec<Range<usize>> = zeroed
        .iter()
        .map(|r| r.start.min(len)..r.end.min(len))
        .filter(|r| r.start < r.end)
        .collect();
    ranges.sort_by_key(|r| r.start);
    let mut h = Sha256::new();
    let mut pos = 0;
    for r in ranges {
        if r.start > pos {
            update_range(&mut h, parts, pos..r.start);
        }
        let mut zeros = r.end.saturating_sub(r.start.max(pos));
        while zeros > 0 {
            let n = zeros.min(ZEROS.len());
            h.update(&ZEROS[..n]);
            zeros -= n;
        }
        pos = pos.max(r.end);
    }
    update_range(&mut h, parts, pos..len);
    h.finalize().into()
}

static ZEROS: [u8; 4096] = [0; 4096];

/// Feeds bytes `r` of the concatenation of `parts` to `h`.
fn update_range(h: &mut Sha256, parts: &[&[u8]], r: Range<usize>) {
    let mut base = 0;
    for part in parts {
        let (start, end) = (r.start.max(base), r.end.min(base + part.len()));
        if start < end {
            h.update(&part[start - base..end - base]);
        }
        base += part.len();
    }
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
        // Split anywhere, the parts hash like the whole.
        for cut in 0..=a.len() {
            assert_eq!(
                digest_parts_excluding(&[&a[..cut], &a[cut..]], &[2..4]),
                digest_excluding(&a, &[2..4])
            );
        }
    }
}
