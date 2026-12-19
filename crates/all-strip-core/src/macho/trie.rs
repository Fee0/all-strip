//! dyld export trie: parse into (name, terminal payload) pairs and rebuild.

fn uleb(d: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let b = *d.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            v |= u64::from(b & 0x7f) << shift;
        }
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 70 {
            return None;
        }
    }
}

fn uleb_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

fn push_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// The walk builds at most `NAME_BYTES_PER_BYTE` bytes of names per trie byte, plus these.
const NAME_BYTES_FLOOR: usize = 16 << 20;
/// A node's name is its whole path, so a long prefix shared by many names counts once per node
/// below it. A generous guess, not measured on real binaries (`large_tries_parse` checks
/// 50,000 names behind one 400-byte prefix).
const NAME_BYTES_PER_BYTE: usize = 64;

/// All exported names with their raw terminal payload (flags and address or re-export info).
///
/// `None` if the trie is malformed. That includes a node reached twice, through a cycle or
/// two edges to it: ld64 writes a tree, and following a cycle never ends. Also terminal
/// payloads that add up to more than the trie (they overlap), and names adding up to more
/// than a real trie of this size holds (a chain of terminal nodes, each name one byte longer).
/// Either would make the copies quadratic in the trie size. And an empty edge, or two edges
/// from one node that start with the same byte: ld64 writes neither, dyld follows the first
/// edge that matches and never comes back, so it may not find a name behind the second, which
/// a trie rebuilt from the names would let it find. (They are also the only way to export a
/// name twice.)
pub fn parse(d: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut seen = vec![false; d.len()];
    *seen.first_mut()? = true;
    let mut budget = d
        .len()
        .saturating_mul(NAME_BYTES_PER_BYTE)
        .saturating_add(NAME_BYTES_FLOOR);
    let mut payload_budget = d.len();
    let mut stack = vec![(0usize, Vec::new())];
    while let Some((off, prefix)) = stack.pop() {
        let mut pos = off;
        let term = usize::try_from(uleb(d, &mut pos)?).ok()?;
        let payload_end = pos.checked_add(term)?;
        payload_budget = payload_budget.checked_sub(term)?;
        if term > 0 {
            out.push((prefix.clone(), d.get(pos..payload_end)?.to_vec()));
        }
        pos = payload_end;
        let children = *d.get(pos)?;
        pos += 1;
        let mut firsts = [false; 256];
        for _ in 0..children {
            let end = pos + d.get(pos..)?.iter().position(|&b| b == 0)?;
            // Empty (first byte the terminating NUL) or not the only edge with its first byte.
            if end == pos || std::mem::replace(&mut firsts[usize::from(d[pos])], true) {
                return None;
            }
            let mut name = prefix.clone();
            name.extend_from_slice(&d[pos..end]);
            budget = budget.checked_sub(name.len())?;
            pos = end + 1;
            let child = usize::try_from(uleb(d, &mut pos)?).ok()?;
            // Also rejects the root (offset 0) as a child.
            let first_visit = seen.get_mut(child).map(|s| !std::mem::replace(s, true));
            if first_visit != Some(true) {
                return None;
            }
            stack.push((child, name));
        }
    }
    Some(out)
}

#[derive(Default)]
struct Node {
    edges: Vec<(Vec<u8>, usize)>,
    terminal: Option<Vec<u8>>,
    offset: u64,
}

/// Serialises a trie with the given entries (the ld64 layout: nodes in pre-order, offsets
/// iterated to a fixed point because they are ULEB-encoded).
pub fn build(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut nodes = vec![Node::default()];
    for (name, payload) in entries {
        let mut cur = 0;
        let mut rest: &[u8] = name;
        loop {
            if rest.is_empty() {
                nodes[cur].terminal = Some(payload.clone());
                break;
            }
            let found = nodes[cur]
                .edges
                .iter()
                .position(|(l, _)| l.first() == rest.first());
            match found {
                None => {
                    let id = nodes.len();
                    nodes.push(Node {
                        terminal: Some(payload.clone()),
                        ..Node::default()
                    });
                    nodes[cur].edges.push((rest.to_vec(), id));
                    break;
                }
                Some(k) => {
                    let (label, child) = nodes[cur].edges[k].clone();
                    let common = label.iter().zip(rest).take_while(|(a, b)| a == b).count();
                    if common == label.len() {
                        cur = child;
                        rest = &rest[common..];
                    } else {
                        // Split the edge.
                        let mid = nodes.len();
                        nodes.push(Node {
                            edges: vec![(label[common..].to_vec(), child)],
                            ..Node::default()
                        });
                        nodes[cur].edges[k] = (label[..common].to_vec(), mid);
                        cur = mid;
                        rest = &rest[common..];
                    }
                }
            }
        }
    }
    // Pre-order.
    let mut order = Vec::new();
    let mut stack = vec![0];
    while let Some(n) = stack.pop() {
        order.push(n);
        for (_, c) in nodes[n].edges.iter().rev() {
            stack.push(*c);
        }
    }
    let size = |nodes: &[Node], n: usize| -> u64 {
        let node = &nodes[n];
        let t = node.terminal.as_ref().map_or(0, Vec::len);
        let mut s = uleb_len(t as u64) + t + 1;
        for (l, c) in &node.edges {
            s += l.len() + 1 + uleb_len(nodes[*c].offset);
        }
        s as u64
    };
    loop {
        let mut off = 0;
        let mut changed = false;
        for &n in &order {
            if nodes[n].offset != off {
                nodes[n].offset = off;
                changed = true;
            }
            off += size(&nodes, n);
        }
        if !changed {
            break;
        }
    }
    let mut out = Vec::new();
    for &n in &order {
        let node = &nodes[n];
        match &node.terminal {
            Some(t) => {
                push_uleb(&mut out, t.len() as u64);
                out.extend_from_slice(t);
            }
            None => out.push(0),
        }
        out.push(node.edges.len() as u8);
        for (l, c) in &node.edges {
            out.extend_from_slice(l);
            out.push(0);
            push_uleb(&mut out, nodes[*c].offset);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let entries = vec![
            (b"__mh_execute_header".to_vec(), vec![0, 0]),
            (b"_main".to_vec(), vec![0, 0x80, 0x7d]),
            (b"_mainly".to_vec(), vec![0, 1]),
            (b"_other".to_vec(), vec![0, 2]),
        ];
        let t = build(&entries);
        let mut back = parse(&t).unwrap();
        back.sort();
        let mut want = entries.clone();
        want.sort();
        assert_eq!(back, want);
        assert_eq!(parse(&build(&[])).unwrap(), vec![]);
    }

    /// A child that is an ancestor (here the node itself) would make the walk endless, each
    /// round one byte longer.
    #[test]
    fn cycles_are_malformed() {
        // Root: no terminal, one edge "_" to node 5. Node 5: terminal (flags 0, address 0),
        // one edge "a" back to itself.
        let t = [0, 1, b'_', 0, 5, 2, 0, 0, 1, b'a', 0, 5];
        assert_eq!(parse(&t), None);
        // Back to an ancestor that is not the node itself.
        let t = [0, 1, b'_', 0, 5, 2, 0, 0, 1, b'a', 0, 12, 0, 1, b'b', 0, 5];
        assert_eq!(parse(&t), None);
    }

    /// Found by the property tests: a name exported twice, here through an empty edge and
    /// through two edges that spell it, would lose one of its addresses in a rebuilt trie.
    #[test]
    fn names_exported_twice_are_malformed() {
        // Root: edges "_a" -> 8 and "" -> 12. Node 8: terminal [0, 1]. Node 12: edge "_a" ->
        // 18. Node 18: terminal [0, 2].
        let t = [
            0, 2, b'_', b'a', 0, 8, 0, 12, 2, 0, 1, 0, 0, 1, b'_', b'a', 0, 18, 2, 0, 2, 0,
        ];
        assert_eq!(parse(&t), None);
        // Root: edges "_" -> 9 and "_a" -> 14. Node 9: edge "a" -> 18. Nodes 14 and 18:
        // terminals [0, 1] and [0, 2].
        let mut t = [
            0, 2, b'_', 0, 9, b'_', b'a', 0, 14, 0, 1, b'a', 0, 18, 2, 0, 1, 0, 2, 0, 2, 0,
        ];
        assert_eq!(parse(&t), None);
        // The same trie with "_b" under node 9 names each once, but dyld follows "_" and never
        // finds "_a": a rebuilt trie would export it.
        t[11] = b'b';
        assert_eq!(parse(&t), None);
        // With "a_" for "_a" the edges start apart, and it is sound.
        t[5] = b'a';
        t[6] = b'_';
        let mut names: Vec<Vec<u8>> = parse(&t).unwrap().into_iter().map(|e| e.0).collect();
        names.sort();
        assert_eq!(names, [b"_b".to_vec(), b"a_".to_vec()]);
    }

    /// Two edges to one node make the names under it twice; a chain of such nodes doubles
    /// them at every level.
    #[test]
    fn shared_nodes_are_malformed() {
        let mut t = vec![];
        for k in 1..=15u8 {
            let next = 8 * k;
            t.extend_from_slice(&[0, 2, b'a', 0, next, b'b', 0, next]);
        }
        // The last node: terminal, no children.
        t.extend_from_slice(&[2, 0, 0, 0]);
        assert_eq!(parse(&t), None);
    }

    /// A chain of terminal nodes, each name one byte longer than its parent's: the names add
    /// up to the square of the chain's length.
    #[test]
    fn long_chains_are_malformed() {
        // Terminal (flags 0, address 0), one edge "a" to the next node, 10 bytes each.
        const NODE: usize = 10;
        let mut t = vec![];
        for k in 1..=10_000 {
            t.extend_from_slice(&[2, 0, 0, 1, b'a', 0]);
            push_uleb(&mut t, (NODE * k) as u64);
            t.resize(NODE * k, 0);
        }
        t.extend_from_slice(&[2, 0, 0, 0]);
        assert_eq!(parse(&t), None);
        // The first thousand are fine.
        t.truncate(NODE * 1000);
        t.extend_from_slice(&[2, 0, 0, 0]);
        assert_eq!(parse(&t).unwrap().len(), 1001);
    }

    /// Terminal payloads that overlap: each node is distinct, but every payload runs to the
    /// same end, so their copies add up to the square of the trie size.
    #[test]
    fn overlapping_payloads_are_malformed() {
        const K: u8 = 40;
        let t0 = 2 + 2 * K;
        // Root: K edges with empty labels, to nodes at t0, t0 + 1, ...
        let mut t = vec![0, K];
        for j in 0..K {
            t.extend_from_slice(&[0, t0 + j]);
        }
        // The node at t0 + j has a payload of K - 1 - j bytes, ending at t0 + K; the zero
        // there is the child count of each.
        t.extend((0..K).rev());
        t.push(0);
        assert_eq!(parse(&t), None);
    }

    /// Long names with long shared prefixes, as Swift and C++ have, stay within the budget.
    #[test]
    fn large_tries_parse() {
        let prefix = "_$s".to_string() + &"Long".repeat(100);
        let entries: Vec<_> = (0..50_000u32)
            .map(|i| {
                (
                    format!("{prefix}{i}").into_bytes(),
                    vec![0, (i % 128) as u8],
                )
            })
            .collect();
        let mut back = parse(&build(&entries)).unwrap();
        back.sort();
        let mut want = entries;
        want.sort();
        assert_eq!(back, want);
    }

    #[test]
    fn uleb_child_offsets_cannot_overflow() {
        // A child offset of 2^64 - 1 must be rejected, not wrap.
        let mut t = vec![0, 1, b'_', 0];
        t.extend_from_slice(&[0xff; 9]);
        t.push(0x01);
        assert_eq!(parse(&t), None);
        // A terminal size of 2^64 - 1.
        let mut t = vec![];
        t.extend_from_slice(&[0xff; 9]);
        t.extend_from_slice(&[0x01, 0]);
        assert_eq!(parse(&t), None);
    }
}
