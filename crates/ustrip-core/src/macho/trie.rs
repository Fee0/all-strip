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

/// All exported names with their raw terminal payload (flags and address or re-export info).
pub fn parse(d: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut stack = vec![(0usize, Vec::new())];
    let mut visited = 0;
    while let Some((off, prefix)) = stack.pop() {
        visited += 1;
        if visited > 1_000_000 {
            return None;
        }
        let mut pos = off;
        let term = uleb(d, &mut pos)? as usize;
        if term > 0 {
            out.push((prefix.clone(), d.get(pos..pos + term)?.to_vec()));
        }
        pos += term;
        let children = *d.get(pos)?;
        pos += 1;
        for _ in 0..children {
            let end = pos + d.get(pos..)?.iter().position(|&b| b == 0)?;
            let mut name = prefix.clone();
            name.extend_from_slice(&d[pos..end]);
            pos = end + 1;
            let child = uleb(d, &mut pos)? as usize;
            if child == 0 || child >= d.len() {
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
}
