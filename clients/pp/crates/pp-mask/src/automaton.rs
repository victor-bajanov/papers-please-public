// SPDX-License-Identifier: BUSL-1.1
//! A hand-written Aho-Corasick automaton over secret patterns.
//!
//! It is not the `aho-corasick` crate because every byte of its storage is
//! derived from a released value and must be zeroized when the masker is
//! dropped (plan H1, Q17). All storage is allocated once, at its final size,
//! so that no reallocation frees an un-zeroized copy.
//!
//! The trie is stored as one array of nodes. Each node's children form a
//! singly linked sibling list. The root and the first [`DENSE_ROWS`] nodes
//! in breadth-first order (the shallow ones, where the scan spends nearly all
//! its time) also get a dense 256-entry row of complete transitions, failure
//! links already followed; deeper nodes use their sibling list and fall back
//! along failure links.

use zeroize::{Zeroize, Zeroizing};

/// Index of a node. The root is 0, and 0 also means "no node" in child and
/// sibling links, since the root is never anyone's child.
pub(crate) type NodeId = u32;
pub(crate) const ROOT: NodeId = 0;
const NONE: NodeId = 0;

/// Nodes (root included) that get a dense transition row: 4 MiB at most.
const DENSE_ROWS: usize = 4096;

#[derive(Clone, Copy, Default)]
struct Node {
    /// The byte on the edge into this node (a `u32` so the struct has no padding).
    label: u32,
    first_child: NodeId,
    next_sibling: NodeId,
    /// Longest proper suffix of this node's string that is also a trie node.
    fail: NodeId,
    /// Length of this node's string.
    depth: u32,
    /// Length of the longest pattern that is a suffix of this node's string, or 0.
    out: u32,
    /// Index of this node's dense row, or 0 for none (row 0 is the root's).
    row: u32,
}

impl Zeroize for Node {
    fn zeroize(&mut self) {
        self.label.zeroize();
        self.first_child.zeroize();
        self.next_sibling.zeroize();
        self.fail.zeroize();
        self.depth.zeroize();
        self.out.zeroize();
        self.row.zeroize();
    }
}

pub(crate) struct Automaton {
    nodes: Zeroizing<Vec<Node>>,
    /// Dense rows of 256 transitions; row 0 is the root's.
    dense: Zeroizing<Vec<NodeId>>,
    max_depth: usize,
}

impl Automaton {
    /// An automaton with room for patterns totalling at most `capacity` bytes.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        let mut nodes = Zeroizing::new(Vec::with_capacity(capacity + 1));
        nodes.push(Node::default());
        let rows = DENSE_ROWS.min(capacity + 1);
        let mut dense = Zeroizing::new(Vec::with_capacity(rows * 256));
        dense.resize(256, ROOT);
        Automaton {
            nodes,
            dense,
            max_depth: 0,
        }
    }

    #[inline]
    fn child(&self, node: NodeId, byte: u8) -> Option<NodeId> {
        let mut c = self.nodes[node as usize].first_child;
        while c != NONE {
            let n = &self.nodes[c as usize];
            if n.label == u32::from(byte) {
                return Some(c);
            }
            c = n.next_sibling;
        }
        None
    }

    /// Adds a pattern. The caller sized the automaton for the sum of all
    /// pattern lengths, so this never reallocates.
    pub(crate) fn insert(&mut self, pattern: &[u8]) {
        let mut node = ROOT;
        for &b in pattern {
            node = match self.child(node, b) {
                Some(c) => c,
                None => {
                    assert!(
                        self.nodes.len() < self.nodes.capacity(),
                        "pp-mask: automaton capacity exceeded"
                    );
                    let id = NodeId::try_from(self.nodes.len()).expect("pp-mask: too many nodes");
                    let parent = &self.nodes[node as usize];
                    let depth = parent.depth + 1;
                    let next_sibling = parent.first_child;
                    self.nodes.push(Node {
                        label: u32::from(b),
                        next_sibling,
                        depth,
                        ..Node::default()
                    });
                    self.nodes[node as usize].first_child = id;
                    id
                }
            };
        }
        let n = &mut self.nodes[node as usize];
        n.out = n.depth;
        self.max_depth = self.max_depth.max(pattern.len());
    }

    /// Computes failure links, match lengths and the dense rows. Called
    /// once, after the last `insert`.
    pub(crate) fn build(&mut self) {
        // Breadth-first order; the queue holds node ids only.
        let mut queue: Vec<NodeId> = Vec::with_capacity(self.nodes.len());
        let mut c = self.nodes[ROOT as usize].first_child;
        while c != NONE {
            self.dense[self.nodes[c as usize].label as usize] = c;
            self.nodes[c as usize].fail = ROOT;
            queue.push(c);
            c = self.nodes[c as usize].next_sibling;
        }
        let mut head = 0;
        while head < queue.len() {
            let u = queue[head];
            head += 1;
            let mut c = self.nodes[u as usize].first_child;
            while c != NONE {
                let label = self.nodes[c as usize].label as u8;
                let mut f = self.nodes[u as usize].fail;
                let fail = loop {
                    if let Some(t) = self.child(f, label) {
                        break t;
                    }
                    if f == ROOT {
                        break ROOT;
                    }
                    f = self.nodes[f as usize].fail;
                };
                let inherited = self.nodes[fail as usize].out;
                let node = &mut self.nodes[c as usize];
                node.fail = fail;
                if node.out == 0 {
                    node.out = inherited;
                }
                queue.push(c);
                c = node.next_sibling;
            }
        }
        // Dense rows for the shallowest nodes. In breadth-first order every
        // failure target is shallower, so its transitions are already final.
        for &u in queue.iter().take(self.dense.capacity() / 256 - 1) {
            let row = self.dense.len() / 256;
            for byte in 0..=255u8 {
                let t = match self.child(u, byte) {
                    Some(t) => t,
                    None => self.next(self.nodes[u as usize].fail, byte),
                };
                self.dense.push(t);
            }
            self.nodes[u as usize].row = u32::try_from(row).expect("pp-mask: row index fits");
        }
    }

    /// The state after reading `byte` in state `s`.
    #[inline]
    pub(crate) fn next(&self, mut s: NodeId, byte: u8) -> NodeId {
        loop {
            if s == ROOT {
                return self.dense[usize::from(byte)];
            }
            let node = &self.nodes[s as usize];
            if node.row != 0 {
                return self.dense[node.row as usize * 256 + usize::from(byte)];
            }
            if let Some(c) = self.child(s, byte) {
                return c;
            }
            s = node.fail;
        }
    }

    /// Length of the longest suffix of the input so far that is a prefix of
    /// some pattern (the bytes that must be held back).
    #[inline]
    pub(crate) fn depth(&self, s: NodeId) -> u32 {
        self.nodes[s as usize].depth
    }

    /// Length of the longest pattern ending here, or 0.
    #[inline]
    pub(crate) fn out(&self, s: NodeId) -> u32 {
        self.nodes[s as usize].out
    }

    /// The longest pattern: the most a stream ever holds back.
    pub(crate) fn max_depth(&self) -> usize {
        self.max_depth
    }

    #[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    pub(crate) fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Overwrites every element of the storage with zeros in place (lengths
    /// are kept, so a wiped automaton is still safe to call, and matches
    /// nothing). `Drop` calls this; `Zeroizing` then zeroizes again and frees.
    pub(crate) fn wipe(&mut self) {
        self.nodes.iter_mut().for_each(Zeroize::zeroize);
        self.dense.as_mut_slice().zeroize();
        self.max_depth = 0;
    }

    /// Storage size and number of non-zero words, for the test hook.
    #[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    pub(crate) fn storage(&self) -> (usize, usize) {
        let mut words = 0;
        let mut nonzero = 0;
        for n in self.nodes.iter() {
            for w in [
                n.label,
                n.first_child,
                n.next_sibling,
                n.fail,
                n.depth,
                n.out,
                n.row,
            ] {
                words += 1;
                nonzero += usize::from(w != 0);
            }
        }
        for &w in self.dense.iter() {
            words += 1;
            nonzero += usize::from(w != 0);
        }
        (words * 4, nonzero)
    }
}

impl Drop for Automaton {
    fn drop(&mut self) {
        self.wipe();
    }
}
