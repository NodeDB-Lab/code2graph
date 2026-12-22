// SPDX-License-Identifier: Apache-2.0

//! Shared bounded traversal for incoming and outgoing relationships.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use code2graph::{Confidence, Edge, EdgeKey, SymbolId};

use crate::{EdgeFilter, GraphIndex, GraphRead, order};

const READ_PAGE_SIZE: usize = 256;

/// Bounds and relationship constraints applied to a graph traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraversalOptions {
    /// Constraints applied to every traversed edge.
    pub filter: EdgeFilter,
    /// Maximum number of edges from the seed to a returned symbol.
    pub max_depth: u32,
    /// Maximum number of returned non-seed symbols.
    pub max_nodes: usize,
}

/// One reachable symbol and its selected path toward the seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalStep {
    /// The reachable structural identity.
    pub symbol: SymbolId,
    /// The previous symbol on the selected path from the seed.
    pub parent: SymbolId,
    /// The original selected edge. For impact it points from `symbol` to
    /// `parent`; for trace it points from `parent` to `symbol`.
    pub via: Edge,
    /// The selected path's minimum edge distance from the seed.
    pub depth: u32,
    /// The minimum confidence of all edges on the selected path.
    pub path_confidence: Confidence,
}

/// Which traversal bound omitted reachable non-seed symbols, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TraversalTruncation {
    /// A reachable non-seed symbol was omitted because `max_depth` was reached.
    pub depth: bool,
    /// A reachable non-seed symbol was omitted because `max_nodes` was reached.
    pub limit: bool,
}

impl TraversalTruncation {
    /// Whether either traversal bound omitted a reachable non-seed symbol.
    pub const fn any(self) -> bool {
        self.depth || self.limit
    }

    /// Combines two truncation records by logical OR.
    pub const fn merge(self, other: Self) -> Self {
        Self {
            depth: self.depth || other.depth,
            limit: self.limit || other.limit,
        }
    }
}

/// The result of a bounded traversal.
///
/// Edges are owned so the result remains valid after a database cursor advances
/// or an in-memory index is replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TraversalResult {
    /// One selected path row per reachable non-seed structural identity.
    pub steps: Vec<TraversalStep>,
    /// Whether a matching reachable non-seed symbol was omitted by a bound.
    pub truncated: bool,
    /// Which traversal bound(s) omitted reachable non-seed symbols.
    pub truncation: TraversalTruncation,
}

#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Incoming,
    Outgoing,
}

struct Candidate {
    parent: SymbolId,
    via: Edge,
    path_confidence: Confidence,
}

impl Candidate {
    fn is_better_than(&self, other: &Self) -> bool {
        match self.path_confidence.cmp(&other.path_confidence) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => match order::cmp_edge_keys(&self.via.key(), &other.via.key()) {
                Ordering::Less => true,
                Ordering::Greater => false,
                Ordering::Equal => self.parent < other.parent,
            },
        }
    }
}

struct FrontierStep {
    symbol: SymbolId,
    path_confidence: Confidence,
}

/// Traverse matching outgoing edges from `seed` in deterministic breadth-first
/// order, with the same paging, path selection and bounds as [`crate::impact`].
/// The seed is never returned, even when the graph contains cycles.
pub fn trace<R: GraphRead>(
    reader: &R,
    seed: &SymbolId,
    options: TraversalOptions,
) -> Result<TraversalResult, R::Error> {
    traverse(reader, seed, options, Direction::Outgoing)
}

impl GraphIndex {
    /// In-memory convenience wrapper around the generic, fallible [`trace`].
    pub fn trace(&self, seed: &SymbolId, options: TraversalOptions) -> TraversalResult {
        match trace(self, seed, options) {
            Ok(result) => result,
            Err(never) => match never {},
        }
    }
}

pub(crate) fn traverse<R: GraphRead>(
    reader: &R,
    seed: &SymbolId,
    options: TraversalOptions,
    direction: Direction,
) -> Result<TraversalResult, R::Error> {
    let mut steps = Vec::new();
    let mut visited = BTreeSet::new();
    visited.insert(seed.clone());
    let mut frontier = vec![FrontierStep {
        symbol: seed.clone(),
        path_confidence: Confidence::Exact,
    }];
    let mut depth = 0_u32;

    loop {
        let remaining = options.max_nodes.saturating_sub(steps.len());
        let mut candidates = BTreeMap::<SymbolId, Candidate>::new();
        let mut node_bound_omits_work = false;
        for parent in &frontier {
            let mut after: Option<EdgeKey> = None;
            loop {
                let page = match direction {
                    Direction::Incoming => reader.incoming(
                        &parent.symbol,
                        options.filter,
                        after.as_ref(),
                        READ_PAGE_SIZE,
                    ),
                    Direction::Outgoing => reader.outgoing(
                        &parent.symbol,
                        options.filter,
                        after.as_ref(),
                        READ_PAGE_SIZE,
                    ),
                }?;
                for edge in page.items {
                    let symbol = match direction {
                        Direction::Incoming => &edge.from,
                        Direction::Outgoing => &edge.to,
                    };
                    if visited.contains(symbol) {
                        continue;
                    }
                    if depth >= options.max_depth || remaining == 0 {
                        let truncation = TraversalTruncation {
                            depth: depth >= options.max_depth,
                            limit: remaining == 0,
                        };
                        return Ok(TraversalResult {
                            steps,
                            truncated: true,
                            truncation,
                        });
                    }
                    let symbol = symbol.clone();
                    let candidate = Candidate {
                        parent: parent.symbol.clone(),
                        path_confidence: parent.path_confidence.min(edge.confidence),
                        via: edge,
                    };
                    if let Some(existing) = candidates.get_mut(&symbol) {
                        if candidate.is_better_than(existing) {
                            *existing = candidate;
                        }
                    } else if candidates.len() < remaining {
                        candidates.insert(symbol, candidate);
                    } else {
                        node_bound_omits_work = true;
                        // Keep only the lowest IDs, as the unbounded breadth-first
                        // selection would, without retaining a whole wide frontier.
                        if candidates
                            .last_key_value()
                            .is_some_and(|(last, _)| symbol < *last)
                        {
                            candidates.pop_last();
                            candidates.insert(symbol, candidate);
                        }
                    }
                }
                let Some(next) = page.next else { break };
                after = Some(next);
            }
        }

        if candidates.is_empty() {
            return Ok(TraversalResult {
                steps,
                truncated: false,
                truncation: TraversalTruncation::default(),
            });
        }
        // `depth < options.max_depth <= u32::MAX` holds whenever a candidate was inserted.
        let next_depth = depth + 1;

        let mut next_frontier = Vec::with_capacity(candidates.len());
        for (symbol, candidate) in candidates {
            visited.insert(symbol.clone());
            next_frontier.push(FrontierStep {
                symbol: symbol.clone(),
                path_confidence: candidate.path_confidence,
            });
            steps.push(TraversalStep {
                symbol,
                parent: candidate.parent,
                via: candidate.via,
                depth: next_depth,
                path_confidence: candidate.path_confidence,
            });
        }
        if node_bound_omits_work {
            return Ok(TraversalResult {
                steps,
                truncated: true,
                truncation: TraversalTruncation {
                    depth: false,
                    limit: true,
                },
            });
        }
        frontier = next_frontier;
        depth = next_depth;
    }
}
