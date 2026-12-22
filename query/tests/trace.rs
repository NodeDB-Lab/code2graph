// SPDX-License-Identifier: Apache-2.0

use code2graph::{
    CodeGraph, Confidence, Descriptor, Edge, Occurrence, Provenance, RefRole, SymbolId,
};
use code2graph_query::{EdgeFilter, GraphIndex, TraversalOptions, TraversalTruncation};

fn id(name: &str) -> SymbolId {
    SymbolId::global("rust", vec![Descriptor::Term(name.into())])
}

fn edge(from: &SymbolId, to: &SymbolId, confidence: Confidence, byte: usize) -> Edge {
    Edge {
        from: from.clone(),
        to: to.clone(),
        role: RefRole::Call,
        confidence,
        provenance: Provenance::ScopeGraph,
        occ: Occurrence {
            file: "src/lib.rs".into(),
            line: 1,
            col: 0,
            byte,
        },
    }
}

fn graph(edges: Vec<Edge>) -> GraphIndex {
    GraphIndex::from_graph(CodeGraph {
        symbols: vec![],
        edges,
    })
    .unwrap()
}

fn options(max_depth: u32, max_nodes: usize) -> TraversalOptions {
    TraversalOptions {
        filter: EdgeFilter::new(Confidence::Heuristic).with_role(RefRole::Call),
        max_depth,
        max_nodes,
    }
}

#[test]
fn forward_trace_selects_shortest_paths_then_strongest_confidence_and_terminates_cycles() {
    let seed = id("seed");
    let left = id("left");
    let right = id("right");
    let shared = id("shared");
    let descendant = id("descendant");
    let graph = graph(vec![
        edge(&seed, &left, Confidence::NameOnly, 1),
        edge(&seed, &right, Confidence::Exact, 2),
        edge(&left, &shared, Confidence::Exact, 3),
        edge(&right, &shared, Confidence::Scoped, 4),
        edge(&shared, &descendant, Confidence::Exact, 5),
        edge(&descendant, &seed, Confidence::Exact, 6),
    ]);

    let result = graph.trace(&seed, options(10, 10));
    assert_eq!(result.steps.len(), 4);
    assert!(!result.truncated);
    let shared_step = result
        .steps
        .iter()
        .find(|step| step.symbol == shared)
        .unwrap();
    assert_eq!(shared_step.depth, 2);
    assert_eq!(shared_step.parent, right);
    assert_eq!(shared_step.path_confidence, Confidence::Scoped);
    assert_eq!(shared_step.via.from, shared_step.parent);
    assert_eq!(shared_step.via.to, shared_step.symbol);
    let descendant_step = result
        .steps
        .iter()
        .find(|step| step.symbol == descendant)
        .unwrap();
    assert_eq!(descendant_step.depth, 3);
    assert_eq!(descendant_step.path_confidence, Confidence::Scoped);
}

#[test]
fn forward_trace_reports_only_reachable_work_omitted_by_bounds() {
    let seed = id("seed");
    let next = id("next");
    let tail = id("tail");
    let chain = graph(vec![
        edge(&seed, &next, Confidence::Exact, 1),
        edge(&next, &tail, Confidence::Exact, 2),
    ]);

    assert!(chain.trace(&seed, options(0, 10)).truncated);
    assert!(chain.trace(&seed, options(10, 0)).truncated);
    assert!(chain.trace(&seed, options(1, 10)).truncated);
    assert!(chain.trace(&seed, options(10, 1)).truncated);
    assert!(!chain.trace(&seed, options(2, 2)).truncated);
    assert!(
        !graph(vec![edge(&seed, &seed, Confidence::Exact, 1)])
            .trace(&seed, options(0, 0))
            .truncated
    );
}

#[test]
fn forward_trace_applies_filters_at_every_depth() {
    let seed = id("seed");
    let next = id("next");
    let wrong_role = id("wrong_role");
    let low_confidence = id("low_confidence");
    let graph = graph(vec![
        edge(&seed, &next, Confidence::Exact, 1),
        Edge {
            role: RefRole::Read,
            ..edge(&next, &wrong_role, Confidence::Exact, 2)
        },
        edge(&next, &low_confidence, Confidence::NameOnly, 3),
    ]);
    let result = graph.trace(
        &seed,
        TraversalOptions {
            filter: EdgeFilter::new(Confidence::Scoped).with_role(RefRole::Call),
            max_depth: 10,
            max_nodes: 10,
        },
    );
    assert_eq!(result.steps.len(), 1);
    assert_eq!(result.steps[0].symbol, next);
    assert!(!result.truncated);
}

#[test]
fn wide_forward_frontier_keeps_stable_lowest_ids_and_strongest_paths_under_a_node_limit() {
    let seed = id("seed");
    let left = id("left");
    let right = id("right");
    let mut edges = vec![
        edge(&seed, &left, Confidence::NameOnly, 0),
        edge(&seed, &right, Confidence::Exact, 1),
    ];
    for number in 0..300 {
        edges.push(edge(
            &left,
            &id(&format!("node{number:03}")),
            Confidence::Exact,
            number + 2,
        ));
    }
    edges.push(edge(&right, &id("node000"), Confidence::Exact, 400));
    let result = graph(edges).trace(&seed, options(10, 4));

    assert!(result.truncated);
    assert_eq!(
        result
            .steps
            .iter()
            .map(|step| &step.symbol)
            .collect::<Vec<_>>(),
        vec![&left, &right, &id("node000"), &id("node001")]
    );
    assert_eq!(result.steps[2].parent, right);
    assert_eq!(result.steps[2].path_confidence, Confidence::Exact);
}

#[test]
fn thousand_edge_depth_bound_omits_only_deeper_reachable_nodes_in_both_directions() {
    let ids: Vec<_> = (0..=1_001)
        .map(|number| id(&format!("node{number:04}")))
        .collect();
    let edges = ids
        .windows(2)
        .enumerate()
        .map(|(byte, pair)| edge(&pair[0], &pair[1], Confidence::Exact, byte))
        .collect();
    let graph = graph(edges);

    let forward = graph.trace(&ids[0], options(1_000, 2_000));
    assert_eq!(forward.steps.len(), 1_000);
    assert_eq!(forward.steps.last().unwrap().symbol, ids[1_000]);
    assert!(forward.truncated);
    assert_eq!(
        forward.truncation,
        TraversalTruncation {
            depth: true,
            limit: false,
        }
    );
    let reverse = graph.impact(&ids[1_001], options(1_000, 2_000));
    assert_eq!(reverse.steps.len(), 1_000);
    assert_eq!(reverse.steps.last().unwrap().symbol, ids[1]);
    assert!(reverse.truncated);
    assert_eq!(
        reverse.truncation,
        TraversalTruncation {
            depth: true,
            limit: false,
        }
    );
}

#[test]
fn forward_trace_handles_empty_leaf_non_call_roles_and_shuffled_determinism() {
    let seed = id("seed");
    let reader = id("reader");
    let target = id("target");
    let leaf = id("leaf");
    let mut read_edge = edge(&seed, &reader, Confidence::Exact, 0);
    read_edge.role = RefRole::Read;
    let mut import_edge = edge(&reader, &target, Confidence::Scoped, 1);
    import_edge.role = RefRole::Import;
    let call_edge = edge(&seed, &leaf, Confidence::Exact, 2);

    let forward_graph = graph(vec![
        read_edge.clone(),
        import_edge.clone(),
        call_edge.clone(),
    ]);
    let reversed_graph = graph(vec![call_edge, import_edge, read_edge]);

    // Isolated / leaf seed produces an empty, non-truncated traversal.
    let leaf_result = forward_graph.trace(&leaf, options(10, 10));
    assert!(leaf_result.steps.is_empty());
    assert!(!leaf_result.truncated);
    assert_eq!(leaf_result.truncation, TraversalTruncation::default());

    // Unfiltered EdgeFilter traverses non-Call roles (Read, Import) as well as Call.
    let unfiltered = TraversalOptions {
        filter: EdgeFilter::new(Confidence::Heuristic),
        max_depth: 10,
        max_nodes: 10,
    };
    let all_forward = forward_graph.trace(&seed, unfiltered);
    let all_reversed = reversed_graph.trace(&seed, unfiltered);
    assert_eq!(all_forward, all_reversed);
    assert_eq!(
        all_forward
            .steps
            .iter()
            .map(|step| (&step.symbol, step.depth))
            .collect::<Vec<_>>(),
        vec![(&leaf, 1), (&reader, 1), (&target, 2)]
    );

    // Explicit non-Call role filter traverses only matching role edges.
    let read_only = forward_graph.trace(
        &seed,
        TraversalOptions {
            filter: EdgeFilter::new(Confidence::Heuristic).with_role(RefRole::Read),
            max_depth: 10,
            max_nodes: 10,
        },
    );
    assert_eq!(
        read_only
            .steps
            .iter()
            .map(|step| &step.symbol)
            .collect::<Vec<_>>(),
        vec![&reader]
    );
    assert!(!read_only.truncated);

    // Limit-only truncation sets `truncation.limit` without `truncation.depth`.
    let limited = forward_graph.trace(
        &seed,
        TraversalOptions {
            filter: EdgeFilter::new(Confidence::Heuristic),
            max_depth: 10,
            max_nodes: 1,
        },
    );
    assert!(limited.truncated);
    assert_eq!(
        limited.truncation,
        TraversalTruncation {
            depth: false,
            limit: true,
        }
    );
}
