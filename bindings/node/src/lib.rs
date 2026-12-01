// SPDX-License-Identifier: Apache-2.0

//! Node.js / Bun bindings for code2graph.

mod api;
mod convert;
mod incremental;
mod query;

pub use api::{
    QueryBindingRuleInput, SourceFileInput, build_graph, extract, extract_files,
    extract_with_bindings, language_of,
};
pub use incremental::IncrementalGraph;
pub use query::GraphIndex;
