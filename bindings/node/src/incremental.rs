// SPDX-License-Identifier: Apache-2.0

//! Owned incremental cross-file graph handle.

use code2graph_core::FileFacts;
use code2graph_core::resolve::IncrementalGraph as NativeIncrementalGraph;
use napi_derive::napi;
use serde_json::Value;

use crate::convert::to_napi_err;

/// An owned incremental cross-file graph store that updates one file at a time.
#[napi]
pub struct IncrementalGraph {
    inner: NativeIncrementalGraph,
}

impl Default for IncrementalGraph {
    fn default() -> Self {
        Self::new()
    }
}

#[napi]
impl IncrementalGraph {
    /// Construct an empty incremental graph store.
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: NativeIncrementalGraph::new(),
        }
    }

    /// Validate and upsert extracted facts for one file.
    #[napi]
    pub fn upsert(&mut self, facts: Value) -> napi::Result<()> {
        let facts: FileFacts = serde_json::from_value(facts).map_err(to_napi_err)?;
        self.inner.try_upsert(&facts).map_err(to_napi_err)
    }

    /// Remove a file and its symbols/edges from the store.
    #[napi]
    pub fn remove(&mut self, path: String) {
        self.inner.remove(&path);
    }

    /// Resolve and return the current `CodeGraph`.
    #[napi]
    pub fn resolve(&self) -> napi::Result<Value> {
        let graph = self.inner.graph();
        serde_json::to_value(&graph).map_err(to_napi_err)
    }
}
