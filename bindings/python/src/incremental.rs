// SPDX-License-Identifier: Apache-2.0

//! Owned incremental Tier-B resolution handle.

use code2graph_core::{FileFacts, IncrementalGraph as NativeIncrementalGraph};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pythonize::{depythonize, pythonize};

/// Stateful incremental Tier-B resolution store.
#[pyclass]
#[derive(Default)]
pub struct IncrementalGraph {
    inner: NativeIncrementalGraph,
}

#[pymethods]
impl IncrementalGraph {
    /// Create an empty incremental graph store.
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Validate `facts` and atomically insert or replace its file subgraph.
    fn upsert(&mut self, py: Python<'_>, facts: &Bound<'_, PyAny>) -> PyResult<()> {
        let facts: FileFacts =
            depythonize(facts).map_err(|error| PyValueError::new_err(error.to_string()))?;
        py.detach(|| self.inner.try_upsert(&facts))
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    /// Remove `path` and its definitions from the store (no-op if absent).
    fn remove(&mut self, py: Python<'_>, path: &str) {
        py.detach(|| self.inner.remove(path));
    }

    /// Return the current resolved `CodeGraph` dictionary.
    fn resolve(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let graph = py.detach(|| self.inner.graph());
        pythonize(py, &graph).map(Bound::unbind).map_err(Into::into)
    }

    /// Return the number of files currently held in the store.
    fn file_count(&self) -> usize {
        self.inner.len()
    }
}
