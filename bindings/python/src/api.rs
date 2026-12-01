// SPDX-License-Identifier: Apache-2.0

//! Extraction, resolution, and module registration entry points.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use code2graph_core::{
    BindingRules, CodeGraph, FfiBridgeResolver, FileFacts, Language, LayeredResolver,
    QueryBindingRule, Resolver, SymbolTableResolver, extract_path, extract_path_with_bindings,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pythonize::{depythonize, pythonize};

use crate::incremental::IncrementalGraph;
use crate::query::GraphIndex;

const PARALLEL_EXTRACT_THRESHOLD: usize = 8;

#[pyfunction]
fn extract<'py>(py: Python<'py>, file: &str, source: &str) -> PyResult<Bound<'py, PyAny>> {
    let facts = py
        .detach(|| extract_path(file, source))
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    pythonize(py, &facts).map_err(Into::into)
}

#[derive(serde::Deserialize)]
struct QueryBindingRuleRaw {
    lang: String,
    construct: String,
    sql_arg: usize,
}

fn build_binding_rules(
    custom_rules: Option<&Bound<'_, PyAny>>,
    include_defaults: bool,
) -> PyResult<BindingRules> {
    let mut rules = if include_defaults {
        BindingRules::with_defaults()
    } else {
        BindingRules::empty()
    };
    if let Some(list) = custom_rules {
        let raw: Vec<QueryBindingRuleRaw> =
            depythonize(list).map_err(|e| PyValueError::new_err(e.to_string()))?;
        for r in raw {
            let lang = Language::from_tag(&r.lang).ok_or_else(|| {
                PyValueError::new_err(format!("unknown language tag {:?}", r.lang))
            })?;
            rules.register(QueryBindingRule {
                lang,
                construct: r.construct,
                sql_arg: r.sql_arg,
            });
        }
    }
    Ok(rules)
}

fn extract_batch(
    files: &[(String, String)],
    rules: &BindingRules,
) -> code2graph_core::Result<Vec<FileFacts>> {
    let workers = if files.len() >= PARALLEL_EXTRACT_THRESHOLD {
        std::thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1)
            .min(files.len())
    } else {
        1
    };
    if workers <= 1 {
        return files
            .iter()
            .map(|(path, source)| extract_path_with_bindings(path, source, rules))
            .collect();
    }

    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let chunks: Vec<code2graph_core::Result<Vec<(usize, FileFacts)>>> =
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut out = Vec::new();
                        loop {
                            if failed.load(Ordering::Relaxed) {
                                break;
                            }
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            if idx >= files.len() {
                                break;
                            }
                            let (path, source) = &files[idx];
                            match extract_path_with_bindings(path, source, rules) {
                                Ok(facts) => out.push((idx, facts)),
                                Err(err) => {
                                    failed.store(true, Ordering::Relaxed);
                                    return Err(err);
                                }
                            }
                        }
                        Ok(out)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| match handle.join() {
                    Ok(result) => result,
                    Err(payload) => std::panic::resume_unwind(payload),
                })
                .collect()
        });

    let mut ordered: Vec<Option<FileFacts>> = vec![None; files.len()];
    for chunk in chunks {
        for (idx, facts) in chunk? {
            ordered[idx] = Some(facts);
        }
    }
    Ok(ordered
        .into_iter()
        .map(|slot| slot.expect("every input file index was extracted"))
        .collect())
}

/// Extract facts AND cross-artifact code→SQL references. Applies the built-in
/// query-binding rules when `include_defaults` is true (default);
/// `custom_rules` (optional) registers project-specific constructs on top.
#[pyfunction]
#[pyo3(signature = (file, source, custom_rules = None, include_defaults = true))]
fn extract_with_bindings<'py>(
    py: Python<'py>,
    file: &str,
    source: &str,
    custom_rules: Option<&Bound<'py, PyAny>>,
    include_defaults: bool,
) -> PyResult<Bound<'py, PyAny>> {
    let rules = build_binding_rules(custom_rules, include_defaults)?;
    let facts = py
        .detach(|| extract_path_with_bindings(file, source, &rules))
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    pythonize(py, &facts).map_err(Into::into)
}

/// Extract facts from a batch of `(path, source)` pairs while releasing the GIL.
#[pyfunction]
#[pyo3(signature = (files, rules = None, include_defaults = true))]
fn extract_files<'py>(
    py: Python<'py>,
    files: Vec<(String, String)>,
    rules: Option<&Bound<'py, PyAny>>,
    include_defaults: bool,
) -> PyResult<Bound<'py, PyAny>> {
    let binding_rules = build_binding_rules(rules, include_defaults)?;
    let facts = py
        .detach(|| extract_batch(&files, &binding_rules))
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    pythonize(py, &facts).map_err(Into::into)
}

fn resolve_tier(facts: &[FileFacts], tier: &str, ffi: bool) -> code2graph_core::Result<CodeGraph> {
    match (tier, ffi) {
        ("name", false) => SymbolTableResolver.resolve(facts),
        ("name", true) => LayeredResolver::new(vec![
            Box::new(SymbolTableResolver),
            Box::new(FfiBridgeResolver),
        ])
        .resolve(facts),
        ("scope", false) => LayeredResolver::default_scoped().resolve(facts),
        ("scope", true) => LayeredResolver::new(vec![
            Box::new(LayeredResolver::default_scoped()),
            Box::new(FfiBridgeResolver),
        ])
        .resolve(facts),
        // `default_dense()` already includes `FfiBridgeResolver`.
        ("dense", _) => LayeredResolver::default_dense().resolve(facts),
        _ => unreachable!("tier validated before resolve_tier"),
    }
}

#[pyfunction]
#[pyo3(signature = (files, tier = "name", ffi = false))]
fn build_graph<'py>(
    py: Python<'py>,
    files: &Bound<'py, PyAny>,
    tier: &str,
    ffi: bool,
) -> PyResult<Bound<'py, PyAny>> {
    if !matches!(tier, "name" | "scope" | "dense") {
        return Err(PyValueError::new_err(format!(
            "unknown tier {tier:?}; expected \"name\", \"scope\", or \"dense\""
        )));
    }
    let facts: Vec<FileFacts> =
        depythonize(files).map_err(|error| PyValueError::new_err(error.to_string()))?;
    let graph = py
        .detach(|| resolve_tier(&facts, tier, ffi))
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    pythonize(py, &graph).map_err(Into::into)
}

#[pyfunction]
fn language_of(path: &str) -> Option<&'static str> {
    code2graph_core::Language::from_path(path).map(code2graph_core::Language::as_str)
}

#[pymodule]
pub fn code2graph(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(extract, m)?)?;
    m.add_function(wrap_pyfunction!(extract_files, m)?)?;
    m.add_function(wrap_pyfunction!(extract_with_bindings, m)?)?;
    m.add_function(wrap_pyfunction!(build_graph, m)?)?;
    m.add_function(wrap_pyfunction!(language_of, m)?)?;
    m.add_class::<GraphIndex>()?;
    m.add_class::<IncrementalGraph>()?;
    Ok(())
}
