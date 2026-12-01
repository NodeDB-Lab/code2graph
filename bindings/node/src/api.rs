// SPDX-License-Identifier: Apache-2.0

//! Extraction and resolution entry points.

use std::num::NonZeroUsize;

use code2graph_core::{
    BindingRules, FfiBridgeResolver, FileFacts, Language, LayeredResolver, QueryBindingRule,
    Resolver, SymbolTableResolver, extract_path, extract_path_with_bindings,
};
use napi_derive::napi;
use serde_json::Value;

use crate::convert::to_napi_err;

/// Extract symbols and references from a single source file.
#[napi]
pub fn extract(file: String, source: String) -> napi::Result<Value> {
    let facts = extract_path(&file, &source).map_err(to_napi_err)?;
    serde_json::to_value(&facts).map_err(to_napi_err)
}

/// A custom query-binding rule: `construct` (e.g. "mydb::sql") in `lang` carries
/// embedded SQL in argument `sqlArg`.
#[napi(object)]
pub struct QueryBindingRuleInput {
    pub lang: String,
    pub construct: String,
    pub sql_arg: u32,
}

/// Input file path and source text for batch extraction.
#[napi(object)]
pub struct SourceFileInput {
    pub path: String,
    pub source: String,
}

fn build_binding_rules(
    custom_rules: Option<Vec<QueryBindingRuleInput>>,
    include_defaults: Option<bool>,
) -> napi::Result<BindingRules> {
    let mut rules = if include_defaults.unwrap_or(true) {
        BindingRules::with_defaults()
    } else {
        BindingRules::empty()
    };
    for raw in custom_rules.unwrap_or_default() {
        let lang = Language::from_tag(&raw.lang).ok_or_else(|| {
            napi::Error::from_reason(format!("unknown language tag {:?}", raw.lang))
        })?;
        rules.register(QueryBindingRule {
            lang,
            construct: raw.construct,
            sql_arg: raw.sql_arg as usize,
        });
    }
    Ok(rules)
}

fn extract_one_value(input: &SourceFileInput, rules: &BindingRules) -> Result<Value, String> {
    let facts = extract_path_with_bindings(&input.path, &input.source, rules)
        .map_err(|error| error.to_string())?;
    serde_json::to_value(&facts).map_err(|error| error.to_string())
}

/// Extract facts AND cross-artifact code→SQL references. Applies the built-in
/// query-binding rules (sqlx/diesel/knex/execute/…) when `includeDefaults` is
/// omitted or `true`; `customRules` (optional) registers project-specific
/// constructs on top of the ruleset.
#[napi]
pub fn extract_with_bindings(
    file: String,
    source: String,
    custom_rules: Option<Vec<QueryBindingRuleInput>>,
    include_defaults: Option<bool>,
) -> napi::Result<Value> {
    let rules = build_binding_rules(custom_rules, include_defaults)?;
    let facts = extract_path_with_bindings(&file, &source, &rules).map_err(to_napi_err)?;
    serde_json::to_value(&facts).map_err(to_napi_err)
}

/// Extract facts and cross-artifact references from multiple source files in
/// input order. Runs in parallel using `std::thread::scope` when
/// `files.len() >= 8`.
#[napi]
pub fn extract_files(
    files: Vec<SourceFileInput>,
    rules: Option<Vec<QueryBindingRuleInput>>,
    include_defaults: Option<bool>,
) -> napi::Result<Vec<Value>> {
    let binding_rules = build_binding_rules(rules, include_defaults)?;
    let workers = if files.len() >= 8 {
        std::thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1)
            .min(files.len())
            .max(1)
    } else {
        1
    };

    if workers == 1 {
        return files
            .iter()
            .map(|input| extract_one_value(input, &binding_rules).map_err(napi::Error::from_reason))
            .collect();
    }

    let chunk_size = files.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(|| {
                    chunk
                        .iter()
                        .map(|input| extract_one_value(input, &binding_rules))
                        .collect::<Vec<_>>()
                })
            })
            .collect();

        let mut results = Vec::with_capacity(files.len());
        for handle in handles {
            let chunk_results = handle
                .join()
                .map_err(|_| napi::Error::from_reason("extraction worker thread panicked"))?;
            for res in chunk_results {
                results.push(res.map_err(napi::Error::from_reason)?);
            }
        }
        Ok(results)
    })
}

/// Resolve extracted facts into a code graph.
#[napi]
pub fn build_graph(files: Value, tier: Option<String>, ffi: Option<bool>) -> napi::Result<Value> {
    let facts: Vec<FileFacts> = serde_json::from_value(files).map_err(to_napi_err)?;
    let include_ffi = ffi.unwrap_or(false);
    let graph = match tier.as_deref().unwrap_or("name") {
        "name" if include_ffi => LayeredResolver::new(vec![
            Box::new(SymbolTableResolver),
            Box::new(FfiBridgeResolver),
        ])
        .resolve(&facts)
        .map_err(to_napi_err)?,
        "name" => SymbolTableResolver.resolve(&facts).map_err(to_napi_err)?,
        "scope" if include_ffi => LayeredResolver::new(vec![
            Box::new(LayeredResolver::default_scoped()),
            Box::new(FfiBridgeResolver),
        ])
        .resolve(&facts)
        .map_err(to_napi_err)?,
        "scope" => LayeredResolver::default_scoped()
            .resolve(&facts)
            .map_err(to_napi_err)?,
        "dense" => LayeredResolver::default_dense()
            .resolve(&facts)
            .map_err(to_napi_err)?,
        other => {
            return Err(napi::Error::from_reason(format!(
                "unknown tier {other:?}; expected \"name\", \"scope\", or \"dense\""
            )));
        }
    };
    serde_json::to_value(&graph).map_err(to_napi_err)
}

/// Return the canonical language tag for a file path, or `null` if unrecognized.
#[napi]
pub fn language_of(path: String) -> Option<String> {
    Language::from_path(&path).map(|language| language.as_str().to_string())
}
