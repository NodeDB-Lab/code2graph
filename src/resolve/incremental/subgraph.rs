// SPDX-License-Identifier: Apache-2.0

//! Per-file (intra-file) Tier-B resolution.
//!
//! [`build_subgraph`] performs ALL of a file's isolated resolution work — local
//! and parameter bindings, same-file definitions — and emits them as fully
//! resolved [`Edge`]s. Any reference whose resolution depends on *other* files
//! (path-qualified calls, imports) is deferred as a [`PendingRef`] for the
//! cross-file stitch phase. Nothing here looks at any file but its own: caller
//! attribution indexes only `f.symbols`, so the result is a true per-file
//! subgraph that a future incremental store can build and cache in isolation.

use super::hash::HashMap;

use crate::graph::types::{
    Binding, BindingKind, BindingTarget, Confidence, Edge, FileFacts, Occurrence, Provenance,
    RefRole, Scope, ScopeId, Symbol,
};
use crate::symbol::SymbolId;

use super::super::{enclosing_symbol_index, normalize_from_path};

/// Schema version for opaque [`FileSubgraph`] persistence blobs.
pub const FILE_SUBGRAPH_SCHEMA_VERSION: u32 = 1;

/// A cross-file reference whose resolution is deferred to the stitch phase.
/// Qualified calls, imports, and unqualified same-namespace cross-file calls
/// all reduce to "match `name` whose namespace chain ends with `segs`,
/// uniquely" — they differ only in `role` and `confidence`.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone)]
pub(crate) struct PendingRef {
    /// Caller (resolved intra-file).
    pub from: SymbolId,
    /// Leaf name to look up.
    pub name: String,
    /// Normalized qualifier / import-path segments.
    pub segs: Vec<String>,
    pub role: RefRole,
    pub occ: Occurrence,
    /// Confidence to stamp on the resolved edge. Explicit written paths
    /// (qualified calls, imports) are [`Confidence::Exact`]; an unqualified
    /// same-namespace cross-file match (e.g. a Go same-package call) is
    /// [`Confidence::Scoped`] — consistent with same-file Definition resolution.
    pub confidence: Confidence,
    /// True when `segs` came from an *explicit written qualifier* (`Recv.method()`
    /// / `mod::fn()`). Such refs match against the enclosing descriptor chain
    /// (namespaces *and* types) so a module/class qualifier resolves, not just a
    /// namespace one. All other pending refs (imports, same-namespace deferrals,
    /// cross-artifact `TypeRef`s) match on the namespace chain only.
    pub qualified: bool,
    /// Restrict a TypeRef to actual type definitions rather than modules.
    pub type_only: bool,
    /// Mirrors [`Reference::cross_artifact`](crate::graph::types::Reference::cross_artifact).
    /// When true, the stitch phase forces the resolved edge to
    /// [`Confidence::NameOnly`](crate::graph::types::Confidence::NameOnly) +
    /// [`Provenance::CrossArtifact`](crate::graph::types::Provenance::CrossArtifact),
    /// regardless of `confidence` above — a bare cross-language name match is
    /// never scope-precise. Defaulted on deserialize for back-compat with
    /// older persisted blobs that predate this field.
    #[cfg_attr(feature = "serde", serde(default))]
    pub cross_artifact: bool,
}

/// Decide `(confidence, provenance)` for a resolved edge, honoring the
/// cross-artifact override: a cross-artifact reference always forces
/// [`Confidence::NameOnly`] + [`Provenance::CrossArtifact`] — a bare
/// cross-language/embedded name match is never scope-precise, regardless of
/// `base_confidence`. Otherwise `base_confidence` pairs with
/// [`Provenance::ScopeGraph`]. Shared by every call site (both phases) so the
/// override rule has one implementation.
pub(crate) fn edge_tags(
    cross_artifact: bool,
    base_confidence: Confidence,
) -> (Confidence, Provenance) {
    if cross_artifact {
        (Confidence::NameOnly, Provenance::CrossArtifact)
    } else {
        (base_confidence, Provenance::ScopeGraph)
    }
}

/// A public module alias created by a Rust `pub use` declaration.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReExport {
    /// Namespace path of the module publishing `name`.
    pub module_path: Vec<String>,
    /// Local public name, including an `as` alias when present.
    pub name: String,
    /// Fully normalized source path, including the source leaf.
    pub source_path: Vec<String>,
}

/// The resolution facts for ONE file, isolated from all other files.
///
/// A `FileSubgraph` is the per-file unit of incremental Tier-B resolution.
/// Its fields are intentionally `pub(crate)` — the type is `pub` so a consumer
/// can name it as a serialization/deserialization target (e.g. `serde_json::from_str::<FileSubgraph>(…)`),
/// but the internal fields remain crate-private so `PendingRef` (also crate-private)
/// does not leak into the public API and the blob stays opaque to callers.
///
/// To obtain a `FileSubgraph` for persistence, use [`IncrementalGraph::subgraph`];
/// to restore one, use [`IncrementalGraph::upsert_subgraph`].
///
/// [`IncrementalGraph::subgraph`]: super::store::IncrementalGraph::subgraph
/// [`IncrementalGraph::upsert_subgraph`]: super::store::IncrementalGraph::upsert_subgraph
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone)]
pub struct FileSubgraph {
    /// Persistence format version. Rejecting unknown versions prevents silently
    /// restoring facts under changed invariants.
    pub(crate) schema_version: u32,
    /// File key that owns this isolated subgraph.
    pub(crate) owner_file: String,
    /// This file's symbols (a clone of `f.symbols`).
    pub(crate) symbols: Vec<Symbol>,
    /// Fully-resolved local/param/same-file-definition edges.
    pub(crate) intra_edges: Vec<Edge>,
    /// Cross-file refs awaiting the global index.
    pub(crate) pending: Vec<PendingRef>,
    /// Public aliases exported by this file's module.
    #[cfg_attr(feature = "serde", serde(default))]
    pub(crate) reexports: Vec<ReExport>,
}

/// Resolve everything in `f` that can be resolved without other files, deferring
/// cross-file references as [`PendingRef`]s. See module docs.
pub(crate) fn build_subgraph(f: &FileFacts) -> FileSubgraph {
    let symbols = f.symbols.clone();

    // All of this file's symbols index into `symbols` (every one belongs to
    // `f.file`), so caller attribution is per-file — no global flattened vec.
    let all_idxs: Vec<usize> = (0..symbols.len()).collect();

    // Per-file binding index (scope → its bindings), built before the reference
    // loop so it borrows `f.bindings` independently of `f.references`.
    let mut bindings_by_scope: HashMap<ScopeId, Vec<&Binding>> = HashMap::default();
    for b in &f.bindings {
        bindings_by_scope.entry(b.scope).or_default().push(b);
    }

    let root_module_path = symbols
        .iter()
        .filter(|s| s.kind == crate::graph::types::SymbolKind::Module)
        .max_by_key(|s| s.span.len())
        .map(module_namespaces_for_reexport)
        .unwrap_or_default();

    // Precompute normalized import-path segments once per unique from_path.
    // Many references in a file can resolve to the same import binding (e.g. an
    // imported name used 50 times); without this cache, `normalize_from_path`
    // would re-split and re-filter the same string on every such reference.
    let mut import_segs_cache: HashMap<&str, Vec<String>> = HashMap::default();
    for b in &f.bindings {
        if let BindingTarget::Import(fp) = &b.target {
            import_segs_cache.entry(fp.as_str()).or_insert_with(|| {
                if fp.starts_with('.') {
                    resolve_module_source_path(f, &root_module_path, fp.as_str())
                } else {
                    normalize_from_path(fp.as_str())
                        .into_iter()
                        .map(str::to_owned)
                        .collect()
                }
            });
        }
    }

    // This file's own namespace (the package, for Go), derived from any defined
    // symbol's `Namespace` descriptors. All of a file's symbols share it. Used
    // to defer unqualified, unbound references so the stitch phase can match a
    // same-namespace definition in another file (e.g. a Go same-package call
    // with no import). Empty when the file defines no namespaced symbol — then
    // we never defer (nothing to match against; Tier-B never fakes precision).
    let file_namespace: Vec<String> = symbols
        .iter()
        .find(|s| s.id.namespaces_iter().next().is_some())
        .map(|s| s.id.namespaces_iter().map(str::to_owned).collect())
        .unwrap_or_default();

    let reexports = collect_reexports(f, &symbols);

    let mut intra_edges: Vec<Edge> = Vec::new();
    let mut pending: Vec<PendingRef> = Vec::new();

    for r in &f.references {
        // Caller attribution — needed by both the qualified and unqualified
        // paths. Indexes only this file's symbols (isolation).
        let Some(from_idx) = enclosing_symbol_index(&symbols, &all_idxs, r.occ.byte) else {
            continue; // unattributable reference — skip, like Tier-A
        };
        let from = symbols[from_idx].id.clone();

        // MODULE REFERENCE: a `mod x;` declaration or an intermediate module
        // segment of an import path names a MODULE itself. It resolves by unique
        // module name (v1: empty `segs` — an ambiguous module name yields no
        // edge, honestly). Module decls / use-paths are module-level, so this is
        // NOT gated on `r.scope`; it is deferred for the module-only stitch path.
        if r.role == RefRole::ModuleRef {
            pending.push(PendingRef {
                from,
                name: r.name.clone(),
                segs: Vec::new(),
                role: RefRole::ModuleRef,
                occ: r.occ.clone(),
                confidence: Confidence::Scoped,
                qualified: false,
                type_only: false,
                cross_artifact: r.cross_artifact,
            });
            continue;
        }

        // Type-only references without a path qualifier bypass lexical module
        // bindings and resolve only against actual type definitions.
        if r.role == RefRole::TypeRef && r.type_ref_ctx.is_some() && r.qualifier.is_none() {
            pending.push(PendingRef {
                from,
                name: r.name.clone(),
                segs: Vec::new(),
                role: r.role,
                occ: r.occ.clone(),
                confidence: Confidence::Scoped,
                qualified: false,
                type_only: true,
                cross_artifact: r.cross_artifact,
            });
            continue;
        }

        // QUALIFIED CALL: explicit written path → unique global match against the
        // target's enclosing descriptor chain. Bypasses scope_walk entirely (this
        // is a path lookup, not lexical resolution). Deferred to the stitch phase
        // with `qualified: true`, so it matches the qualifier against BOTH
        // namespace AND type descriptors — `mod_a::process` (namespace qualifier)
        // and `Alpha.compute` / `Service.helper` (a module/class/object *type*
        // qualifier) both resolve. The qualifier names a *container*, never the
        // member, so matching drops the leaf descriptor and suffix-matches the rest.
        //
        // REMAINING LIMITATION: a type-qualified call resolves only when the
        // member is extracted as a top-level symbol under that type (true for
        // Ruby `module`/Kotlin `object` methods). Rust `Type::assoc_fn()` inside
        // an `impl` block is still not extracted as a top-level symbol, so it does
        // not resolve — an honest extraction gap, not a matching one. Precision is
        // never faked: stitch only emits an edge on a UNIQUE match.
        if let Some(qual) = &r.qualifier {
            let segs = normalize_from_path(qual);
            let crate_root_type = r.role == RefRole::TypeRef
                && r.type_ref_ctx.is_some()
                && matches!(qual.as_str(), "crate" | "::");
            if !segs.is_empty() || crate_root_type {
                pending.push(PendingRef {
                    from,
                    name: r.name.clone(),
                    segs: segs.into_iter().map(str::to_string).collect(),
                    role: r.role,
                    occ: r.occ.clone(),
                    confidence: Confidence::Exact,
                    qualified: true,
                    type_only: r.role == RefRole::TypeRef && r.type_ref_ctx.is_some(),
                    cross_artifact: r.cross_artifact,
                });
            }
            continue; // qualified ref handled (deferred or honest no-op)
        }

        // UNQUALIFIED: lexical scope_walk path (needs r.scope). No scope info on
        // the reference → no Tier-B edge.
        let Some(start) = r.scope else { continue };

        let Some(binding) = scope_walk(&r.name, r.occ.byte, start, &f.scopes, &bindings_by_scope)
        else {
            // CROSS-ARTIFACT TYPE REFERENCE: a `TypeRef` that no in-file binding
            // satisfies may name a definition in a DIFFERENT artifact/namespace
            // entirely — e.g. a Rust field type `users: Repo<users>` naming a SQL
            // `users` table symbol that carries an EMPTY namespace. Scoping it to
            // THIS file's namespace (below) would never match such a target, so a
            // TypeRef instead defers with EMPTY segs: stitch matches it to the
            // globally UNIQUE symbol of that name across all artifacts/namespaces.
            // Precision is preserved by stitch's `unique_match` — zero or 2+
            // candidates yield no edge, so this never fakes precision; it only
            // adds recall where the name is globally unambiguous.
            if r.role == RefRole::TypeRef {
                pending.push(PendingRef {
                    from,
                    name: r.name.clone(),
                    segs: Vec::new(),
                    role: r.role,
                    occ: r.occ.clone(),
                    confidence: Confidence::Scoped,
                    qualified: false,
                    type_only: r.type_ref_ctx.is_some(),
                    cross_artifact: r.cross_artifact,
                });
                continue;
            }

            // Not bound anywhere visible in this file. It may be a same-namespace
            // definition in ANOTHER file (e.g. a Go same-package call with no
            // import). Defer it scoped to THIS file's namespace so stitch matches
            // only a sibling-file def of the same package — never cross-package,
            // and a no-op for languages whose files have distinct namespaces.
            // No namespace known (symbol-less file) → drop (don't fake precision).
            if !file_namespace.is_empty() {
                pending.push(PendingRef {
                    from,
                    name: r.name.clone(),
                    segs: file_namespace.clone(),
                    role: r.role,
                    occ: r.occ.clone(),
                    confidence: Confidence::Scoped,
                    qualified: false,
                    type_only: false,
                    cross_artifact: r.cross_artifact,
                });
            }
            continue;
        };

        match binding.kind {
            BindingKind::Local | BindingKind::Param => {
                // A name-use exactly at its own binding's introduction site is
                // the definition, not a reference — emit no self-edge. (In
                // Python, `base = helper()` both defines `base` and is its write
                // site; the write must not resolve to itself.)
                if binding.intro == r.occ.byte {
                    continue;
                }
                // Stable, unique id for the local: file + scope + name + intro
                // byte distinguishes shadowing bindings of one name.
                let local_id = format!(
                    "{}@{}:{}@{}",
                    f.file, binding.scope, binding.name, binding.intro
                );
                let to = SymbolId::local(f.file.clone(), local_id);

                let (confidence, provenance) = edge_tags(r.cross_artifact, Confidence::Exact);
                intra_edges.push(Edge {
                    from,
                    to,
                    role: r.role,
                    confidence,
                    provenance,
                    occ: r.occ.clone(),
                });
            }
            BindingKind::Definition => {
                // Same-file definition: resolve to the bound symbol's identity,
                // precisely.
                if let BindingTarget::Def(target_id) = &binding.target {
                    // A definition never links to itself (same-file recursion) —
                    // parity with Tier-A, which skips `i == from_idx`.
                    if &from != target_id {
                        let (confidence, provenance) =
                            edge_tags(r.cross_artifact, Confidence::Scoped);
                        intra_edges.push(Edge {
                            from,
                            to: target_id.clone(),
                            role: r.role,
                            confidence,
                            provenance,
                            occ: r.occ.clone(),
                        });
                    }
                }
                // (A Definition binding always carries Def(_); the `if let` is
                // defensive.)
            }
            BindingKind::Import => {
                if let BindingTarget::Import(from_path) = &binding.target {
                    if binding.name == "*" {
                        continue;
                    }
                    let segs: &[String] = import_segs_cache
                        .get(from_path.as_str())
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let lookup_name = if r.role == RefRole::Import {
                        match r.imported_name.as_deref() {
                            Some("*") => continue,
                            Some(orig) => orig.to_owned(),
                            None => binding.name.clone(),
                        }
                    } else {
                        binding.name.clone()
                    };
                    if !segs.is_empty() {
                        // Among global symbols sharing the imported name, the
                        // stitch phase finds the UNIQUE one whose namespace chain
                        // ends with the import path segments.
                        pending.push(PendingRef {
                            from,
                            name: lookup_name,
                            segs: segs.to_vec(),
                            role: r.role,
                            occ: r.occ.clone(),
                            confidence: Confidence::Exact,
                            qualified: false,
                            type_only: false,
                            cross_artifact: r.cross_artifact,
                        });
                    }
                    // Empty segs → drop (Tier-B never fakes precision; Tier-A
                    // still provides recall via fan-out for those).
                }
                // No from_path → no edge.
            }
        }
    }

    FileSubgraph {
        schema_version: FILE_SUBGRAPH_SCHEMA_VERSION,
        owner_file: f.file.clone(),
        symbols,
        intra_edges,
        pending,
        reexports,
    }
}

fn module_namespaces_for_reexport(module: &Symbol) -> Vec<String> {
    let mut module_path: Vec<String> = module.id.namespaces_iter().map(str::to_owned).collect();
    if module_path.len() == 1 && matches!(module_path[0].as_str(), "lib" | "main" | "__init__") {
        module_path.clear();
    }
    module_path
}

fn is_python_init_file(file: &str) -> bool {
    file == "__init__.py"
        || file.ends_with("/__init__.py")
        || file == "__init__.pyi"
        || file.ends_with("/__init__.pyi")
}

fn is_js_barrel_lang(lang: &str) -> bool {
    matches!(lang, "typescript" | "javascript" | "svelte")
}

/// Resolve an import/re-export `source` (`from_path`) into normalized target
/// module namespace segments relative to `module_path` when relative, or from
/// root when absolute/package-scoped.
fn resolve_module_source_path(
    facts: &FileFacts,
    module_path: &[String],
    source: &str,
) -> Vec<String> {
    if facts.lang == "rust"
        || source == "crate"
        || source.starts_with("crate::")
        || source == "super"
        || source.starts_with("super::")
        || source == "self"
        || source.starts_with("self::")
        || source.contains("::")
    {
        if source == "crate" || source.starts_with("crate::") {
            return normalize_from_path(source)
                .into_iter()
                .map(str::to_owned)
                .collect();
        }
        let super_count = source
            .split("::")
            .take_while(|segment| *segment == "super")
            .count();
        let mut path = module_path.to_vec();
        for _ in 0..super_count {
            path.pop();
        }
        path.extend(normalize_from_path(source).into_iter().map(str::to_owned));
        return path;
    }

    if source.starts_with("./") || source.starts_with("../") {
        let mut path = module_path.to_vec();
        path.pop();
        for seg in source.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    path.pop();
                }
                _ => path.push(seg.to_owned()),
            }
        }
        let ends_at_dir = matches!(source.rsplit('/').next(), Some("" | "." | ".."));
        if path.is_empty() && is_js_barrel_lang(&facts.lang) && ends_at_dir {
            path.push("index".to_owned());
        }
        return path;
    }

    if source.starts_with('.') {
        if is_js_barrel_lang(&facts.lang) && (source == "." || source == "..") {
            let mut path = module_path.to_vec();
            path.pop();
            if source == ".." {
                path.pop();
            }
            if path.is_empty() {
                path.push("index".to_owned());
            }
            return path;
        }
        let dot_count = source.bytes().take_while(|&b| b == b'.').count();
        let pops = if is_python_init_file(&facts.file) {
            dot_count.saturating_sub(1)
        } else {
            dot_count
        };
        let mut path = module_path.to_vec();
        for _ in 0..pops {
            path.pop();
        }
        path.extend(
            normalize_from_path(&source[dot_count..])
                .into_iter()
                .map(str::to_owned),
        );
        return path;
    }

    normalize_from_path(source)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Walk lexical scopes outward from `start` looking for the binding that the
/// name resolves to. Returns the winning binding (caller dispatches on kind).
///
/// The walk goes outward only (child → parent), so a reference never sees
/// bindings in sibling or child scopes — block visibility falls out for free.
fn collect_reexports(facts: &FileFacts, symbols: &[Symbol]) -> Vec<ReExport> {
    facts
        .references
        .iter()
        .filter(|reference| reference.role == RefRole::Import && reference.is_reexport)
        .filter_map(|reference| {
            // `export * as ns from './x'` re-exports a namespace object rather than
            // forwarding individual symbols onto the enclosing module.
            if reference.name != "*" && reference.imported_name.as_deref() == Some("*") {
                return None;
            }
            let source = reference.from_path.as_deref()?;
            let module = symbols
                .iter()
                .filter(|symbol| {
                    symbol.kind == crate::graph::types::SymbolKind::Module
                        && symbol.span.contains(reference.occ.byte)
                })
                .min_by_key(|symbol| symbol.span.end.saturating_sub(symbol.span.start))?;
            let module_path = module_namespaces_for_reexport(module);
            let mut source_path = resolve_module_source_path(facts, &module_path, source);
            let leaf = if reference.name == "*" {
                "*".to_owned()
            } else {
                reference
                    .imported_name
                    .as_ref()
                    .unwrap_or(&reference.name)
                    .clone()
            };
            source_path.push(leaf);
            Some(ReExport {
                module_path,
                name: reference.name.clone(),
                source_path,
            })
        })
        .collect()
}

pub(crate) fn scope_walk<'b>(
    name: &str,
    ref_byte: usize,
    start: ScopeId,
    scopes: &[Scope],
    bindings_by_scope: &HashMap<ScopeId, Vec<&'b Binding>>,
) -> Option<&'b Binding> {
    let mut current = start;
    // Facts may come from deserialization at binding boundaries. A malformed
    // parent cycle must not turn resolution into an unbounded CPU loop.
    for _ in 0..scopes.len() {
        if let Some(cands) = bindings_by_scope.get(&current) {
            // Visible candidates in THIS scope, matching the name. On shadowing
            // (multiple matches), the latest introduction wins.
            let winner = cands
                .iter()
                .copied()
                .filter(|b| b.name == name && is_visible(b, ref_byte))
                .max_by_key(|b| b.intro);
            if let Some(b) = winner {
                return Some(b);
            }
        }
        current = scopes.get(current).and_then(|scope| scope.parent)?;
    }
    // More parent hops than scopes proves a cycle or malformed index chain.
    None
}

/// Visibility: `let` locals are position-gated (must be introduced before use);
/// params, definitions, and imports are visible scope-wide.
fn is_visible(b: &Binding, ref_byte: usize) -> bool {
    match b.kind {
        BindingKind::Local => b.intro <= ref_byte,
        BindingKind::Param | BindingKind::Definition | BindingKind::Import => true,
    }
}

#[cfg(all(test, feature = "rust"))]
mod tests {
    use super::*;
    use crate::extract::{Extractor, RustExtractor};

    /// All `TypeRef` pending refs `build_subgraph` defers for `f`.
    fn typeref_pendings(f: &FileFacts) -> Vec<PendingRef> {
        build_subgraph(f)
            .pending
            .into_iter()
            .filter(|p| p.role == RefRole::TypeRef)
            .collect()
    }

    /// A cross-artifact-style `TypeRef` — a field type whose definition lives in
    /// a DIFFERENT namespace and is unbound in this file — is deferred with EMPTY
    /// `segs`, so the stitch phase can match it by globally-unique name alone
    /// rather than by this file's namespace (which would never match a target in
    /// another artifact/namespace). This is the recall fix for cross_artifact.
    #[test]
    fn unbound_typeref_defers_with_empty_segs() {
        // `src/model.rs` → file namespace ["model"]. The field type `Users` has
        // no in-file binding (it is defined elsewhere), so it must defer empty.
        let consumer = RustExtractor
            .extract("pub struct Order { who: Users }", "src/model.rs")
            .unwrap();

        let users_pending: Vec<PendingRef> = typeref_pendings(&consumer)
            .into_iter()
            .filter(|p| p.name == "Users")
            .collect();

        assert_eq!(
            users_pending.len(),
            1,
            "expected exactly one deferred TypeRef for the unbound `Users`"
        );
        let p = &users_pending[0];
        assert!(
            p.segs.is_empty(),
            "cross-artifact TypeRef must defer with empty segs (match by unique \
             name across artifacts), got {:?}",
            p.segs
        );
        assert_eq!(
            p.confidence,
            Confidence::Scoped,
            "deferred TypeRef stays Scoped (never fakes Exact)"
        );
    }

    /// Precision contract: an empty-`segs` TypeRef matches the target only when
    /// it is GLOBALLY UNIQUE by name. With a single `Users` definition (in an
    /// empty-namespace `src/lib.rs`, a different namespace than the consumer)
    /// the unique-name match resolves to exactly one edge.
    #[test]
    fn cross_artifact_unique_typeref_resolves_one_edge() {
        use super::super::stitch::{GlobalIndex, stitch};

        // Target lives in an EMPTY namespace (src/lib.rs); consumer in ["model"].
        let provider = RustExtractor
            .extract("pub struct Users {}", "src/lib.rs")
            .unwrap();
        let consumer = RustExtractor
            .extract("pub struct Order { who: Users }", "src/model.rs")
            .unwrap();

        let provider_sub = build_subgraph(&provider);
        let consumer_sub = build_subgraph(&consumer);

        let mut index = GlobalIndex::new();
        index.insert_symbols(&provider_sub.owner_file, &provider_sub.symbols);

        let type_edges: Vec<Edge> = stitch(&consumer_sub.pending, &index)
            .into_iter()
            .filter(|e| e.role == RefRole::TypeRef && e.to.leaf_name() == Some("Users"))
            .collect();

        assert_eq!(
            type_edges.len(),
            1,
            "a globally-unique cross-namespace TypeRef must resolve to exactly \
             one ScopeGraph edge"
        );
        assert_eq!(type_edges[0].provenance, Provenance::ScopeGraph);
        assert_eq!(type_edges[0].confidence, Confidence::Scoped);
    }

    /// Precision contract (the other side): when TWO definitions share the name
    /// `Users`, the empty-`segs` match is ambiguous → stitch's `unique_match`
    /// emits NO edge. Empty segs widen recall but never fake precision.
    #[test]
    fn ambiguous_typeref_resolves_no_edge() {
        use super::super::stitch::{GlobalIndex, stitch};

        // Two distinct `Users` defs in different namespaces.
        let p1 = RustExtractor
            .extract("pub struct Users {}", "src/a.rs")
            .unwrap();
        let p2 = RustExtractor
            .extract("pub struct Users {}", "src/b.rs")
            .unwrap();
        let consumer = RustExtractor
            .extract("pub struct Order { who: Users }", "src/model.rs")
            .unwrap();

        let consumer_sub = build_subgraph(&consumer);

        let p1_sub = build_subgraph(&p1);
        let p2_sub = build_subgraph(&p2);
        let mut index = GlobalIndex::new();
        index.insert_symbols(&p1_sub.owner_file, &p1_sub.symbols);
        index.insert_symbols(&p2_sub.owner_file, &p2_sub.symbols);

        let type_edges = stitch(&consumer_sub.pending, &index)
            .into_iter()
            .filter(|e| e.role == RefRole::TypeRef && e.to.leaf_name() == Some("Users"))
            .count();

        assert_eq!(
            type_edges, 0,
            "two same-named definitions → ambiguous → no edge (precision preserved)"
        );
    }
}

#[cfg(test)]
mod reexport_tests {
    use super::*;
    use crate::graph::types::{
        BindingTarget, ByteSpan, Reference, ScopeKind, SymbolKind, Visibility,
    };
    use crate::symbol::Descriptor;

    fn mk_module(lang: &str, file: &str, ns: &[&str], len: usize) -> Symbol {
        let descriptors = ns
            .iter()
            .map(|s| Descriptor::Namespace((*s).to_owned()))
            .collect();
        Symbol {
            id: SymbolId::global(lang, descriptors),
            name: ns.last().copied().unwrap_or("").to_owned(),
            kind: SymbolKind::Module,
            visibility: Visibility::Public,
            entry_points: Vec::new(),
            file: file.to_owned(),
            line: 1,
            span: ByteSpan { start: 0, end: len },
            signature: String::new(),
        }
    }

    fn mk_fn(lang: &str, file: &str, ns: &[&str], name: &str) -> Symbol {
        let mut descriptors: Vec<Descriptor> = ns
            .iter()
            .map(|s| Descriptor::Namespace((*s).to_owned()))
            .collect();
        descriptors.push(Descriptor::Method {
            name: name.to_owned(),
            disambiguator: crate::symbol::MethodDisambiguator::empty(),
        });
        Symbol {
            id: SymbolId::global(lang, descriptors),
            name: name.to_owned(),
            kind: SymbolKind::Function,
            visibility: Visibility::Public,
            entry_points: Vec::new(),
            file: file.to_owned(),
            line: 1,
            span: ByteSpan { start: 0, end: 10 },
            signature: String::new(),
        }
    }

    #[test]
    fn collect_reexports_normalizes_ts_and_python_paths() {
        let ts_facts = FileFacts {
            file: "src/auth/index.ts".to_owned(),
            lang: "typescript".to_owned(),
            symbols: vec![mk_module(
                "typescript",
                "src/auth/index.ts",
                &["src", "auth", "index"],
                40,
            )],
            references: vec![
                Reference {
                    name: "PublicFn".to_owned(),
                    occ: Occurrence {
                        file: "src/auth/index.ts".to_owned(),
                        line: 1,
                        col: 0,
                        byte: 5,
                    },
                    role: RefRole::Import,
                    source_module: None,
                    from_path: Some("./impl".to_owned()),
                    is_reexport: true,
                    imported_name: Some("internalFn".to_owned()),
                    qualifier: None,
                    scope: Some(0),
                    type_ref_ctx: None,
                    cross_artifact: false,
                    self_receiver: false,
                },
                Reference {
                    name: "*".to_owned(),
                    occ: Occurrence {
                        file: "src/auth/index.ts".to_owned(),
                        line: 2,
                        col: 0,
                        byte: 25,
                    },
                    role: RefRole::Import,
                    source_module: None,
                    from_path: Some("../shared/wild".to_owned()),
                    is_reexport: true,
                    imported_name: Some("*".to_owned()),
                    qualifier: None,
                    scope: Some(0),
                    type_ref_ctx: None,
                    cross_artifact: false,
                    self_receiver: false,
                },
            ],
            scopes: vec![Scope {
                parent: None,
                span: ByteSpan { start: 0, end: 40 },
                kind: ScopeKind::Module,
            }],
            bindings: Vec::new(),
            ffi_exports: Vec::new(),
        };

        let ts_reexports = collect_reexports(&ts_facts, &ts_facts.symbols);
        assert_eq!(ts_reexports.len(), 2);
        assert_eq!(ts_reexports[0].module_path, vec!["src", "auth", "index"]);
        assert_eq!(ts_reexports[0].name, "PublicFn");
        assert_eq!(
            ts_reexports[0].source_path,
            vec!["src", "auth", "impl", "internalFn"]
        );
        assert_eq!(ts_reexports[1].name, "*");
        assert_eq!(
            ts_reexports[1].source_path,
            vec!["src", "shared", "wild", "*"]
        );

        let py_facts = FileFacts {
            file: "src/pkg/sub/__init__.py".to_owned(),
            lang: "python".to_owned(),
            symbols: vec![mk_module(
                "python",
                "src/pkg/sub/__init__.py",
                &["pkg", "sub"],
                40,
            )],
            references: vec![Reference {
                name: "Helper".to_owned(),
                occ: Occurrence {
                    file: "src/pkg/sub/__init__.py".to_owned(),
                    line: 1,
                    col: 0,
                    byte: 5,
                },
                role: RefRole::Import,
                source_module: None,
                from_path: Some("..base".to_owned()),
                is_reexport: true,
                imported_name: None,
                qualifier: None,
                scope: Some(0),
                type_ref_ctx: None,
                cross_artifact: false,
                self_receiver: false,
            }],
            scopes: vec![Scope {
                parent: None,
                span: ByteSpan { start: 0, end: 40 },
                kind: ScopeKind::Module,
            }],
            bindings: Vec::new(),
            ffi_exports: Vec::new(),
        };

        let py_reexports = collect_reexports(&py_facts, &py_facts.symbols);
        assert_eq!(py_reexports.len(), 1);
        assert_eq!(py_reexports[0].module_path, vec!["pkg", "sub"]);
        assert_eq!(py_reexports[0].source_path, vec!["pkg", "base", "Helper"]);
    }

    #[test]
    fn relative_import_from_subpackage_builds_non_empty_pending_ref() {
        use super::super::stitch::{GlobalIndex, stitch};

        let def_facts = FileFacts {
            file: "src/pkg/__init__.py".to_owned(),
            lang: "python".to_owned(),
            symbols: vec![
                mk_module("python", "src/pkg/__init__.py", &["pkg"], 30),
                mk_fn("python", "src/pkg/__init__.py", &["pkg"], "shared"),
            ],
            references: Vec::new(),
            scopes: vec![Scope {
                parent: None,
                span: ByteSpan { start: 0, end: 30 },
                kind: ScopeKind::Module,
            }],
            bindings: Vec::new(),
            ffi_exports: Vec::new(),
        };
        let consumer_facts = FileFacts {
            file: "src/pkg/worker.py".to_owned(),
            lang: "python".to_owned(),
            symbols: vec![mk_module(
                "python",
                "src/pkg/worker.py",
                &["pkg", "worker"],
                40,
            )],
            references: vec![Reference {
                name: "shared".to_owned(),
                occ: Occurrence {
                    file: "src/pkg/worker.py".to_owned(),
                    line: 1,
                    col: 0,
                    byte: 5,
                },
                role: RefRole::Import,
                source_module: None,
                from_path: Some(".".to_owned()),
                is_reexport: false,
                imported_name: None,
                qualifier: None,
                scope: Some(0),
                type_ref_ctx: None,
                cross_artifact: false,
                self_receiver: false,
            }],
            scopes: vec![Scope {
                parent: None,
                span: ByteSpan { start: 0, end: 40 },
                kind: ScopeKind::Module,
            }],
            bindings: vec![Binding {
                scope: 0,
                name: "shared".to_owned(),
                intro: 5,
                kind: BindingKind::Import,
                target: BindingTarget::Import(".".to_owned()),
                type_name: None,
            }],
            ffi_exports: Vec::new(),
        };

        let def_sub = build_subgraph(&def_facts);
        let consumer_sub = build_subgraph(&consumer_facts);
        assert_eq!(consumer_sub.pending.len(), 1);
        assert_eq!(consumer_sub.pending[0].segs, vec!["pkg"]);

        let index = GlobalIndex::from_subgraphs(&[def_sub, consumer_sub.clone()]);
        let edges = stitch(&consumer_sub.pending, &index);
        assert_eq!(edges.len(), 1);
        assert!(edges[0].to.to_scip_string().ends_with("pkg/shared()."));
    }
}
