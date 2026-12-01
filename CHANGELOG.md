# Changelog

This file tracks notable changes to code2graph.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0]

### Added

- Core `code2graph` crate with tree-sitter extraction across 23 languages gated by 22 Cargo feature flags.
- Lossless `SymbolId` v1 wire format aligned with SCIP display strings. Global IDs encode `{ version: 1, scip, lang }`, and local IDs encode `{ version: 1, scip, file }`.
- Neutral `FileFacts` and `CodeGraph` schemas with `#[non_exhaustive]` public enums (`Language`, `LanguageAvailability`, `SymbolKind`, `EntryPoint`, `Visibility`, `RefRole`, `TypeRefContext`, `ScopeKind`, `BindingKind`, `BindingTarget`, `Confidence`, `Provenance`, `FfiAbi`).
- Custom cross-artifact code-to-SQL extraction via `BindingRules`, `QueryBindingRule`, `extract_path_with_bindings`, and `extract_file_with_bindings`.
- Package manifest enrichment via `package::from_manifest` (`manifest` feature) and `package::enrich_file_facts`.
- Pluggable resolution behind `Resolver`: `SymbolTableResolver` (Tier-A `NameOnly`) and `ScopeGraphResolver` (Tier-B scopes, imports, qualified paths). `ScopeGraphResolver` follows re-export chains including Rust `pub use`, TS/JS barrels, and Python `__init__.py`.
- Additional resolvers behind `Resolver`: `ConformanceResolver`, `LocalTypedCallResolver`, `FfiBridgeResolver`, `ExternalResolver`, `NormalizedNameResolver`, and `LayeredResolver` (`default_scoped`, `default_dense`).
- Incremental Tier-B resolution via `IncrementalGraph` (`try_upsert`, `try_apply_changes`) and `TrackedIncrementalGraph`.
- Storage-free `code2graph-query` crate with `GraphIndex`, `GraphRead`, `EdgeFilter`, `incoming`/`outgoing`/`impact` traversal, and cursor pagination (`GraphPage`).
- `code2graph-cli` (`c2g` binary) with `index`, `status`, `symbols`, `def`, `usages`, `callers`, `callees`, `impact`, `diff-impact`, `imports`, `module-deps`, `references`, and `cache` commands.
- Incremental SQLite and zstd CLI cache with `path`, `status`, `compact`, `rebuild`, `clear`, and `prune` subcommands.
- CLI guardrails: `--allow-partial` omission handling capped at 256 entries, implicit home and filesystem root refusal, and `snake_case` `--json` envelopes.
- Python bindings (`code2graph-rs` via PyO3/maturin, Python `>=3.9`) and Node.js/Bun bindings (`@nodedb-lab/code2graph` via napi-rs, 6 platform targets).
- Native binding APIs: `extract`, `extract_with_bindings` / `extractWithBindings`, batch `extract_files` / `extractFiles`, `build_graph` / `buildGraph` (`"name"`, `"scope"`, `"dense"`, and `ffi`), `IncrementalGraph`, `GraphIndex`, and `language_of` / `languageOf`.
- Evaluation harness (`code2graph-eval`) with golden fixtures and SCIP oracle scoring against real repositories (`anyhow`, `ky`, `click`).
