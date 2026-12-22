# Changelog

All notable changes to `code2graph` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0]

### Added

- **Forward call tracing**: Added the `c2g trace` CLI command, `code2graph_query::trace`, `GraphIndex::trace` across Rust, Node.js, and Python bindings, and the `code2graph_trace` tool in the Pi extension.
- **Recursive traversal**: Added `--recursive` traversal (up to 1,000 edges deep) for `c2g trace`, `c2g impact`, and `c2g diff-impact`.
- **Structured truncation reporting**: Added truncation details distinguishing `depth` limits from `--limit` on traversal results in `code2graph-query`, Node.js, and Python bindings, plus clearer human CLI truncation messages.

### Changed

- **`0.x` Rust API updates**: `TraversalResult` is now `#[non_exhaustive]` and includes `truncation`; `CommandRequest` and `CommandOutput` add `Trace` variants; `OutputEnvelope` equality compares wire fields only.

### Fixed

- Accurate truncation reporting in the Pi extension when multiple targets overlap.
- Clearer native-binding version validation in the Pi extension when `GraphIndex.trace` is missing.
- Release workflow reliability: longer npm publish propagation polling, cleaner GitHub Release creation, and Pi workflow authentication and smoke-test setup.

## [0.1.1]

### Fixed

- Restored canonical `NodeDB-Lab` repository URL casing in npm package manifests so `--provenance` verification succeeds during npm publishing.

## [0.1.0]

### Added

- **Core extraction (`code2graph`)**: Tree-sitter symbol, reference, and scope extraction across 23 languages (each gated behind a Cargo feature), SCIP-aligned lossless `SymbolId` v1 wire format, custom code-to-SQL binding rules, and package manifest enrichment.
- **Cross-file resolution**: Pluggable `Resolver` tiers — name-only (`SymbolTableResolver`), scope- and import-aware (`ScopeGraphResolver` with re-export chain resolution), receiver-typed conformance and local-typed call passes, FFI boundary bridging, external dependency resolution, composed `LayeredResolver` presets, and `IncrementalGraph`.
- **In-memory query index (`code2graph-query`)**: Storage-free `GraphIndex` for symbol lookup, filtered incoming/outgoing edge traversal, transitive impact analysis, and cursor pagination.
- **CLI (`code2graph-cli` / `c2g`)**: Standalone project indexing and query tool with an incremental SQLite + zstd cache, cache lifecycle commands, `--allow-partial` omission guardrails, and consistent `snake_case` `--json` output.
- **Native bindings**: Python (`code2graph-rs`) and Node.js / Bun (`@nodedb-lab/code2graph`) packages exposing single-file and batch extraction, tiered graph resolution, `IncrementalGraph`, and `GraphIndex`.
- **Evaluation harness (`code2graph-eval`)**: Golden fixtures and SCIP oracle scoring for measuring resolution precision and recall.
