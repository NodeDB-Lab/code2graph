# Changelog

All notable changes to `code2graph` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
