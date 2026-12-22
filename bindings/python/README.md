# code2graph Python bindings

`code2graph-rs` exposes the Rust extractor and resolver as Python values. It returns neutral symbols, references, and edges. It performs no storage or policy work.

## Usage

Import functions and classes from the `code2graph` module:

```python
from code2graph import (
    GraphIndex,
    IncrementalGraph,
    build_graph,
    extract,
    extract_files,
    extract_with_bindings,
    language_of,
)

facts = extract("src/lib.rs", "pub fn hello() {}")
graph = build_graph([facts], tier="scope")
tag = language_of("src/main.go")  # "go"
```

`build_graph(files, tier="name", ffi=False)` releases the GIL and accepts three `tier` values plus an optional `ffi` flag:

| Option | Behavior |
| --- | --- |
| `"name"` (default) | Runs `SymbolTableResolver` (fast, recall-first, `NameOnly` confidence). |
| `"scope"` | Runs `LayeredResolver::default_scoped()` (lexical scope, import, qualified path, conformance, and local-typed call resolution with `Scoped`/`Exact` confidence). |
| `"dense"` | Runs `LayeredResolver::default_dense()` (full stack: name table, scope graph, FFI bridge, conformance, local-typed calls, external imports, and case-folded names). |
| `ffi` (default `False`) | Adds `FfiBridgeResolver` when `tier` is `"name"` or `"scope"`. Ignored for `"dense"`, which already includes FFI bridges. |

`extract_with_bindings(file, source, custom_rules=None, include_defaults=True)` extracts symbols, references, and embedded code-to-SQL references. Built-in query-binding rules run when `include_defaults` is `True`. Pass `custom_rules` as `{"lang": str, "construct": str, "sql_arg": int}` dictionaries to add project rules.

`extract_files(files, rules=None, include_defaults=True)` extracts `(path, source)` pairs in input order while releasing the GIL. Extraction runs across worker threads when `len(files) >= 8`.

`IncrementalGraph` keeps a Tier-B resolved graph current one file at a time:

```python
inc = IncrementalGraph()
inc.upsert(extract("alpha.py", "def helper():\n    pass\n"))
inc.upsert(extract("main.py", "from alpha import helper\ndef run():\n    helper()\n"))
graph = inc.resolve()
count = inc.file_count()
inc.remove("main.py")
```

## Identity wire format

Facts and graphs encode `SymbolId` losslessly. Global identities use an object with `version: 1`, `scip`, and `lang`; local identities use `version: 1`, `scip`, and `file`. The `scip` value stays compatible with SCIP tooling, but SCIP has no language or local-file coordinate, so applications must retain the whole object when persisting or forwarding facts. Deserialization also accepts the legacy plain SCIP string for compatibility, though it cannot preserve those identity coordinates. `GraphIndex` deliberately rejects that lossy form for identity lookup and traversal.

## GraphIndex queries

`GraphIndex` accepts a resolved `CodeGraph` dictionary whose symbol and edge IDs are lossless structural-ID dictionaries. Python method names and serde payload fields use snake_case:

```python
index = GraphIndex(graph)
index.symbol(symbol_id)  # a locally defined symbol or None
index.symbols_named("run")
index.ids_with_scip(symbol_id["scip"])  # plural: SCIP display strings can collide
index.incoming(symbol_id, 50, "Call", "Scoped", "ScopeGraph")
index.outgoing(symbol_id, 50)
index.impact(symbol_id, 3, 100, "Call", "Scoped", "ScopeGraph")
index.trace(symbol_id, 3, 100, "Call", "Scoped", "ScopeGraph")
```

Global IDs are `{ "version": 1, "scip": ..., "lang": ... }`; local IDs are `{ "version": 1, "scip": ..., "file": ... }`. `ids_with_scip` is plural because globals with different `lang` coordinates and locals with different `file` coordinates can have identical SCIP display strings. Edges may also contain endpoint-only IDs: they are traversable, but `symbol` returns `None` for them.

`incoming`, `outgoing`, `impact`, and `trace` accept optional `role`, `min_confidence`, and `provenance` filters. Valid role values are `Call`, `IsImplementation`, `Import`, `ModuleRef`, `TypeRef`, `Read`, and `Write`. Confidence values are `Heuristic`, `NameOnly`, `Scoped`, and `Exact`. Provenance values are `SymbolTable`, `ScopeGraph`, `FfiBridge`, `Conformance`, `LocalType`, `NormalizedName`, `External`, and `CrossArtifact`. All provided filters are conjoined. Omitted filters allow every role and provenance and use `Heuristic` as the confidence floor. `limit` must be a positive `u32`, and output order is deterministic. `impact` follows incoming edges and `trace` follows outgoing edges; both exclude the seed, terminate cycles, and return `{ "steps": ..., "truncated": ..., "truncation": {"depth": bool, "limit": bool} }`. `truncated` is true only if a depth or node bound omitted a matching reachable ID, and `truncation` reports which bound triggered. No `visited` field is returned.

After `maturin develop`, or after installing the wheel produced by `maturin build`, run `python -m unittest bindings/python/tests/test_api.py bindings/python/tests/test_query.py` from the repository root to exercise this surface.
