# SPDX-License-Identifier: Apache-2.0

import unittest

from code2graph import (
    GraphIndex,
    IncrementalGraph,
    build_graph,
    extract,
    extract_files,
    extract_with_bindings,
)


class PythonApiTests(unittest.TestCase):
    def test_build_graph_tiers_and_ffi(self):
        # Default tier remains "name" for backward compatibility.
        # Two same-named definitions force NameOnly fan-out in SymbolTableResolver.
        provider_a = extract("alpha.py", "def helper():\n    pass\n")
        provider_b = extract("beta.py", "def helper():\n    pass\n")
        unimported_caller = extract("caller.py", "def run():\n    helper()\n")
        default_graph = build_graph([provider_a, provider_b, unimported_caller])
        self.assertTrue(
            any(
                e["provenance"] == "SymbolTable" and e["confidence"] == "NameOnly"
                for e in default_graph["edges"]
            )
        )

        # "scope" uses LayeredResolver::default_scoped(), emitting LocalType edges.
        php_facts = extract(
            "src/c.php",
            "<?php class Repo { function save(){} } function run(Repo $r){ $r->save(); }",
        )
        scoped_graph = build_graph([php_facts], tier="scope")
        self.assertTrue(
            any(e["provenance"] == "LocalType" for e in scoped_graph["edges"])
        )

        # "scope" excludes NameOnly SymbolTable edges, while "dense" includes them.
        scoped_unimported = build_graph(
            [provider_a, provider_b, unimported_caller], tier="scope"
        )
        self.assertEqual(scoped_unimported["edges"], [])
        dense_unimported = build_graph(
            [provider_a, provider_b, unimported_caller], tier="dense"
        )
        self.assertTrue(
            any(
                e["provenance"] == "SymbolTable" and e["confidence"] == "NameOnly"
                for e in dense_unimported["edges"]
            )
        )

        # FFI bridge composition across tiers.
        rust_ffi = extract("src/ext.rs", "#[pyfunction]\npub fn tokenize() -> u32 { 0 }\n")
        py_ffi = extract("app.py", "def run():\n    tokenize()\n")

        scope_no_ffi = build_graph([rust_ffi, py_ffi], tier="scope")
        self.assertFalse(
            any(e["provenance"] == "FfiBridge" for e in scope_no_ffi["edges"])
        )

        for kwargs in (
            {"tier": "scope", "ffi": True},
            {"tier": "name", "ffi": True},
            {"tier": "dense"},
        ):
            graph = build_graph([rust_ffi, py_ffi], **kwargs)
            self.assertTrue(
                any(
                    e["provenance"] == "FfiBridge"
                    and e["to"]["scip"].endswith("ext/tokenize().")
                    for e in graph["edges"]
                ),
                f"expected FfiBridge edge for {kwargs}",
            )

        with self.assertRaisesRegex(ValueError, "unknown tier"):
            build_graph([provider_a], tier="invalid")

    def test_extract_with_bindings_include_defaults(self):
        sql_src = 'cursor.execute("SELECT id FROM users")\n'
        with_defaults = extract_with_bindings("src/app.py", sql_src)
        self.assertTrue(
            any(r["cross_artifact"] and r["name"] == "users" for r in with_defaults["references"])
        )

        without_defaults = extract_with_bindings(
            "src/app.py", sql_src, include_defaults=False
        )
        self.assertFalse(
            any(r["cross_artifact"] for r in without_defaults["references"])
        )

        mixed_src = 'my_sql("SELECT id FROM orders")\ncursor.execute("SELECT id FROM users")\n'
        custom_only = extract_with_bindings(
            "src/app.py",
            mixed_src,
            [{"lang": "python", "construct": "my_sql", "sql_arg": 0}],
            include_defaults=False,
        )
        cross_names = {
            r["name"] for r in custom_only["references"] if r["cross_artifact"]
        }
        self.assertIn("orders", cross_names)
        self.assertNotIn("users", cross_names)

    def test_extract_files_sequential_parallel_order_and_rules(self):
        self.assertEqual(extract_files([]), [])

        small = [
            ("a.py", "def fn_a():\n    pass\n"),
            ("b.py", "def fn_b():\n    pass\n"),
            ("c.py", "def fn_c():\n    pass\n"),
        ]
        small_out = extract_files(small, include_defaults=False)
        self.assertEqual([item["file"] for item in small_out], ["a.py", "b.py", "c.py"])
        self.assertEqual(small_out, [extract(p, s) for p, s in small])

        # >= 8 files triggers std::thread::scope parallel batch path and preserves order.
        batch = [
            (f"mod_{i:02d}.py", f"def fn_{i:02d}():\n    pass\n") for i in range(12)
        ]
        batch_out = extract_files(batch, include_defaults=False)
        self.assertEqual(
            [item["file"] for item in batch_out], [path for path, _ in batch]
        )
        self.assertEqual(
            [
                [s["name"] for s in item["symbols"] if s["kind"] == "Function"]
                for item in batch_out
            ],
            [[f"fn_{i:02d}"] for i in range(12)],
        )

        # Binding rule control on extract_files.
        sql_batch = [("src/app.py", 'cursor.execute("SELECT id FROM users")\n')]
        default_batch = extract_files(sql_batch)
        self.assertTrue(
            any(
                r["cross_artifact"] and r["name"] == "users"
                for r in default_batch[0]["references"]
            )
        )
        empty_rules_batch = extract_files(sql_batch, include_defaults=False)
        self.assertFalse(
            any(r["cross_artifact"] for r in empty_rules_batch[0]["references"])
        )

        with self.assertRaises(ValueError):
            extract_files([("a.py", "def ok(): pass\n"), ("bad.unknown", "x")])

    def test_incremental_graph_lifecycle_and_validation(self):
        inc = IncrementalGraph()
        self.assertEqual(inc.file_count(), 0)
        self.assertEqual(inc.resolve(), {"symbols": [], "edges": []})

        alpha = extract("alpha.py", "def process():\n    pass\n")
        beta = extract("beta.py", "def process():\n    pass\n")
        main_alpha = extract(
            "main.py", "from alpha import process\n\ndef run():\n    process()\n"
        )
        main_beta = extract(
            "main.py", "from beta import process\n\ndef run():\n    process()\n"
        )

        inc.upsert(alpha)
        inc.upsert(beta)
        inc.upsert(main_alpha)
        self.assertEqual(inc.file_count(), 3)

        graph = inc.resolve()
        self.assertTrue(
            any(
                e["role"] == "Call" and "alpha" in e["to"]["scip"]
                for e in graph["edges"]
            )
        )
        # Compatible with GraphIndex.
        index = GraphIndex(graph)
        self.assertEqual(len(index.symbols_named("process")), 2)

        # Re-upsert main.py pointing at beta.
        inc.upsert(main_beta)
        self.assertEqual(inc.file_count(), 3)
        updated = inc.resolve()
        self.assertTrue(
            any(
                e["role"] == "Call" and "beta" in e["to"]["scip"]
                for e in updated["edges"]
            )
        )
        self.assertFalse(
            any(
                e["role"] == "Call" and "alpha" in e["to"]["scip"]
                for e in updated["edges"]
            )
        )

        # Remove existing and missing files.
        inc.remove("alpha.py")
        self.assertEqual(inc.file_count(), 2)
        self.assertFalse(any(s["file"] == "alpha.py" for s in inc.resolve()["symbols"]))
        inc.remove("does_not_exist.py")
        self.assertEqual(inc.file_count(), 2)

        # Structurally invalid FileFacts raises ValueError and leaves store untouched.
        bad = extract("broken.py", "def broken():\n    pass\n")
        bad["scopes"][0]["parent"] = 999
        with self.assertRaises(ValueError):
            inc.upsert(bad)
        self.assertEqual(inc.file_count(), 2)


if __name__ == "__main__":
    unittest.main()
