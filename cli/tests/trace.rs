// SPDX-License-Identifier: Apache-2.0

use std::fmt::Write;
use std::path::Path;
use std::process::Command;

use code2graph_cli::{CommandRequest, ParseOutcome, parse_from};
use serde_json::Value;

fn project() -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("lib.rs"),
        concat!(
            "pub fn entry() { alpha(); beta(); }\n",
            "pub fn alpha() { shared(); }\n",
            "pub fn beta() { shared(); }\n",
            "pub fn shared() { deep(); }\n",
            "pub fn deep() { leaf(); }\n",
            "pub fn leaf() { alpha(); }\n",
            "pub fn outside() { entry(); }\n",
        ),
    )
    .unwrap();
    project
}

fn run(project: &Path, cache: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_c2g"))
        .current_dir(project)
        .env("XDG_CACHE_HOME", cache)
        .env("HOME", cache)
        .env("LOCALAPPDATA", cache)
        .env("APPDATA", cache)
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn id(project: &Path, cache: &Path, name: &str) -> Value {
    run(project, cache, &["def", name, "--no-cache"])["selector"]["ids"][0].clone()
}

fn step<'a>(output: &'a Value, symbol: &Value) -> &'a Value {
    output["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| &row["symbol"] == symbol)
        .unwrap_or_else(|| panic!("missing {symbol} in {output}"))
}

#[test]
fn trace_follows_callees_breadth_first_and_handles_diamonds_and_cycles() {
    let project = project();
    let cache = tempfile::tempdir().unwrap();
    let project = project.path();
    let cache = cache.path();
    let entry = id(project, cache, "entry");
    let alpha = id(project, cache, "alpha");
    let beta = id(project, cache, "beta");
    let shared = id(project, cache, "shared");
    let deep = id(project, cache, "deep");
    let leaf = id(project, cache, "leaf");

    let shallow = run(project, cache, &["trace", "entry", "--no-cache"]);
    assert_eq!(shallow["returned"], 3);
    assert_eq!(shallow["truncated"], true);
    assert_eq!(step(&shallow, &alpha)["depth"], 1);
    assert_eq!(step(&shallow, &beta)["depth"], 1);
    assert_eq!(step(&shallow, &shared)["depth"], 2);

    let recursive = run(
        project,
        cache,
        &["trace", "entry", "--recursive", "--no-cache"],
    );
    assert_eq!(recursive["selector"]["ids"][0], entry);
    assert_eq!(recursive["returned"], 5);
    assert_eq!(recursive["truncated"], false);
    assert_eq!(step(&recursive, &deep)["depth"], 3);
    assert_eq!(step(&recursive, &leaf)["depth"], 4);
    assert_eq!(step(&recursive, &leaf)["parent"], deep);
    for row in recursive["results"].as_array().unwrap() {
        assert_eq!(row["seed"], entry);
        assert_eq!(row["via"]["from"], row["parent"]);
        assert_eq!(row["via"]["to"], row["symbol"]);
        assert_eq!(row["via"]["role"], "call");
    }
    assert_eq!(
        recursive["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["symbol"] == shared)
            .count(),
        1,
        "the shared callee is returned once despite two paths"
    );
    let cached = run(project, cache, &["trace", "entry", "--recursive"]);
    assert_eq!(cached["results"], recursive["results"]);
    assert_eq!(cached["truncated"], recursive["truncated"]);

    let entry_id = serde_json::to_string(&entry).unwrap();
    let by_id = run(
        project,
        cache,
        &["trace", "--id-json", &entry_id, "--recursive", "--no-cache"],
    );
    assert_eq!(by_id["results"], recursive["results"]);

    let human = Command::new(env!("CARGO_BIN_EXE_c2g"))
        .current_dir(project)
        .env("XDG_CACHE_HOME", cache)
        .env("HOME", cache)
        .env("LOCALAPPDATA", cache)
        .env("APPDATA", cache)
        .args(["trace", "entry", "--no-cache"])
        .output()
        .unwrap();
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(
        human.contains(&format!(
            "depth 1 {} -> {}",
            entry["scip"].as_str().unwrap(),
            alpha["scip"].as_str().unwrap()
        )),
        "{human}"
    );
    assert!(
        human.contains("depth limit reached"),
        "default depth=2 truncation should report depth limit: {human}"
    );

    let limit_human = Command::new(env!("CARGO_BIN_EXE_c2g"))
        .current_dir(project)
        .env("XDG_CACHE_HOME", cache)
        .env("HOME", cache)
        .env("LOCALAPPDATA", cache)
        .env("APPDATA", cache)
        .args([
            "trace",
            "entry",
            "--recursive",
            "--limit",
            "2",
            "--no-cache",
        ])
        .output()
        .unwrap();
    assert!(limit_human.status.success());
    let limit_human = String::from_utf8(limit_human.stdout).unwrap();
    assert!(
        limit_human.contains("result limit reached"),
        "recursive --limit truncation should report result limit: {limit_human}"
    );
}

#[test]
fn trace_respects_depth_result_and_edge_filters() {
    let project = project();
    let cache = tempfile::tempdir().unwrap();
    let project = project.path();
    let cache = cache.path();

    for args in [
        &["trace", "entry", "--depth", "0", "--no-cache"][..],
        &[
            "trace",
            "entry",
            "--recursive",
            "--limit",
            "0",
            "--no-cache",
        ][..],
    ] {
        let output = run(project, cache, args);
        assert_eq!(output["returned"], 0);
        assert_eq!(output["truncated"], true);
    }
    let limited = run(
        project,
        cache,
        &[
            "trace",
            "entry",
            "--recursive",
            "--limit",
            "2",
            "--no-cache",
        ],
    );
    assert_eq!(limited["returned"], 2);
    assert_eq!(limited["truncated"], true);

    let filtered = run(
        project,
        cache,
        &[
            "trace",
            "entry",
            "--recursive",
            "--min-confidence",
            "exact",
            "--no-cache",
        ],
    );
    assert_eq!(filtered["returned"], 0);
    assert_eq!(filtered["truncated"], false);
    let reads = run(
        project,
        cache,
        &[
            "trace",
            "entry",
            "--recursive",
            "--role",
            "read",
            "--no-cache",
        ],
    );
    assert_eq!(reads["returned"], 0);
    assert_eq!(reads["truncated"], false);
}

#[test]
fn ambiguous_trace_seeds_have_independent_paths_and_share_the_result_limit() {
    let project = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("lib.rs"),
        concat!(
            "mod a { pub fn start() { only_a(); } pub fn only_a() {} }\n",
            "mod b { pub fn start() { only_b(); } pub fn only_b() {} }\n",
        ),
    )
    .unwrap();
    let full = run(
        project.path(),
        cache.path(),
        &["trace", "start", "--recursive", "--no-cache"],
    );
    assert_eq!(full["selector"]["matched"], 2);
    assert_eq!(full["selector"]["ambiguous"], true);
    assert_eq!(full["returned"], 2);
    assert_ne!(full["results"][0]["seed"], full["results"][1]["seed"]);
    assert_eq!(full["truncated"], false);

    let limited = run(
        project.path(),
        cache.path(),
        &[
            "trace",
            "start",
            "--recursive",
            "--limit",
            "1",
            "--no-cache",
        ],
    );
    assert_eq!(limited["returned"], 1);
    assert_eq!(limited["results"][0], full["results"][0]);
    assert_eq!(limited["truncated"], true);
}

#[test]
fn recursive_impact_continues_backwards_beyond_the_default_depth() {
    let project = project();
    let cache = tempfile::tempdir().unwrap();
    let project = project.path();
    let cache = cache.path();
    let outside = id(project, cache, "outside");

    let shallow = run(project, cache, &["impact", "leaf", "--no-cache"]);
    assert_eq!(shallow["truncated"], true);
    assert!(
        shallow["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["symbol"] != outside)
    );
    let recursive = run(
        project,
        cache,
        &["impact", "leaf", "--recursive", "--no-cache"],
    );
    assert_eq!(step(&recursive, &outside)["depth"], 5);
    assert_eq!(recursive["truncated"], false);
    for row in recursive["results"].as_array().unwrap() {
        assert_eq!(row["via"]["from"], row["symbol"]);
        assert_eq!(row["via"]["to"], row["parent"]);
    }
}

#[test]
fn recursive_and_explicit_depth_are_mutually_exclusive_for_all_traversal_commands() {
    for command in ["trace", "impact", "diff-impact"] {
        let output = Command::new(env!("CARGO_BIN_EXE_c2g"))
            .args([command, "entry", "--recursive", "--depth", "3", "--json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{command}");
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        let error = value["error"].as_str().unwrap();
        assert!(error.contains("--recursive"), "{error}");
        assert!(error.contains("--depth"), "{error}");
    }
}

#[test]
fn recursive_flag_selects_the_same_finite_depth_for_all_traversal_commands() {
    for command in ["trace", "impact", "diff-impact"] {
        let ParseOutcome::Request(request) =
            parse_from(["c2g", command, "entry", "--recursive"]).unwrap()
        else {
            panic!("expected executable {command} request")
        };
        let depth = match request.command {
            CommandRequest::Trace { depth, .. }
            | CommandRequest::Impact { depth, .. }
            | CommandRequest::DiffImpact { depth, .. } => depth,
            _ => panic!("expected traversal request"),
        };
        assert_eq!(depth, 1_000);
        assert_eq!(request.global.limits.result_limit, 50);
    }
}

#[test]
fn recursive_cli_traversals_stop_at_the_thousand_edge_safety_bound() {
    let project = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let mut source = String::new();
    for number in 0..1_001 {
        writeln!(source, "pub fn f{number:04}() {{ f{:04}(); }}", number + 1).unwrap();
    }
    source.push_str("pub fn f1001() {}\n");
    std::fs::write(project.path().join("lib.rs"), source).unwrap();

    for (command, seed) in [("trace", "f0000"), ("impact", "f1001")] {
        let result = run(
            project.path(),
            cache.path(),
            &[
                command,
                seed,
                "--recursive",
                "--limit",
                "2000",
                "--no-cache",
            ],
        );
        assert_eq!(result["returned"], 1_000, "{command}");
        assert_eq!(result["results"][999]["depth"], 1_000, "{command}");
        assert_eq!(result["truncated"], true, "{command}");
    }
}
