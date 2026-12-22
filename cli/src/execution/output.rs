// SPDX-License-Identifier: Apache-2.0

//! Deterministic human rendering for implemented command outputs.

use crate::commands::RelationDirection;
use crate::result::{
    CacheCompletenessOutput, CacheDisposition, Freshness, ProjectOutput, SelectorOutput,
};

use super::lifecycle::CommandOutput;

/// Renders concise human output without exposing debug representations.
pub fn render_human(output: &CommandOutput) -> String {
    match output {
        CommandOutput::Index(envelope) => render_index(envelope),
        CommandOutput::Status(envelope) => render_status(&envelope.results),
        CommandOutput::Symbols(envelope) | CommandOutput::Def(envelope) => {
            with_query_warning(envelope.project.as_ref(), render_symbols(envelope))
        }
        CommandOutput::Callers(envelope)
        | CommandOutput::Callees(envelope)
        | CommandOutput::Usages(envelope)
        | CommandOutput::Imports(envelope) => {
            with_query_warning(envelope.project.as_ref(), render_relations(envelope))
        }
        CommandOutput::References(envelope) => {
            with_query_warning(envelope.project.as_ref(), render_references(envelope))
        }
        CommandOutput::ModuleDeps(envelope) => {
            with_query_warning(envelope.project.as_ref(), render_module_deps(envelope))
        }
        CommandOutput::Impact(envelope) => with_query_warning(
            envelope.project.as_ref(),
            render_traversal(envelope, RelationDirection::Incoming),
        ),
        CommandOutput::Trace(envelope) => with_query_warning(
            envelope.project.as_ref(),
            render_traversal(envelope, RelationDirection::Outgoing),
        ),
        CommandOutput::Cache(report) => render_cache(report),
        CommandOutput::LoadedGraph(graph) => format!(
            "loaded {} symbols and {} edges\n",
            graph.graph.symbols.len(),
            graph.graph.edges.len()
        ),
    }
}

fn with_query_warning(project: Option<&ProjectOutput>, body: String) -> String {
    format!("{}{}", query_warning(project), body)
}

fn query_warning(project: Option<&ProjectOutput>) -> String {
    let Some(project) = project else {
        return String::new();
    };
    let mut output = String::new();
    if let Some(detail) = &project.cache_recovery {
        output.push_str(&cache_recovery_line(detail));
    }
    if project.freshness == Freshness::Fresh
        && project.completeness == CacheCompletenessOutput::Complete
    {
        return output;
    }
    match project.freshness {
        Freshness::Fresh => {}
        Freshness::Stale => {
            output.push_str("warning: stale snapshot; results may not reflect current source\n")
        }
        Freshness::Frozen => output
            .push_str("warning: frozen snapshot; results were read without refreshing source\n"),
    }
    if project.completeness == CacheCompletenessOutput::Partial {
        output.push_str(&format!(
            "warning: partial snapshot; {} source files omitted\n",
            project.omitted_files
        ));
        if project.omissions_truncated {
            output.push_str(&format!(
                "warning: omission entries truncated; listing {} of {}\n",
                project.omissions.len(),
                project.omitted_files
            ));
        }
        for omission in sorted_omissions(&project.omissions) {
            output.push_str(&format!(
                "warning: omitted {} reason={} detail={}\n",
                omission.path, omission.reason, omission.detail
            ));
        }
    }
    output
}

/// A discarded-and-rebuilt cache otherwise reports as an ordinary miss. Naming
/// the rule that rejected the stored facts is what lets an operator tell a cold
/// cache from one an upgrade invalidated.
fn cache_recovery_line(detail: &str) -> String {
    format!("warning: cache discarded and rebuilt; detail={detail}\n")
}

fn render_index(envelope: &crate::OutputEnvelope<crate::IndexOutput>) -> String {
    let mut output = format!(
        "indexed {} files; {} changed, {} deleted; {}\n",
        envelope.results.inventory_file_count,
        envelope.results.changed,
        envelope.results.deleted,
        completeness(envelope.results.completeness)
    );
    if let Some(project) = &envelope.project {
        output.push_str(&format!(
            "publication freshness={} cache={}\n",
            freshness(project.freshness),
            cache(project.cache)
        ));
        if let Some(detail) = &project.cache_recovery {
            output.push_str(&cache_recovery_line(detail));
        }
    }
    output.push_str(&format!(
        "omitted files={}\n",
        envelope.results.omitted_files
    ));
    if envelope.results.omissions_truncated {
        output.push_str(&format!(
            "warning: omission entries truncated; listing {} of {}\n",
            envelope.results.omissions.len(),
            envelope.results.omitted_files
        ));
    }
    let omissions = sorted_omissions(&envelope.results.omissions);
    for reason in &envelope.results.omission_reasons {
        output.push_str(&format!(
            "omission reason={} count={}\n",
            reason.reason, reason.count
        ));
    }
    for omission in omissions {
        output.push_str(&format!(
            "omitted {} reason={} detail={}\n",
            omission.path, omission.reason, omission.detail
        ));
    }
    output
}

fn sorted_omissions(omissions: &[crate::CacheOmissionOutput]) -> Vec<&crate::CacheOmissionOutput> {
    let mut omissions = omissions.iter().collect::<Vec<_>>();
    omissions.sort_by(|left, right| {
        (&left.path, &left.reason, &left.detail).cmp(&(&right.path, &right.reason, &right.detail))
    });
    omissions
}

fn render_status(status: &crate::StatusOutput) -> String {
    let mut output = format!(
        "freshness={} cache={} completeness={}\nadmitted files={} bytes={} omitted={}\ncaps max-files={} per-file-bytes={} total-bytes={} max-depth={} result-limit={} impact-depth={} timeout-millis={}\n",
        freshness(status.project.freshness),
        cache(status.project.cache),
        completeness(status.project.completeness),
        status.inventory.admitted_files,
        status.inventory.admitted_bytes,
        status.project.omitted_files,
        status.max_files,
        status.max_file_bytes,
        status.max_total_bytes,
        status.max_depth,
        status.result_limit,
        status.impact_depth,
        status
            .timeout_millis
            .map_or_else(|| "none".into(), |value| value.to_string()),
    );
    if status.project.omissions_truncated {
        output.push_str(&format!(
            "warning: omission entries truncated; listing {} of {}\n",
            status.project.omissions.len(),
            status.project.omitted_files
        ));
    }
    let omissions = sorted_omissions(&status.project.omissions);
    for reason in &status.project.omission_reasons {
        output.push_str(&format!(
            "omission reason={} count={}\n",
            reason.reason, reason.count
        ));
    }
    for omission in omissions {
        output.push_str(&format!(
            "omitted {} reason={} detail={}\n",
            omission.path, omission.reason, omission.detail
        ));
    }
    output
}

fn render_symbols(envelope: &crate::OutputEnvelope<Vec<crate::SymbolOutput>>) -> String {
    let mut output = envelope
        .results
        .iter()
        .map(|symbol| format!("{}:{}  {}\n", symbol.file, symbol.line, symbol.signature))
        .collect::<String>();
    if envelope.truncated {
        output.push_str(&format!(
            "truncated: returned {} of {} results\n",
            envelope.returned, envelope.total
        ));
    }
    output
}

fn render_relations(envelope: &crate::OutputEnvelope<Vec<crate::RelationOutput>>) -> String {
    let mut output = unavailable_definitions(envelope.selector.as_ref());
    output.push_str(
        &envelope
            .results
            .iter()
            .map(|relation| format!("{}\n", relation_text(relation)))
            .collect::<String>(),
    );
    if envelope.truncated {
        output.push_str(&format!(
            "truncated: returned {} of {} results\n",
            envelope.returned, envelope.total
        ));
    }
    output
}

fn render_traversal(
    envelope: &crate::OutputEnvelope<Vec<crate::ImpactOutput>>,
    direction: RelationDirection,
) -> String {
    let mut output = unavailable_definitions(envelope.selector.as_ref());
    output.push_str(
        &envelope
            .results
            .iter()
            .map(|row| {
                let (from, to) = match direction {
                    RelationDirection::Incoming => (&row.symbol, &row.parent),
                    RelationDirection::Outgoing => (&row.parent, &row.symbol),
                };
                format!(
                    "seed {} depth {} {} -> {} via {}\n",
                    row.seed.to_scip_string(),
                    row.depth,
                    from.to_scip_string(),
                    to.to_scip_string(),
                    relation_text(&row.via)
                )
            })
            .collect::<String>(),
    );
    if envelope.truncated {
        let line = match envelope.truncation_detail {
            Some(detail) if detail.depth && detail.limit => {
                "truncated: traversal bound omitted reachable results (depth and result limits reached)\n"
            }
            Some(detail) if detail.limit => {
                "truncated: traversal bound omitted reachable results (result limit reached; pass --limit to show more)\n"
            }
            Some(detail) if detail.depth => {
                "truncated: traversal bound omitted reachable results (depth limit reached; pass --depth or --recursive to go deeper)\n"
            }
            _ => "truncated: traversal bound omitted reachable results\n",
        };
        output.push_str(line);
    }
    output
}

fn unavailable_definitions(selector: Option<&SelectorOutput>) -> String {
    let Some(selector) = selector else {
        return String::new();
    };
    let mut output = String::new();
    for id in &selector.ids {
        if !selector.symbols.iter().any(|symbol| symbol.id == *id) {
            let identity = serde_json::to_string(id).expect("SymbolId serialization is infallible");
            output.push_str(&format!(
                "selected identity: {identity}\nselected scip: {}\ndefinition: unavailable\n",
                id.to_scip_string()
            ));
        }
    }
    output
}

fn render_references(envelope: &crate::OutputEnvelope<Vec<crate::ReferenceOutput>>) -> String {
    let mut output = envelope
        .results
        .iter()
        .map(|reference| {
            format!(
                "{}:{}:{} {} {} qualifier={} from-path={}\n",
                reference.occurrence.file,
                reference.occurrence.line,
                reference.occurrence.column.saturating_add(1),
                reference.name,
                role(reference.role),
                reference.qualifier.as_deref().unwrap_or("-"),
                reference.from_path.as_deref().unwrap_or("-"),
            )
        })
        .collect::<String>();
    if envelope.truncated {
        output.push_str(&format!(
            "truncated: returned {} of {} results\n",
            envelope.returned, envelope.total
        ));
    }
    output
}

fn render_module_deps(
    envelope: &crate::OutputEnvelope<Vec<crate::ModuleDependencyOutput>>,
) -> String {
    let mut output = envelope
        .results
        .iter()
        .map(|dependency| {
            let target = match &dependency.target {
                crate::ModuleDependencyTargetOutput::File { file } => file.clone(),
                crate::ModuleDependencyTargetOutput::External { id_display, .. } => {
                    id_display.clone()
                }
            };
            format!(
                "{} -> {} {} count={} evidence={}\n",
                dependency.source_file,
                target,
                role(dependency.role),
                dependency.count,
                dependency.evidence.len()
            )
        })
        .collect::<String>();
    if envelope.truncated {
        output.push_str(&format!(
            "truncated: returned {} of {} results\n",
            envelope.returned, envelope.total
        ));
    }
    output
}

fn render_cache(report: &crate::CacheReport) -> String {
    match &report.detail {
        crate::CacheDetail::Path {
            cache_dir,
            database_path,
            exists,
        } => format!(
            "cache dir: {cache_dir}\ndatabase: {database_path}\nexists: {}\n",
            yes_no(*exists)
        ),
        crate::CacheDetail::Status {
            cache_dir,
            database_path,
            exists,
            size_bytes,
            reclaimable_bytes,
            schema_version,
            snapshots,
        } => {
            let mut output = format!(
                "cache dir: {cache_dir}\ndatabase: {database_path}\nexists: {}\nsize: {}\nreclaimable: {}\nschema: {}\nsnapshots:\n",
                yes_no(*exists),
                human_bytes(*size_bytes),
                human_bytes(*reclaimable_bytes),
                schema_version
                    .map(|version| version.to_string())
                    .unwrap_or_else(|| "unknown".to_owned())
            );
            if snapshots.is_empty() {
                output.push_str("  (none)\n");
            } else {
                for snapshot in snapshots {
                    output.push_str(&format!(
                        "  {}  active={}  symbols={}  edges={}\n",
                        snapshot.tier,
                        yes_no(snapshot.active),
                        snapshot.symbols,
                        snapshot.edges
                    ));
                }
            }
            output
        }
        crate::CacheDetail::Clear {
            scope,
            removed_projects,
            freed_bytes,
        } => format!(
            "cleared {} cache: removed {removed_projects} project(s), freed {}\n",
            match scope {
                crate::CacheClearScope::Project => "project",
                crate::CacheClearScope::All => "all",
            },
            human_bytes(*freed_bytes)
        ),
        crate::CacheDetail::StatusAll {
            cache_dir,
            projects,
            total_size_bytes,
            total_reclaimable_bytes,
        } => {
            let mut output = format!("cache dir: {cache_dir}\nprojects: {}\n", projects.len());
            for project in projects {
                output.push_str(&format!(
                    "  {:>10}  {:<9} schema={:<7} reclaimable={:>10}  {}\n",
                    human_bytes(project.size_bytes),
                    match project.state {
                        crate::CacheProjectState::Current => "current",
                        crate::CacheProjectState::Outdated => "outdated",
                        crate::CacheProjectState::Newer => "newer",
                        crate::CacheProjectState::Orphaned => "orphaned",
                    },
                    project
                        .schema_version
                        .map(|version| version.to_string())
                        .unwrap_or_else(|| "?".to_owned()),
                    human_bytes(project.reclaimable_bytes),
                    project.root.as_deref().unwrap_or("(root unreadable)")
                ));
            }
            output.push_str(&format!(
                "total: {}  reclaimable: {}\n",
                human_bytes(*total_size_bytes),
                human_bytes(*total_reclaimable_bytes)
            ));
            output
        }
        crate::CacheDetail::Compact {
            compacted_projects,
            freed_bytes,
        } => format!(
            "compacted {compacted_projects} project(s), freed {}\n",
            human_bytes(*freed_bytes)
        ),
        crate::CacheDetail::Rebuild {
            discarded_bytes,
            indexed_files,
            size_bytes,
        } => format!(
            "rebuilt cache: discarded {}, indexed {indexed_files} file(s), now {}\n",
            human_bytes(*discarded_bytes),
            human_bytes(*size_bytes)
        ),
        crate::CacheDetail::Prune {
            removed_orphaned,
            removed_outdated,
            kept_projects,
            freed_bytes,
        } => format!(
            "pruned cache: removed {removed_orphaned} orphaned, {removed_outdated} outdated, kept {kept_projects}, freed {}\n",
            human_bytes(*freed_bytes)
        ),
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Render a byte count in `du -h` style: 1024-based units with one decimal
/// place, exact integer bytes below 1 KB. Machine consumers read the exact
/// `size_bytes`/`freed_bytes` fields from `--json` instead.
fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn relation_text(relation: &crate::RelationOutput) -> String {
    format!(
        "{}:{}:{} {} -> {} {} [{}/{}]",
        relation.occurrence.file,
        relation.occurrence.line,
        relation.occurrence.column.saturating_add(1),
        relation.from.to_scip_string(),
        relation.to.to_scip_string(),
        role(relation.role),
        confidence(relation.confidence),
        provenance(relation.provenance)
    )
}

fn role(value: crate::RefRoleOutput) -> &'static str {
    match value {
        crate::RefRoleOutput::Call => "call",
        crate::RefRoleOutput::IsImplementation => "is-implementation",
        crate::RefRoleOutput::Import => "import",
        crate::RefRoleOutput::ModuleRef => "module-ref",
        crate::RefRoleOutput::TypeRef => "type-ref",
        crate::RefRoleOutput::Read => "read",
        crate::RefRoleOutput::Write => "write",
    }
}
fn confidence(value: crate::ConfidenceOutput) -> &'static str {
    match value {
        crate::ConfidenceOutput::Heuristic => "heuristic",
        crate::ConfidenceOutput::NameOnly => "name-only",
        crate::ConfidenceOutput::Scoped => "scoped",
        crate::ConfidenceOutput::Exact => "exact",
    }
}
fn provenance(value: crate::ProvenanceOutput) -> &'static str {
    match value {
        crate::ProvenanceOutput::SymbolTable => "symbol-table",
        crate::ProvenanceOutput::ScopeGraph => "scope-graph",
        crate::ProvenanceOutput::FfiBridge => "ffi-bridge",
        crate::ProvenanceOutput::Conformance => "conformance",
        crate::ProvenanceOutput::LocalType => "local-type",
        crate::ProvenanceOutput::NormalizedName => "normalized-name",
        crate::ProvenanceOutput::External => "external",
        crate::ProvenanceOutput::CrossArtifact => "cross-artifact",
    }
}
fn completeness(value: CacheCompletenessOutput) -> &'static str {
    match value {
        CacheCompletenessOutput::Complete => "complete",
        CacheCompletenessOutput::Partial => "partial",
    }
}
fn freshness(value: Freshness) -> &'static str {
    match value {
        Freshness::Fresh => "fresh",
        Freshness::Frozen => "frozen",
        Freshness::Stale => "stale",
    }
}
fn cache(value: CacheDisposition) -> &'static str {
    match value {
        CacheDisposition::Hit => "cache hit",
        CacheDisposition::Miss => "cache miss",
        CacheDisposition::Disabled => "cache disabled",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CacheOmissionOutput, IndexOutput, InventoryCompletenessOutput, InventorySummaryOutput,
        OutputEnvelope, OutputStatus, PlanDecisionCountsOutput, ResolverTier, StatusOutput,
    };
    use code2graph::SymbolId;

    #[test]
    fn human_bytes_scales_units_at_1024_boundaries() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(163_840), "160.0 KB");
        assert_eq!(human_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(human_bytes(7_179_542_528), "6.7 GB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024 * 1024), "3.0 TB");
    }

    fn project(freshness: Freshness, completeness: CacheCompletenessOutput) -> ProjectOutput {
        ProjectOutput {
            root: "/project".into(),
            snapshot: "snapshot".into(),
            tier: ResolverTier::Scope,
            freshness,
            cache: CacheDisposition::Hit,
            completeness,
            omitted_files: 2,
            omissions: vec![
                CacheOmissionOutput {
                    path: "z.rs".into(),
                    reason: "read-error:other".into(),
                    detail: "io-error=other".into(),
                },
                CacheOmissionOutput {
                    path: "a.rs".into(),
                    reason: "file-too-large".into(),
                    detail: "limit=12".into(),
                },
            ],
            omission_reasons: vec![
                crate::result::CacheReasonCountOutput {
                    reason: "file-too-large".into(),
                    count: 1,
                },
                crate::result::CacheReasonCountOutput {
                    reason: "read-error:other".into(),
                    count: 1,
                },
            ],
            omissions_truncated: false,
            cache_recovery: None,
        }
    }

    #[test]
    fn query_warning_is_an_exact_complete_partial_stale_frozen_contract() {
        assert_eq!(
            query_warning(Some(&project(
                Freshness::Fresh,
                CacheCompletenessOutput::Complete
            ))),
            ""
        );
        assert_eq!(
            query_warning(Some(&project(
                Freshness::Fresh,
                CacheCompletenessOutput::Partial
            ))),
            "warning: partial snapshot; 2 source files omitted\nwarning: omitted a.rs reason=file-too-large detail=limit=12\nwarning: omitted z.rs reason=read-error:other detail=io-error=other\n"
        );
        assert_eq!(
            query_warning(Some(&project(
                Freshness::Stale,
                CacheCompletenessOutput::Complete
            ))),
            "warning: stale snapshot; results may not reflect current source\n"
        );
        assert_eq!(
            query_warning(Some(&project(
                Freshness::Frozen,
                CacheCompletenessOutput::Complete
            ))),
            "warning: frozen snapshot; results were read without refreshing source\n"
        );
    }

    #[test]
    fn index_human_output_exactly_reports_publication_and_every_omission() {
        let mut envelope = OutputEnvelope::new(
            OutputStatus::Partial,
            IndexOutput {
                candidate: "candidate".into(),
                tier: ResolverTier::Scope,
                completeness: CacheCompletenessOutput::Partial,
                inventory_file_count: 3,
                inventory_total_bytes: 42,
                omissions: project(Freshness::Fresh, CacheCompletenessOutput::Partial).omissions,
                omitted_files: 2,
                omission_reasons: project(Freshness::Fresh, CacheCompletenessOutput::Partial)
                    .omission_reasons,
                omissions_truncated: false,
                changed: 2,
                deleted: 1,
                ignored_omissions: 0,
                attempts: 1,
                plan_decisions: PlanDecisionCountsOutput::default(),
            },
        );
        envelope.project = Some(project(Freshness::Fresh, CacheCompletenessOutput::Partial));
        assert_eq!(
            render_human(&CommandOutput::Index(envelope)),
            "indexed 3 files; 2 changed, 1 deleted; partial\npublication freshness=fresh cache=cache hit\nomitted files=2\nomission reason=file-too-large count=1\nomission reason=read-error:other count=1\nomitted a.rs reason=file-too-large detail=limit=12\nomitted z.rs reason=read-error:other detail=io-error=other\n"
        );
    }

    /// A cache the run silently discarded otherwise reads as an ordinary miss.
    /// Both the index report and every query that refreshed must name why.
    #[test]
    fn a_discarded_cache_is_reported_on_index_and_on_query() {
        let detail = "facts file `stale.rs` does not match expected file `src/a.rs`";
        let mut project = project(Freshness::Fresh, CacheCompletenessOutput::Complete);
        project.omitted_files = 0;
        project.omissions = Vec::new();
        project.omission_reasons = Vec::new();
        project.cache_recovery = Some(detail.into());

        let mut envelope = OutputEnvelope::new(
            OutputStatus::Ok,
            IndexOutput {
                candidate: "candidate".into(),
                tier: ResolverTier::Scope,
                completeness: CacheCompletenessOutput::Complete,
                inventory_file_count: 1,
                inventory_total_bytes: 42,
                omissions: Vec::new(),
                omitted_files: 0,
                omission_reasons: Vec::new(),
                omissions_truncated: false,
                changed: 1,
                deleted: 0,
                ignored_omissions: 0,
                attempts: 1,
                plan_decisions: PlanDecisionCountsOutput::default(),
            },
        );
        envelope.project = Some(project.clone());
        assert_eq!(
            render_human(&CommandOutput::Index(envelope)),
            format!(
                "indexed 1 files; 1 changed, 0 deleted; complete\npublication freshness=fresh cache=cache hit\nwarning: cache discarded and rebuilt; detail={detail}\nomitted files=0\n"
            )
        );

        // A fresh, complete query result returns early from the warning block;
        // the recovery note must still survive that early return.
        assert_eq!(
            query_warning(Some(&project)),
            format!("warning: cache discarded and rebuilt; detail={detail}\n")
        );
    }

    #[test]
    fn status_human_output_exactly_reports_caps_and_omission_counts() {
        let project = project(Freshness::Frozen, CacheCompletenessOutput::Partial);
        let status = StatusOutput {
            project: project.clone(),
            inventory: InventorySummaryOutput {
                completeness: InventoryCompletenessOutput::Partial,
                admitted_files: 3,
                admitted_bytes: 42,
                omitted_files: 2,
                omission_reasons: Vec::new(),
            },
            cached_omissions: project.omissions.clone(),
            max_files: 10,
            max_file_bytes: 20,
            max_total_bytes: 30,
            max_depth: 4,
            result_limit: 5,
            impact_depth: 6,
            timeout_millis: Some(7),
        };
        assert_eq!(
            render_status(&status),
            "freshness=frozen cache=cache hit completeness=partial\nadmitted files=3 bytes=42 omitted=2\ncaps max-files=10 per-file-bytes=20 total-bytes=30 max-depth=4 result-limit=5 impact-depth=6 timeout-millis=7\nomission reason=file-too-large count=1\nomission reason=read-error:other count=1\nomitted a.rs reason=file-too-large detail=limit=12\nomitted z.rs reason=read-error:other detail=io-error=other\n"
        );
    }

    #[test]
    fn endpoint_only_selected_identity_is_lossless_for_relations_and_impact() {
        let id = SymbolId::local("vendor/api.rs", "remote");
        let selector = SelectorOutput {
            matched: 1,
            ambiguous: false,
            ids: vec![id.clone()],
            symbols: Vec::new(),
        };
        let identity = serde_json::to_string(&id).unwrap();
        let expected = format!(
            "selected identity: {identity}\nselected scip: {}\ndefinition: unavailable\n",
            id.to_scip_string()
        );

        let mut relations = OutputEnvelope::new(OutputStatus::Ok, Vec::new());
        relations.selector = Some(selector.clone());
        assert_eq!(render_human(&CommandOutput::Callers(relations)), expected);

        let mut impact = OutputEnvelope::new(OutputStatus::Ok, Vec::new());
        impact.selector = Some(selector);
        assert_eq!(render_human(&CommandOutput::Impact(impact)), expected);
    }
}

#[cfg(test)]
#[path = "omission_output_tests.rs"]
mod omission_output_tests;
