"""Unified SOC correlation engine.

Ground Truth is never a correlation input. Source-run identifiers are used only
to keep unrelated runs from being merged into one incident group.
"""

from correlation.common import partition_events_by_source_run
from correlation.ssh_rules import correlate_ssh
from correlation.http_rules import (
    correlate_http_with_audit,
    correlate_fim_http,
)

SSH_SCENARIO = "ssh_brute_force"
HTTP_SCENARIO = "http_data_exfiltration"

def correlate_events(events, scenario, *, fim_window_seconds=60):
    """Correlate one scenario while isolating each source run."""
    if (type(fim_window_seconds) is not int
            or not 1 <= fim_window_seconds <= 3600):
        raise ValueError("fim_window_seconds must be an integer from 1 to 3600")
    run_partitions = partition_events_by_source_run(events)
    correlation_scope = (
        "source_run"
        if run_partitions and all(run_id is not None for run_id, _ in run_partitions)
        else "single_unscoped_batch"
    )
    if scenario == SSH_SCENARIO:
        activity_groups = []
        ungrouped_ssh_failures = []
        evidence_categories = {
            "password_evidence": {"linked": [], "unresolved": []},
            "additional_evidence": {"linked": [], "unresolved": []},
            "disconnect_evidence": {"linked": [], "unresolved": []},
        }

        for run_id, run_events in run_partitions:
            result = correlate_ssh(run_events)
            for group in result["activity_groups"]:
                if run_id is not None:
                    group["run_id"] = run_id
                activity_groups.append(group)
            ungrouped_ssh_failures.extend(result["ungrouped_ssh_failures"])
            for key in ("password_evidence", "additional_evidence", "disconnect_evidence"):
                for status in ("linked", "unresolved"):
                    items = result[key][status]
                    if run_id is not None:
                        for item in items:
                            item["run_id"] = run_id
                    evidence_categories[key][status].extend(items)

        return {
            "scenario": scenario,
            "correlation_window_seconds": 30,
            "correlation_scope": correlation_scope,
            "activity_groups": activity_groups,
            "ungrouped_ssh_failures": ungrouped_ssh_failures,
            **evidence_categories,
        }

    if scenario == HTTP_SCENARIO:
        enriched = []
        audit_resolved_flows = []
        unresolved_http_evidence = []
        for run_id, run_events in run_partitions:
            audit = correlate_http_with_audit(run_events)
            audit_resolved_flows.extend(audit["resolved_flows"])
            run_flows = correlate_fim_http(
                run_events, window_seconds=fim_window_seconds,
                flows=audit["resolved_flows"])
            for flow in run_flows:
                if run_id is not None:
                    flow["run_id"] = run_id
            enriched.extend(run_flows)
            for item in audit["unresolved_evidence"]:
                if run_id is not None:
                    item["run_id"] = run_id
                unresolved_http_evidence.append(item)

        # FIM enrichment must preserve all resolved HTTP flows.
        def flow_key(flow):
            return (str(flow["flow_id"]), flow["post_event_id"])

        audit_keys = [flow_key(f) for f in audit_resolved_flows]
        enriched_keys = [flow_key(f) for f in enriched]

        assert len(audit_keys) == len(set(audit_keys)), (
            "Duplicate HTTP flow keys in audit"
        )
        assert len(enriched_keys) == len(set(enriched_keys)), (
            "Duplicate HTTP flow keys after FIM enrichment"
        )
        assert set(audit_keys) == set(enriched_keys), (
            "HTTP flows changed during FIM enrichment"
        )

        return {
            "scenario": scenario,
            "correlation_window_seconds": fim_window_seconds,
            "correlation_scope": correlation_scope,
            "http_flows": enriched,
            "unresolved_http_evidence": unresolved_http_evidence,
        }

    raise ValueError(f"Unsupported correlation scenario: {scenario}")
