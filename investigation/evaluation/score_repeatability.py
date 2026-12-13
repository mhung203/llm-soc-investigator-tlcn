"""Offline scorer for the prepared MT6 five-repeat batch; it makes no API calls."""

import argparse
import csv
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

from investigation.evaluation.offline_scorer import (
    _aggregate_targets,
    _citation_summary,
    _severity_by_group,
    _techniques,
    build_evaluation_groups,
    extract_citations,
    extract_iocs,
    extract_pure_events,
    read_csv,
    read_json,
    set_metrics,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUN_ROOT = PROJECT_ROOT / "system_runs/mt6-repeatability-01"
DEFAULT_SELECTION = PROJECT_ROOT / "investigation/evaluation/annotations/repeat_case_selection.csv"
DEFAULT_CASE_MAP = PROJECT_ROOT / "investigation/evaluation/evaluation_case_map.csv"
DEFAULT_GROUND_TRUTH = PROJECT_ROOT / "dataset/ground_truth.csv"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "investigation/evaluation/evaluation_results/mt6_repeatability_01"
DEFAULT_PARTIAL_OUTPUT_DIR = PROJECT_ROOT / "investigation/evaluation/evaluation_results/mt6_repeatability_01_partial"
CONDITIONS = ("PURE_LLM", "GROUNDED_RAW")
REPEATS = range(1, 6)


def _write_csv(path, rows):
    path = Path(path)
    if not rows:
        raise ValueError(f"Cannot write an empty table: {path.name}")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), extrasaction="raise")
        writer.writeheader()
        writer.writerows(rows)


def _write_json(path, value):
    Path(path).write_text(
        json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def _pct(value):
    return "N/A" if value is None else f"{value * 100:.1f}%"


def _stats(values):
    clean = [float(value) for value in values
             if isinstance(value, (int, float)) and math.isfinite(value)]
    if not clean:
        return {"n": 0, "mean": None, "median": None, "sample_sd": None}
    return {
        "n": len(clean), "mean": statistics.mean(clean),
        "median": statistics.median(clean),
        "sample_sd": statistics.stdev(clean) if len(clean) > 1 else 0.0,
    }


def _load_completed_batch(run_root, selection_path, *, allow_incomplete=False):
    run_root = Path(run_root).expanduser().resolve()
    manifest = read_json(run_root / "coordinator/repeat_manifest.json")
    key_rows = read_csv(run_root / "coordinator/repeat_output_key.csv")
    selection = read_csv(selection_path)
    if len(selection) != 6 or len(key_rows) != 60:
        raise ValueError("Expected six selected cases and 60 repeat output records")
    if manifest.get("live_api_called") is not True:
        raise ValueError("Repeat batch has no recorded live API execution")

    selected_by_id = {row["incident_id"]: row for row in selection}
    if len(selected_by_id) != 6:
        raise ValueError("Repeat selection contains duplicate incident IDs")
    seen, seen_keys = set(), set()
    outputs, metadata_by_output, statuses = {}, {}, {}
    for row in key_rows:
        blind_id = row.get("blind_output_id", "")
        condition = row.get("condition_code", "")
        repeat_index = int(row.get("repeat_index", 0))
        incident_id = row.get("incident_id", "")
        key = (condition, repeat_index, incident_id)
        if blind_id in seen or key in seen_keys:
            raise ValueError("Repeat output key contains a duplicate ID or case/condition/repeat")
        seen.add(blind_id)
        seen_keys.add(key)
        if condition not in CONDITIONS or repeat_index not in REPEATS or incident_id not in selected_by_id:
            raise ValueError(f"Unexpected repeat output assignment: {blind_id}")
        if row.get("repeat_case_id") != selected_by_id[incident_id]["repeat_case_id"]:
            raise ValueError(f"Repeat case ID mismatch: {blind_id}")

        result_path = run_root / "blinded_outputs" / blind_id / "result.json"
        metadata_path = result_path.parent / "run_metadata.json"
        attempts_path = result_path.parent / "attempts.json"
        if not attempts_path.is_file():
            raise ValueError(f"Attempt record is missing for {blind_id}")
        attempts = read_json(attempts_path)
        if not attempts:
            raise ValueError(f"Attempt record is empty for {blind_id}")
        latest_status = attempts[-1].get("status")
        statuses[key] = latest_status
        if latest_status != "completed":
            if allow_incomplete:
                continue
            raise ValueError(f"Output is not completed: {blind_id}")
        if not all(path.is_file() for path in (result_path, metadata_path)):
            raise ValueError(f"Completed output artifacts are incomplete for {blind_id}")
        metadata = read_json(metadata_path)
        if metadata.get("status") != "completed":
            raise ValueError(f"Output metadata is not completed: {blind_id}")
        raw = result_path.read_bytes()
        output_hash = hashlib.sha256(raw).hexdigest()
        if output_hash != row.get("output_sha256") or output_hash != metadata.get("output_sha256"):
            raise ValueError(f"Output hash mismatch: {blind_id}")
        result = json.loads(raw)
        model_input = read_json(run_root / "blinded_inputs" / blind_id / "input.json")
        identity_matches = (
            result.get("case_id") == model_input.get("case_id")
            if condition == "PURE_LLM"
            else result.get("incident_id") == incident_id
        )
        if not identity_matches:
            raise ValueError(f"Output incident ID mismatch: {blind_id}")
        if (metadata.get("blind_output_id") != blind_id
                or metadata.get("condition_code") != condition
                or metadata.get("repeat_index") != repeat_index
                or metadata.get("input_sha256") != row.get("context_sha256")
                or metadata.get("attempt_count") != len(attempts)
                or metadata.get("schema_valid") is not True):
            raise ValueError(f"Output metadata mismatch: {blind_id}")
        outputs[key] = result
        metadata_by_output[key] = metadata

    expected = {(condition, repeat_index, incident_id)
                for condition in CONDITIONS for repeat_index in REPEATS
                for incident_id in selected_by_id}
    missing = expected - set(outputs)
    if missing and not allow_incomplete:
        raise ValueError(f"Repeat batch is incomplete: {len(missing)} outputs missing")
    if len(outputs) != 60 and not allow_incomplete:
        raise ValueError("Repeat batch must contain exactly 60 completed outputs")
    if len(seen_keys) != 60:
        raise ValueError("Repeat batch does not have exactly 60 unique assignments")

    cases = {}
    for incident_id, selected in selected_by_id.items():
        context_path = PROJECT_ROOT / "system_runs/investigations-02" / selected["case_directory"] / "context.json"
        context = read_json(context_path)
        if context.get("incident_metadata", {}).get("incident_id") != incident_id:
            raise ValueError(f"Selected context identity mismatch: {selected['repeat_case_id']}")
        valid_ids = {event.get("event_id") for event in context.get("source_events", [])}
        cases[incident_id] = {
            "selection": selected,
            "context": context,
            "valid_ids": valid_ids,
        }

    event_maps = {}
    for row in key_rows:
        if row["condition_code"] != "PURE_LLM":
            continue
        blind_id = row["blind_output_id"]
        event_maps[(row["condition_code"], int(row["repeat_index"]), row["incident_id"])] = read_json(
            run_root / "coordinator/event_id_maps" / f"{blind_id}.json"
        )
    return (run_root, manifest, selection, key_rows, outputs, metadata_by_output,
            cases, event_maps, statuses)


def _event_metrics(predicted, relevant, attack):
    hits = len(predicted & relevant)
    attack_hits = len(predicted & attack)
    precision = hits / len(predicted) if predicted else 0.0
    recall = hits / len(relevant) if relevant else 0.0
    attack_recall = attack_hits / len(attack) if attack else None
    return {
        "predicted_count": len(predicted), "relevant_count": len(relevant),
        "relevant_hits": hits, "precision": precision, "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "attack_recall": attack_recall,
    }


def evaluate_repeatability(*, run_root=DEFAULT_RUN_ROOT, selection_path=DEFAULT_SELECTION,
                           case_map_path=DEFAULT_CASE_MAP, ground_truth_path=DEFAULT_GROUND_TRUTH,
                           allow_partial=False):
    (run_root, manifest, selection, _key_rows, outputs, metadata_by_output,
     cases, event_maps, statuses) = _load_completed_batch(
        run_root, selection_path, allow_incomplete=allow_partial,
    )
    all_selected_incidents = set(cases)
    complete_case_conditions = {
        (condition, incident_id)
        for condition in CONDITIONS for incident_id in all_selected_incidents
        if all((condition, repeat_index, incident_id) in outputs for repeat_index in REPEATS)
    }
    paired_incidents = {
        incident_id for incident_id in all_selected_incidents
        if all((condition, incident_id) in complete_case_conditions for condition in CONDITIONS)
    }
    if allow_partial:
        if not paired_incidents:
            raise ValueError("No case has five completed outputs in both conditions")
        selected_incidents = paired_incidents
    else:
        selected_incidents = all_selected_incidents
        if len(complete_case_conditions) != len(CONDITIONS) * len(all_selected_incidents):
            raise ValueError("Repeat batch is incomplete; pass --allow-partial to score matched complete cases")

    all_groups = build_evaluation_groups(read_csv(case_map_path))
    selected_groups = [group for group in all_groups
                       if selected_incidents.intersection(group["incident_ids"])]
    complete_groups = [group for group in selected_groups
                       if set(group["incident_ids"]).issubset(selected_incidents)]
    partial_groups = [group for group in selected_groups if group not in complete_groups]
    if not complete_groups:
        raise ValueError("No complete Ground Truth evaluation groups are available")
    if not allow_partial and (len(complete_groups) != 5 or len(partial_groups) != 1):
        raise ValueError("Repeat selection no longer resolves to five complete groups and one partial group")

    gt_rows = read_csv(ground_truth_path)
    gt_by_run = {row["run_id"]: row for row in gt_rows}
    targets_ioc, targets_mitre, targets_severity, _ = _aggregate_targets(complete_groups, gt_by_run)
    case_map = read_csv(case_map_path)
    selected_map = [row for row in case_map if row.get("incident_id") in selected_incidents]
    labels = {}
    for row in selected_map:
        key = (row["incident_id"], row["context_event_id"])
        label = row.get("gt_label", "").strip()
        if key in labels and labels[key] != label:
            raise ValueError("Selected context Event ID has conflicting labels")
        labels[key] = label
    relevant = {key for key, label in labels.items()
                if label in {"attack_evidence", "supporting_evidence"}}
    attack = {key for key, label in labels.items() if label == "attack_evidence"}

    group_by_incident = {
        incident_id: group
        for group in complete_groups for incident_id in group["incident_ids"]
    }
    replicate_rows, case_rows = [], []
    metric_names = (
        "ioc_precision", "ioc_recall", "ioc_f1", "mitre_precision", "mitre_recall",
        "mitre_f1", "severity_accuracy", "event_precision", "event_recall", "event_f1",
        "event_attack_recall", "finding_citation_coverage", "citation_id_validity",
        "mean_latency_seconds",
    )

    for condition in CONDITIONS:
        for repeat_index in REPEATS:
            results_by_case = {
                incident_id: outputs[(condition, repeat_index, incident_id)]
                for incident_id in selected_incidents
            }
            pure = condition == "PURE_LLM"
            ioc_by_case, mitre_by_case = {}, {}
            for incident_id, result in results_by_case.items():
                ioc_by_case[incident_id], _ = extract_iocs(result, pure=pure)
                mitre_by_case[incident_id], _ = _techniques(result)
            ioc_pred = {
                group["group_id"]: set().union(*(
                    ioc_by_case.get(incident_id, set()) for incident_id in group["incident_ids"]
                )) for group in complete_groups
            }
            mitre_pred = {
                group["group_id"]: set().union(*(
                    mitre_by_case.get(incident_id, set()) for incident_id in group["incident_ids"]
                )) for group in complete_groups
            }
            ioc_metrics = set_metrics(targets_ioc, ioc_pred)
            mitre_metrics = set_metrics(targets_mitre, mitre_pred)
            severity_pred, _ = _severity_by_group(complete_groups, results_by_case)
            severity_scored = [group for group in complete_groups
                               if len(targets_severity[group["group_id"]]) == 1]
            severity_matches = [
                severity_pred.get(group["group_id"]) == next(iter(targets_severity[group["group_id"]]))
                for group in severity_scored
            ]

            predicted_events, case_event_results = set(), {}
            timeline_entries = timestamp_matches = order_pairs = order_correct = 0
            for incident_id, result in results_by_case.items():
                case_key = (condition, repeat_index, incident_id)
                if pure:
                    found, timeline = extract_pure_events(
                        result,
                        event_maps[case_key],
                        cases[incident_id]["context"].get("source_events", []),
                    )
                    timeline_entries += timeline["entries"]
                    timestamp_matches += timeline["timestamp_matches"]
                    order_pairs += timeline["order_pairs"]
                    order_correct += timeline["order_correct"]
                else:
                    found = set(extract_citations(result))
                case_found = {(incident_id, event_id) for event_id in found}
                predicted_events.update(case_found)
                case_relevant = {key for key in relevant if key[0] == incident_id}
                case_attack = {key for key in attack if key[0] == incident_id}
                case_event_results[incident_id] = _event_metrics(case_found, case_relevant, case_attack)
            event_metric = _event_metrics(predicted_events, relevant, attack)

            valid_ids = {incident: cases[incident]["valid_ids"] for incident in selected_incidents}
            citation_metric = _citation_summary(
                results_by_case, valid_ids,
                event_maps=({incident: event_maps[(condition, repeat_index, incident)]
                            for incident in selected_incidents} if pure else None),
            )
            latency_by_case = {
                incident: metadata_by_output[(condition, repeat_index, incident)].get("latency_seconds")
                for incident in selected_incidents
            }
            latencies = list(latency_by_case.values())
            latency_values = [float(value) for value in latencies
                              if isinstance(value, (int, float)) and math.isfinite(value)]
            mean_latency = statistics.mean(latency_values) if latency_values else None

            metrics = {
                "ioc_precision": ioc_metrics["precision"],
                "ioc_recall": ioc_metrics["recall"],
                "ioc_f1": ioc_metrics["f1"],
                "mitre_precision": mitre_metrics["precision"],
                "mitre_recall": mitre_metrics["recall"],
                "mitre_f1": mitre_metrics["f1"],
                "severity_accuracy": statistics.mean(severity_matches) if severity_matches else None,
                "event_precision": event_metric["precision"],
                "event_recall": event_metric["recall"],
                "event_f1": event_metric["f1"],
                "event_attack_recall": event_metric["attack_recall"],
                "finding_citation_coverage": citation_metric["finding_citation_attachment_rate"],
                "citation_id_validity": citation_metric["citation_id_validity"],
                "mean_latency_seconds": mean_latency,
            }
            row = {"condition_code": condition, "repeat_index": repeat_index,
                   "case_count": len(selected_incidents), "gt_quality_group_count": len(complete_groups),
                   **metrics}
            if pure:
                row.update({
                    "pure_timeline_entries": timeline_entries,
                    "pure_timeline_timestamp_match_rate": (
                        timestamp_matches / timeline_entries if timeline_entries else None
                    ),
                    "pure_timeline_order_accuracy": order_correct / order_pairs if order_pairs else None,
                })
            replicate_rows.append(row)
            for incident_id in sorted(selected_incidents):
                group = group_by_incident.get(incident_id)
                case_result = results_by_case[incident_id]
                single_citation = _citation_summary(
                    {incident_id: case_result},
                    {incident_id: cases[incident_id]["valid_ids"]},
                    event_maps=({incident_id: event_maps[(condition, repeat_index, incident_id)]}
                                if pure else None),
                )
                single_event = case_event_results[incident_id]
                quality = {"gt_quality_scored": bool(group)}
                if group:
                    group_id = group["group_id"]
                    quality.update({
                        "evaluation_group_id": group_id,
                        "ioc_precision": ioc_metrics["per_group"][group_id]["precision"],
                        "ioc_recall": ioc_metrics["per_group"][group_id]["recall"],
                        "ioc_f1": ioc_metrics["per_group"][group_id]["f1"],
                        "mitre_precision": mitre_metrics["per_group"][group_id]["precision"],
                        "mitre_recall": mitre_metrics["per_group"][group_id]["recall"],
                        "mitre_f1": mitre_metrics["per_group"][group_id]["f1"],
                        "severity_match": (
                            severity_pred.get(group_id) == next(iter(targets_severity[group_id]))
                            if len(targets_severity[group_id]) == 1 else None
                        ),
                    })
                else:
                    quality.update({
                        "evaluation_group_id": "EG-13-partial",
                        "ioc_precision": None, "ioc_recall": None, "ioc_f1": None,
                        "mitre_precision": None, "mitre_recall": None, "mitre_f1": None,
                        "severity_match": None,
                    })
                case_rows.append({
                    "condition_code": condition,
                    "repeat_index": repeat_index,
                    "repeat_case_id": cases[incident_id]["selection"]["repeat_case_id"],
                    "gt_quality_group_scored": quality["gt_quality_scored"],
                    "evaluation_group_id": quality["evaluation_group_id"],
                    "ioc_precision": quality["ioc_precision"],
                    "ioc_recall": quality["ioc_recall"],
                    "ioc_f1": quality["ioc_f1"],
                    "mitre_precision": quality["mitre_precision"],
                    "mitre_recall": quality["mitre_recall"],
                    "mitre_f1": quality["mitre_f1"],
                    "severity_match": quality["severity_match"],
                    "event_precision": single_event["precision"],
                    "event_recall": single_event["recall"],
                    "event_f1": single_event["f1"],
                    "event_attack_recall": single_event["attack_recall"],
                    "finding_citation_coverage": single_citation["finding_citation_attachment_rate"],
                    "citation_id_validity": single_citation["citation_id_validity"],
                    "latency_seconds": latency_by_case[incident_id],
                })

    summary_rows = []
    for condition in CONDITIONS:
        rows = [row for row in replicate_rows if row["condition_code"] == condition]
        for metric_name in metric_names:
            stats = _stats([row.get(metric_name) for row in rows])
            summary_rows.append({
                "condition_code": condition, "metric": metric_name,
                **stats,
            })

    complete_pairs = [
        {"repeat_case_id": cases[incident_id]["selection"]["repeat_case_id"],
         "condition_code": condition}
        for condition, incident_id in sorted(complete_case_conditions)
    ]
    paired_case_ids = [cases[incident_id]["selection"]["repeat_case_id"]
                       for incident_id in sorted(selected_incidents)]
    incomplete_case_conditions = []
    for incident_id in sorted(all_selected_incidents):
        for condition in CONDITIONS:
            counts = Counter(
                statuses.get((condition, repeat_index, incident_id), "missing")
                for repeat_index in REPEATS
            )
            if counts.get("completed", 0) != len(tuple(REPEATS)):
                incomplete_case_conditions.append({
                    "repeat_case_id": cases[incident_id]["selection"]["repeat_case_id"],
                    "condition_code": condition,
                    "completed_repeats": counts.get("completed", 0),
                    "failed_repeats": counts.get("failed", 0),
                })
    status_counts = Counter(statuses.values())
    failure_codes = Counter()
    for row in _key_rows:
        key = (row["condition_code"], int(row["repeat_index"]), row["incident_id"])
        if statuses.get(key) == "failed":
            attempts = read_json(
                run_root / "blinded_outputs" / row["blind_output_id"] / "attempts.json"
            )
            failure_codes[attempts[-1].get("error_code", "unknown")] += 1
    limitations = [
        "When R04 is included in a full six-case run, its run-level IOC, ATT&CK, and severity metrics must be excluded because its Ground Truth run is shared with two unselected contexts.",
        "Event-level labels include the existing case-map labels, some of which are provisional; interpret event scores accordingly.",
        "Citation coverage measures whether a finding contains a citation, and citation ID validity checks existence only. Semantic citation precision, hallucination, omission, root cause, and attack-chain claims are not manually rescored for this repeat batch.",
        "The repeatability comparison covers PURE_LLM and GROUNDED_RAW only; it does not measure repeated analyst-reviewed system_final/HITL outputs or Manual.",
    ]
    if len(outputs) < 60:
        limitations.insert(0, "The initial and retry batches did not complete all 60 outputs. Partial results use only cases with five successful outputs in both conditions; incomplete or unpaired case-condition groups are excluded from the head-to-head comparison.")
        limitations.append("Repeat variability is estimated from five replicate batches on the matched complete subset, not from all six selected cases or the full 21-context dataset.")
    else:
        limitations.append("Repeat variability is estimated on six selected contexts and does not represent all 21 contexts.")

    summary = {
        "workflow": "mt6_repeatability_offline_scoring",
        "repeat_run_count": len(tuple(REPEATS)),
        "case_count": len(selected_incidents),
        "selected_case_ids": paired_case_ids,
        "partial_analysis": len(outputs) < 60,
        "condition_codes": list(CONDITIONS),
        "condition_descriptions": {
            "PURE_LLM": "citation-required model-only baseline",
            "GROUNDED_RAW": "grounded model output before HITL review",
        },
        "output_count": sum(
            1 for key in outputs if key[2] in selected_incidents
        ),
        "completed_output_count": len(outputs),
        "failed_output_count": status_counts.get("failed", 0),
        "prepared_output_count": len(statuses),
        "api_attempt_count": manifest.get("api_attempt_count", 0),
        "retry_count": manifest.get("retry_count", 0),
        "complete_case_condition_pairs": complete_pairs,
        "paired_complete_case_ids": paired_case_ids,
        "unpaired_complete_case_condition_pairs": [
            {"repeat_case_id": cases[incident_id]["selection"]["repeat_case_id"],
             "condition_code": condition}
            for condition, incident_id in sorted(complete_case_conditions)
            if incident_id not in selected_incidents
        ],
        "incomplete_case_conditions": incomplete_case_conditions,
        "latest_attempt_status_counts": dict(status_counts),
        "latest_failure_codes": dict(failure_codes),
        "complete_ground_truth_group_count": len(complete_groups),
        "partial_ground_truth_group_count": len(partial_groups),
        "partial_group_case_ids": [
            cases[incident_id]["selection"]["repeat_case_id"]
            for group in partial_groups for incident_id in group["incident_ids"]
            if incident_id in cases
        ],
        "partial_group_reason": "R04 belongs to EG-13 with two unselected incident contexts sharing GT run EX-001; exclude its case from run-level IOC, ATT&CK, and severity metrics.",
        "all_six_cases_in_event_and_citation_metrics": len(selected_incidents) == 6,
        "semantic_citation_precision_scored": False,
        "ground_truth_used_only_offline": True,
        "repeat_metrics": replicate_rows,
        "summary_metrics": summary_rows,
        "limitations": limitations,
    }
    return summary, replicate_rows, summary_rows, case_rows


def _render_report(summary, rows):
    if summary["partial_analysis"]:
        interpretation = (
            "This is a partial matched-case analysis because some outputs remain failed. "
            "Only cases with five completed outputs in both conditions are included. "
            "Any case-condition pair with incomplete repeats is excluded from the head-to-head comparison."
        )
    else:
        interpretation = (
            "All six selected contexts have five completed outputs in both conditions. "
            "Run-level Ground Truth scoring covers five complete evaluation groups; "
            "R04 remains excluded from IOC, ATT&CK, and severity because its Ground Truth run "
            "is shared with two unselected contexts."
        )
    case_detail = (
        "In the partial batch state, the complete matched set is R01/R02/R03/R06; "
        "R04 and R05 are omitted from the primary comparison while repeats are incomplete."
        if summary["partial_analysis"] else
        "R04 contributes event and citation metrics; only its run-level Ground Truth metrics are omitted."
    )
    lines = [
        "# MT6 Repeatability Results" + (" — matched partial subset" if summary["partial_analysis"] else ""), "",
        f"- The API batch has {summary['completed_output_count']}/{summary['prepared_output_count']} completed outputs after {summary['retry_count']} retries; {summary['failed_output_count']} outputs remain failed.",
        f"- The head-to-head score uses {summary['case_count']} matched contexts × {summary['repeat_run_count']} repeats × 2 conditions = {summary['output_count']} outputs.",
        "- Conditions: PURE_LLM and GROUNDED_RAW (pre-HITL; no analyst review).",
        f"- Run-level Ground Truth metrics cover {summary['complete_ground_truth_group_count']} complete evaluation groups; event/citation metrics use the same {summary['case_count']} matched contexts.",
        "- Values below are mean ± sample SD across the five replicate batches.", "",
        "| Condition | IOC F1 | ATT&CK F1 | Severity accuracy | Event F1 | Finding citation coverage | Citation ID validity | Mean latency (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for condition in CONDITIONS:
        condition_rows = [row for row in rows if row["condition_code"] == condition]
        cells = []
        for metric in ("ioc_f1", "mitre_f1", "severity_accuracy", "event_f1",
                       "finding_citation_coverage", "citation_id_validity"):
            values = [row.get(metric) for row in condition_rows]
            stats = _stats(values)
            cells.append(f"{_pct(stats['mean'])} ± {_pct(stats['sample_sd'])}")
        latency = _stats([row.get("mean_latency_seconds") for row in condition_rows])
        latency_text = "N/A" if latency["mean"] is None else f"{latency['mean']:.1f} ± {latency['sample_sd']:.1f}"
        lines.append(f"| {condition} | " + " | ".join(cells) + f" | {latency_text} |")
    lines.extend([
        "", "## Interpretation", "",
        interpretation,
        case_detail,
        "Finding citation coverage counts findings with at least one citation. Citation ID validity checks that referenced IDs exist in the input. Neither metric establishes that a citation semantically supports its claim; semantic citation precision is not scored for this repeat batch.",
        "Event scores use the frozen evaluation case map, including its provisional labels. The five-repeat standard deviations describe the six selected contexts, not the full 21-context dataset.",
        "", "## Files", "",
        "- `repeat_metrics_by_run.csv`: aggregate metrics for each condition and repeat.",
        "- `repeat_metrics_by_case.csv`: per-case metrics for the matched complete cases and each repeat.",
        "- `repeatability_summary.csv`: mean, median, and sample SD across repeats.",
        "- `summary.json`: machine-readable metrics and limitations.", "",
    ])
    return "\n".join(lines)


def score_and_write(*, run_root=DEFAULT_RUN_ROOT, selection_path=DEFAULT_SELECTION,
                    case_map_path=DEFAULT_CASE_MAP, ground_truth_path=DEFAULT_GROUND_TRUTH,
                    output_dir=None, allow_partial=False):
    if output_dir is None:
        output_dir = DEFAULT_PARTIAL_OUTPUT_DIR if allow_partial else DEFAULT_OUTPUT_DIR
    output_dir = Path(output_dir).expanduser().resolve()
    if output_dir.exists():
        raise ValueError("Repeatability report directory already exists; refusing to overwrite")
    summary, replicate_rows, summary_rows, case_rows = evaluate_repeatability(
        run_root=run_root, selection_path=selection_path,
        case_map_path=case_map_path, ground_truth_path=ground_truth_path,
        allow_partial=allow_partial,
    )
    output_dir.mkdir(parents=True)
    _write_json(output_dir / "summary.json", summary)
    _write_csv(output_dir / "repeat_metrics_by_run.csv", replicate_rows)
    _write_csv(output_dir / "repeatability_summary.csv", summary_rows)
    _write_csv(output_dir / "repeat_metrics_by_case.csv", case_rows)
    (output_dir / "report.md").write_text(_render_report(summary, replicate_rows), encoding="utf-8")
    return {"status": "completed", "output_count": summary["output_count"],
            "report": (output_dir / "report.md").relative_to(PROJECT_ROOT).as_posix()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", default=str(DEFAULT_RUN_ROOT))
    parser.add_argument("--selection", default=str(DEFAULT_SELECTION))
    parser.add_argument("--case-map", default=str(DEFAULT_CASE_MAP))
    parser.add_argument("--ground-truth", default=str(DEFAULT_GROUND_TRUTH))
    parser.add_argument("--output-dir")
    parser.add_argument("--allow-partial", action="store_true",
                        help="score only case-condition pairs with five outputs in both conditions")
    args = parser.parse_args(argv)
    try:
        result = score_and_write(
            run_root=args.run_root, selection_path=args.selection,
            case_map_path=args.case_map, ground_truth_path=args.ground_truth,
            output_dir=args.output_dir, allow_partial=args.allow_partial,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, ensure_ascii=False),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
