"""Offline MT6 scoring. Ground Truth is read only here, never sent to an LLM."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import ipaddress
import json
import math
from pathlib import Path
import re
import statistics
import sys


ROOT = Path(__file__).resolve().parents[2]
DEFAULTS = {
    "case_map": ROOT / "investigation/evaluation/evaluation_case_map.csv",
    "ground_truth": ROOT / "dataset/ground_truth.csv",
    "system_root": ROOT / "system_runs/investigations-02",
    "pure_root": ROOT / "system_runs/investigations-02",
    "output_dir": ROOT / "investigation/evaluation/evaluation_results/mt6_offline_final",
}
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PORT_RE = re.compile(r"\b(?:destination[ _-]+port|dst[ _-]+port)\s*(?:is\s*)?(?:[:=#]\s*)?(\d{1,5})\b", re.I)
EVENT_ALIAS_RE = re.compile(r"\bEVT-[0-9]{4}\b")


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_csv(path):
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def normalize_ip(value):
    try:
        return ipaddress.ip_address(str(value).strip()).compressed
    except ValueError:
        return None


def normalize_port(value):
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return str(port) if 1 <= port <= 65535 else None


def build_evaluation_groups(case_map_rows):
    """Connect split/merged cases using only primary attack-labeled run roles."""
    case_runs = defaultdict(set)
    for row in case_map_rows:
        if row.get("run_role_in_context") != "has_attack_evidence_label":
            continue
        case_id, run_id = row.get("incident_id", "").strip(), row.get("gt_run_id", "").strip()
        if not case_id or not run_id:
            raise ValueError("Case map contains a missing incident or run ID")
        case_runs[case_id].add(run_id)
    if not case_runs:
        raise ValueError("Case map has no primary case-to-run relationships")
    run_cases = defaultdict(set)
    for case_id, run_ids in case_runs.items():
        for run_id in run_ids:
            run_cases[run_id].add(case_id)
    groups, unseen = [], set(case_runs)
    while unseen:
        case_ids, run_ids = set(), set()
        queue = [("case", min(unseen))]
        while queue:
            kind, value = queue.pop()
            if kind == "case":
                if value in case_ids:
                    continue
                case_ids.add(value)
                unseen.discard(value)
                queue.extend(("run", item) for item in case_runs[value])
            else:
                if value in run_ids:
                    continue
                run_ids.add(value)
                queue.extend(("case", item) for item in run_cases[value])
        groups.append({
            "group_id": f"EG-{len(groups) + 1:02d}",
            "incident_ids": sorted(case_ids),
            "gt_run_ids": sorted(run_ids),
        })
    return groups


def set_metrics(target_by_group, predicted_by_group):
    target = {(group, item) for group, items in target_by_group.items() for item in items}
    predicted = {(group, item) for group, items in predicted_by_group.items() for item in items}
    tp, fp, fn = len(target & predicted), len(predicted - target), len(target - predicted)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    per_group = {}
    for group_id, expected in target_by_group.items():
        expected, proposed = set(expected), set(predicted_by_group.get(group_id, set()))
        group_tp = len(expected & proposed)
        group_fp = len(proposed - expected)
        group_fn = len(expected - proposed)
        group_p = group_tp / (group_tp + group_fp) if group_tp + group_fp else 0.0
        group_r = group_tp / (group_tp + group_fn) if group_tp + group_fn else 0.0
        per_group[group_id] = {
            "precision": group_p, "recall": group_r,
            "f1": 2 * group_p * group_r / (group_p + group_r) if group_p + group_r else 0.0,
            "exact_match": expected == proposed,
        }
    exact = sum(item["exact_match"] for item in per_group.values())
    return {
        "tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1,
        "exact_match": exact / len(target_by_group) if target_by_group else None,
        "exact_match_count": exact, "group_count": len(target_by_group),
        "target_count": len(target), "prediction_count": len(predicted),
        "per_group": per_group,
        "group_mean": {
            key: _time_summary(item[key] for item in per_group.values())
            for key in ("precision", "recall", "f1", "exact_match")
        },
    }


def _narrative_text(result):
    values = []
    summary = result.get("summary")
    if isinstance(summary, str):
        values.append(summary)
    elif isinstance(summary, dict):
        for key in ("text", "statement"):
            if isinstance(summary.get(key), str):
                values.append(summary[key])
    for finding in result.get("findings", []):
        if isinstance(finding, dict) and isinstance(finding.get("statement"), str):
            values.append(finding["statement"])
    severity = result.get("severity")
    if isinstance(severity, dict) and isinstance(severity.get("rationale"), str):
        values.append(severity["rationale"])
    for mapping in result.get("mitre_attack", []):
        if isinstance(mapping, dict) and isinstance(mapping.get("rationale"), str):
            values.append(mapping["rationale"])
    for recommendation in result.get("recommendations", []):
        if isinstance(recommendation, str):
            values.append(recommendation)
        elif isinstance(recommendation, dict) and isinstance(recommendation.get("action"), str):
            values.append(recommendation["action"])
    limitations = result.get("limitations", [])
    if isinstance(limitations, list):
        values.extend(value for value in limitations if isinstance(value, str))
    hypothesis = result.get("root_cause_hypothesis")
    if isinstance(hypothesis, str):
        values.append(hypothesis)
    elif isinstance(hypothesis, dict) and isinstance(hypothesis.get("statement"), str):
        values.append(hypothesis["statement"])
    return values


def extract_iocs(result, *, pure=False):
    """Score only IP and destination-port types labeled in Ground Truth."""
    predictions, unscored = set(), Counter()
    if pure:
        for item in result.get("iocs", []):
            if not isinstance(item, dict):
                continue
            kind, value = item.get("type"), item.get("value")
            if kind in {"ipv4", "ipv6"}:
                normalized = normalize_ip(value)
                if normalized:
                    predictions.add(("ip", normalized))
            elif kind == "destination_port":
                normalized = normalize_port(value)
                if normalized:
                    predictions.add(("port", normalized))
            else:
                unscored[kind or "missing_type"] += 1
    for finding in result.get("findings", []):
        if not isinstance(finding, dict) or not isinstance(finding.get("claim"), dict):
            continue
        claim = finding["claim"]
        field, value = claim.get("field"), claim.get("value")
        if field in {"src_ip", "source_ip", "dst_ip", "destination_ip"}:
            normalized = normalize_ip(value)
            if normalized:
                predictions.add(("ip", normalized))
        elif field in {"dst_port", "destination_port"}:
            normalized = normalize_port(value)
            if normalized:
                predictions.add(("port", normalized))
    for text in _narrative_text(result):
        for value in IPV4_RE.findall(text):
            normalized = normalize_ip(value)
            if normalized:
                predictions.add(("ip", normalized))
        # Generic "port N" is ambiguous (often a source port in SSH logs).
        # Count narrative ports only when explicitly labeled destination/dst.
        for value in PORT_RE.findall(text):
            normalized = normalize_port(value)
            if normalized:
                predictions.add(("port", normalized))
    return predictions, unscored


def extract_citations(result):
    if result.get("schema_version") == "1.1":
        citations = []

        def collect(value):
            if isinstance(value, dict):
                event_ids = value.get("evidence_event_ids")
                if isinstance(event_ids, list):
                    citations.extend(item for item in event_ids if isinstance(item, str))
                for child in value.values():
                    collect(child)
            elif isinstance(value, list):
                for child in value:
                    collect(child)

        collect(result)
        return citations

    citations = []
    summary = result.get("summary")
    if isinstance(summary, dict):
        citations.extend(summary.get("evidence_event_ids", []))
    severity = result.get("severity")
    if isinstance(severity, dict):
        citations.extend(severity.get("evidence_event_ids", []))
    for finding in result.get("findings", []):
        if not isinstance(finding, dict):
            continue
        claim = finding.get("claim")
        if isinstance(claim, dict) and isinstance(claim.get("event_id"), str):
            citations.append(claim["event_id"])
        citations.extend(
            evidence["event_id"] for evidence in finding.get("evidence", [])
            if isinstance(evidence, dict) and isinstance(evidence.get("event_id"), str)
        )
        relationship = finding.get("relationship_claim")
        if isinstance(relationship, dict):
            citations.extend(relationship.get("event_ids", []))
    for mapping in result.get("mitre_attack", []):
        if isinstance(mapping, dict):
            citations.extend(mapping.get("evidence_event_ids", []))
    return [value for value in citations if isinstance(value, str)]


def _timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def extract_pure_events(result, event_id_map, source_events):
    serialized = json.dumps(result, ensure_ascii=False)
    detected = {event_id for alias, event_id in event_id_map.items()
                if re.search(rf"\b{re.escape(alias)}\b", serialized)}
    timestamp_to_ids = defaultdict(set)
    for event in source_events:
        parsed = _timestamp(event.get("timestamp"))
        if parsed and isinstance(event.get("event_id"), str):
            timestamp_to_ids[parsed].add(event["event_id"])
    timeline = result.get("timeline", [])
    parsed_times, matched = [], 0
    for item in timeline:
        parsed = _timestamp(item.get("timestamp")) if isinstance(item, dict) else None
        parsed_times.append(parsed)
        ids = timestamp_to_ids.get(parsed, set()) if parsed else set()
        if ids:
            matched += 1
            detected.update(ids)
    correct, pairs = 0, 0
    for index, first in enumerate(parsed_times):
        if first is None:
            continue
        for second in parsed_times[index + 1:]:
            if second is None or second == first:
                continue
            pairs += 1
            correct += first < second
    return detected, {"entries": len(timeline), "timestamp_matches": matched, "order_correct": correct, "order_pairs": pairs}


def _aggregate_predictions(groups, by_case):
    return {
        group["group_id"]: set().union(*(
            by_case.get(case_id, set()) for case_id in group["incident_ids"]
        ))
        for group in groups
    }


def _aggregate_targets(groups, gt_by_run):
    iocs, techniques, severities, severity_conflicts = {}, {}, {}, []
    for group in groups:
        group_id = group["group_id"]
        ioc_set, technique_set, severity_set = set(), set(), set()
        for run_id in group["gt_run_ids"]:
            row = gt_by_run[run_id]
            if row.get("annotation_status") == "validated":
                for column in ("source_ip", "destination_ip"):
                    value = normalize_ip(row.get(column))
                    if value:
                        ioc_set.add(("ip", value))
                value = normalize_port(row.get("destination_port"))
                if value:
                    ioc_set.add(("port", value))
            if row.get("mitre_status") == "validated" and row.get("mitre_technique_id", "").strip():
                technique_set.add(row["mitre_technique_id"].strip())
            if row.get("severity_status") == "validated" and row.get("severity", "").strip():
                severity_set.add(row["severity"].strip().lower())
        iocs[group_id], techniques[group_id], severities[group_id] = ioc_set, technique_set, severity_set
        if len(severity_set) > 1:
            severity_conflicts.append(group_id)
    return iocs, techniques, severities, severity_conflicts


def _techniques(result):
    values, insufficient = set(), 0
    for mapping in result.get("mitre_attack", []):
        if not isinstance(mapping, dict):
            continue
        value = mapping.get("technique_id")
        if isinstance(value, str) and value.strip():
            values.add(value.strip())
        insufficient += mapping.get("status") == "insufficient_evidence"
    return values, insufficient


def _severity(result):
    value = result.get("severity")
    if isinstance(value, dict):
        value = value.get("level")
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _severity_by_group(groups, results_by_case):
    predictions, ties = {}, []
    for group in groups:
        values = [_severity(results_by_case[c]) for c in group["incident_ids"] if c in results_by_case]
        counts = Counter(value for value in values if value is not None)
        if not counts:
            predictions[group["group_id"]] = None
            continue
        top = max(counts.values())
        winners = sorted(value for value, count in counts.items() if count == top)
        predictions[group["group_id"]] = winners[0] if len(winners) == 1 else None
        if len(winners) > 1:
            ties.append(group["group_id"])
    return predictions, ties


def _citation_summary(results_by_case, valid_ids_by_case, event_maps=None):
    total_ids = valid_ids = findings = cited_findings = 0
    for case_id, report in results_by_case.items():
        citations = extract_citations(report)
        if event_maps is not None and report.get("schema_version") == "1.1":
            event_map = event_maps.get(case_id, {})
            citations = [event_map.get(value, value) for value in citations]
        total_ids += len(citations)
        valid_ids += sum(value in valid_ids_by_case[case_id] for value in citations)
        for finding in report.get("findings", []):
            if not isinstance(finding, dict):
                continue
            findings += 1
            cited = bool(finding.get("evidence"))
            cited = cited or bool(finding.get("evidence_event_ids"))
            claim = finding.get("claim")
            if isinstance(claim, dict) and isinstance(claim.get("event_id"), str):
                cited = True
            cited_findings += bool(cited)
    return {
        "citation_count": total_ids,
        "valid_citations": valid_ids,
        "citation_id_validity": valid_ids / total_ids if total_ids else None,
        "findings_with_citation": cited_findings,
        "finding_count": findings,
        "finding_citation_attachment_rate": cited_findings / findings if findings else None,
    }


def _time_summary(values):
    clean = [float(value) for value in values if isinstance(value, (int, float)) and math.isfinite(value)]
    if not clean:
        return {"n": 0, "mean": None, "median": None, "sample_sd": None}
    return {
        "n": len(clean),
        "mean": statistics.mean(clean),
        "median": statistics.median(clean),
        "sample_sd": statistics.stdev(clean) if len(clean) > 1 else 0.0,
    }


def _load_inputs(case_map_path, ground_truth_path, system_root, pure_root):
    case_map, gt_rows = read_csv(case_map_path), read_csv(ground_truth_path)
    gt_by_run = {row["run_id"]: row for row in gt_rows}
    if len(gt_by_run) != len(gt_rows):
        raise ValueError("Ground Truth contains duplicate run_id rows")
    groups = build_evaluation_groups(case_map)
    mapped_runs = {run_id for group in groups for run_id in group["gt_run_ids"]}
    if mapped_runs - set(gt_by_run):
        raise ValueError("Case map references a missing Ground Truth run")
    if any(gt_by_run[run].get("annotation_status") != "validated" for run in mapped_runs):
        raise ValueError("A mapped Ground Truth run is not validated")

    labels = {}
    label_methods = defaultdict(set)
    for row in case_map:
        key = (row["incident_id"], row["context_event_id"])
        label = row.get("gt_label", "").strip()
        if key in labels and labels[key] != label:
            raise ValueError("A context Event ID has conflicting labels")
        labels[key] = label
        label_methods[row["context_event_id"]].add(row.get("gt_label_method", ""))

    system_contexts = {}
    for path in Path(system_root).glob("*/context.json"):
        context = read_json(path)
        incident_id = context.get("incident_metadata", {}).get("incident_id")
        if not isinstance(incident_id, str) or incident_id in system_contexts:
            raise ValueError("System context IDs are missing or duplicated")
        system_contexts[incident_id] = (path.parent, context)
    expected_cases = {row["incident_id"] for row in case_map}
    if set(system_contexts) != expected_cases:
        raise ValueError("System context set differs from the frozen case map")

    pure_manifest_path = Path(pure_root) / "llm_pure_manifest.json"
    if not pure_manifest_path.is_file():
        pure_manifest_path = Path(pure_root) / "manifest.json"
    pure_manifest = read_json(pure_manifest_path)
    pure_items = pure_manifest.get("cases", [])
    pure_by_incident = {item.get("incident_id"): item for item in pure_items}
    if len(pure_by_incident) != len(pure_items) or set(pure_by_incident) != expected_cases:
        raise ValueError("Pure output set differs from the frozen case map")
    if any(item.get("status") != "completed" for item in pure_items):
        raise ValueError("Pure output batch is not fully completed")

    names = ("manual", "pure", "grounded_raw", "system_final")
    outputs = {name: {} for name in names}
    valid_ids, contexts, event_maps = {}, {}, {}
    timing = {name: {} for name in (
        "manual_active", "pure_latency", "pure_total_latency", "grounded_raw_api", "system_active",
    )}
    changed = {}
    for incident_id in sorted(expected_cases):
        folder, context = system_contexts[incident_id]
        contexts[incident_id] = context
        valid_ids[incident_id] = {event.get("event_id") for event in context.get("source_events", [])}
        manual = read_json(folder / "manual/final/report.json")
        final = read_json(folder / "final/report.json")
        raw = read_json(folder / "llm_grounded/llm.json")
        if not all(isinstance(item.get("result"), dict) for item in (manual, final, raw)):
            raise ValueError("A saved Manual/System report has no result object")
        outputs["manual"][incident_id] = manual["result"]
        outputs["system_final"][incident_id] = final["result"]
        outputs["grounded_raw"][incident_id] = raw["result"]
        changed[incident_id] = final["result"] != raw["result"]

        pure_item = pure_by_incident[incident_id]
        pure_folder = folder / "llm_pure"
        if not pure_folder.is_dir():
            case_directory = pure_item.get("case_directory")
            if isinstance(case_directory, str):
                pure_folder = Path(pure_root) / case_directory / "llm_pure"
            if not pure_folder.is_dir():
                pure_folder = Path(pure_root) / pure_item["case_id"]
        outputs["pure"][incident_id] = read_json(pure_folder / "result.json")
        event_maps[incident_id] = read_json(pure_folder / "event_id_map.json")
        timing["manual_active"][incident_id] = manual.get("timing", {}).get("active_seconds")
        pure_metadata = read_json(pure_folder / "run_metadata.json")
        timing["pure_latency"][incident_id] = pure_metadata.get("latency_seconds")
        attempts = [pure_metadata]
        for attempt_path in sorted((pure_folder / "attempts").glob("attempt-*.json")):
            attempts.append(read_json(attempt_path))
        timing["pure_total_latency"][incident_id] = sum(
            float(item.get("latency_seconds", 0))
            for item in attempts if isinstance(item.get("latency_seconds"), (int, float))
        )
        telemetry_path = folder / "llm_grounded/telemetry.json"
        if telemetry_path.is_file():
            timing["grounded_raw_api"][incident_id] = read_json(telemetry_path).get("api_latency_seconds")
        timing_path = folder / "llm_grounded/workflow_timing.json"
        if timing_path.is_file():
            timing["system_active"][incident_id] = read_json(timing_path).get("timing", {}).get("active_seconds")
    return {
        "case_map": case_map, "gt_rows": gt_rows, "gt_by_run": gt_by_run,
        "groups": groups, "labels": labels, "outputs": outputs,
        "label_methods": label_methods,
        "valid_ids": valid_ids, "contexts": contexts, "event_maps": event_maps,
        "timing": timing, "changed": changed, "pure_manifest": pure_manifest,
    }


def evaluate(case_map_path=DEFAULTS["case_map"], ground_truth_path=DEFAULTS["ground_truth"],
             system_root=DEFAULTS["system_root"], pure_root=DEFAULTS["pure_root"]):
    data = _load_inputs(case_map_path, ground_truth_path, system_root, pure_root)
    groups, gt = data["groups"], data["gt_by_run"]
    targets_ioc, targets_mitre, targets_severity, conflicts = _aggregate_targets(groups, gt)
    conditions = data["outputs"]
    result = {
        "metadata": {
            "context_count": len(data["contexts"]),
            "ground_truth_run_count": len(data["gt_rows"]),
            "evaluation_group_count": len(groups),
            "case_map_rows": len(data["case_map"]),
            "unique_context_event_ids": len({event_id for _, event_id in data["labels"]}),
            "event_label_method_counts": dict(Counter(
                next(iter(methods)) if len(methods) == 1 else "conflicting_methods"
                for methods in data["label_methods"].values()
            )),
            "attack_present_counts": dict(Counter(row.get("attack_present", "") for row in data["gt_rows"])),
            "severity_label_counts": dict(Counter(row.get("severity", "") for row in data["gt_rows"])),
            "attack_success_label_counts": dict(Counter(row.get("attack_success", "") for row in data["gt_rows"])),
            "pure_api_attempt_count": data["pure_manifest"].get("attempt_count"),
            "pure_retry_count": data["pure_manifest"].get("retry_count"),
            "severity_conflict_groups": conflicts,
        },
        "conditions": {}, "groups": [], "citations": {}, "events": {},
        "efficiency": {}, "limitations": [],
    }

    per_condition_events, per_case_event_predictions = {}, {}
    total_timeline = Counter()
    for condition, results_by_case in conditions.items():
        ioc_by_case, mitre_by_case = {}, {}
        unscored, insufficient = Counter(), 0
        for case_id, report in results_by_case.items():
            ioc_by_case[case_id], extras = extract_iocs(report, pure=(condition == "pure"))
            unscored.update(extras)
            mitre_by_case[case_id], count = _techniques(report)
            insufficient += count
        ioc_pred = _aggregate_predictions(groups, ioc_by_case)
        mitre_pred = _aggregate_predictions(groups, mitre_by_case)
        ioc_metric = set_metrics(targets_ioc, ioc_pred)
        ip_metric = set_metrics(
            {g: {v for k, v in values if k == "ip"} for g, values in targets_ioc.items()},
            {g: {v for k, v in values if k == "ip"} for g, values in ioc_pred.items()},
        )
        port_metric = set_metrics(
            {g: {v for k, v in values if k == "port"} for g, values in targets_ioc.items()},
            {g: {v for k, v in values if k == "port"} for g, values in ioc_pred.items()},
        )
        mitre_metric = set_metrics(targets_mitre, mitre_pred)
        severity_pred, severity_ties = _severity_by_group(groups, results_by_case)
        valid_severity = [g for g in groups if len(targets_severity[g["group_id"]]) == 1]
        correct, confusion, severity_matches = 0, Counter(), []
        for group in valid_severity:
            group_id = group["group_id"]
            expected = next(iter(targets_severity[group_id]))
            predicted = severity_pred.get(group_id)
            matched = predicted == expected
            correct += matched
            severity_matches.append(matched)
            confusion[(expected, predicted or "no_consensus")] += 1
        severity_n = len(valid_severity)
        result["conditions"][condition] = {
            "ioc_micro": ioc_metric,
            "ioc_ip": ip_metric,
            "ioc_destination_port": port_metric,
            "unscored_ioc_types": dict(unscored),
            "mitre": mitre_metric,
            "mitre_insufficient_evidence_mappings": insufficient,
            "severity": {
                "correct": correct, "n": severity_n,
                "accuracy": correct / severity_n if severity_n else None,
                "per_group_mean": _time_summary(severity_matches),
                "ties": severity_ties,
                "confusion": [
                    {"ground_truth": key[0], "predicted": key[1], "count": count}
                    for key, count in sorted(confusion.items())
                ],
            },
        }
        for group in groups:
            group_id = group["group_id"]
            severity_gt = targets_severity[group_id]
            result["groups"].append({
                "group_id": group_id, "condition": condition,
                "incident_ids": group["incident_ids"], "gt_run_ids": group["gt_run_ids"],
                "ioc_tp": len(targets_ioc[group_id] & ioc_pred[group_id]),
                "ioc_fp": len(ioc_pred[group_id] - targets_ioc[group_id]),
                "ioc_fn": len(targets_ioc[group_id] - ioc_pred[group_id]),
                "ioc_exact_match": targets_ioc[group_id] == ioc_pred[group_id],
                "ioc_precision": ioc_metric["per_group"][group_id]["precision"],
                "ioc_recall": ioc_metric["per_group"][group_id]["recall"],
                "ioc_f1": ioc_metric["per_group"][group_id]["f1"],
                "mitre_tp": len(targets_mitre[group_id] & mitre_pred[group_id]),
                "mitre_fp": len(mitre_pred[group_id] - targets_mitre[group_id]),
                "mitre_fn": len(targets_mitre[group_id] - mitre_pred[group_id]),
                "mitre_exact_match": targets_mitre[group_id] == mitre_pred[group_id],
                "mitre_precision": mitre_metric["per_group"][group_id]["precision"],
                "mitre_recall": mitre_metric["per_group"][group_id]["recall"],
                "mitre_f1": mitre_metric["per_group"][group_id]["f1"],
                "severity_gt": sorted(severity_gt),
                "severity_pred": severity_pred.get(group_id),
                "severity_match": (
                    severity_pred.get(group_id) == next(iter(severity_gt))
                    if len(severity_gt) == 1 else None
                ),
            })

        if condition == "pure":
            result["citations"][condition] = _citation_summary(
                results_by_case, data["valid_ids"], event_maps=data["event_maps"],
            )
            event_by_case = {}
            for case_id, report in results_by_case.items():
                detected, timeline = extract_pure_events(
                    report, data["event_maps"][case_id], data["contexts"][case_id].get("source_events", []),
                )
                event_by_case[case_id] = detected
                total_timeline.update(timeline)
        else:
            result["citations"][condition] = _citation_summary(results_by_case, data["valid_ids"])
            event_by_case = {case_id: set(extract_citations(report)) for case_id, report in results_by_case.items()}
        per_condition_events[condition] = set().union(*event_by_case.values())
        per_case_event_predictions[condition] = event_by_case

    event_labels = {}
    for (_case_id, event_id), label in data["labels"].items():
        if event_id in event_labels and event_labels[event_id] != label:
            raise ValueError("An Event ID has conflicting Ground Truth labels")
        event_labels[event_id] = label
    relevant = {event_id for event_id, label in event_labels.items()
                if label in {"attack_evidence", "supporting_evidence"}}
    attack = {event_id for event_id, label in event_labels.items() if label == "attack_evidence"}
    case_relevant, case_attack = defaultdict(set), defaultdict(set)
    for (case_id, event_id), label in data["labels"].items():
        if label in {"attack_evidence", "supporting_evidence"}:
            case_relevant[case_id].add(event_id)
        if label == "attack_evidence":
            case_attack[case_id].add(event_id)
    result["events"] = {
        "ground_truth_event_count": len(event_labels),
        "relevant_event_count": len(relevant),
        "attack_event_count": len(attack),
    }
    for condition, predicted in per_condition_events.items():
        hits = len(predicted & relevant)
        attack_hits = len(predicted & attack)
        precision = hits / len(predicted) if predicted else 0.0
        recall = hits / len(relevant) if relevant else 0.0
        result["events"][condition] = {
            "predicted_event_count": len(predicted), "relevant_hits": hits,
            "relevant_event_precision": precision, "relevant_event_recall": recall,
            "relevant_event_f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            "attack_evidence_hits": attack_hits,
            "attack_evidence_recall": attack_hits / len(attack) if attack else None,
        }
        relevant_targets_by_group = {
            group["group_id"]: set().union(*(case_relevant[c] for c in group["incident_ids"]))
            for group in groups
        }
        relevant_predictions_by_group = {
            group["group_id"]: set().union(*(
                per_case_event_predictions[condition].get(c, set()) for c in group["incident_ids"]
            ))
            for group in groups
        }
        attack_targets_by_group = {
            group["group_id"]: set().union(*(case_attack[c] for c in group["incident_ids"]))
            for group in groups
        }
        attack_predictions_by_group = {
            group_id: values & attack_targets_by_group[group_id]
            for group_id, values in relevant_predictions_by_group.items()
        }
        result["events"][condition]["relevant_by_group"] = set_metrics(
            relevant_targets_by_group, relevant_predictions_by_group,
        )["group_mean"]
        result["events"][condition]["attack_recall_by_group"] = set_metrics(
            attack_targets_by_group, attack_predictions_by_group,
        )["group_mean"]["recall"]
    result["events"]["pure_timeline"] = {
        "entries": total_timeline["entries"],
        "exact_timestamp_matches": total_timeline["timestamp_matches"],
        "exact_timestamp_match_rate": total_timeline["timestamp_matches"] / total_timeline["entries"] if total_timeline["entries"] else None,
        "order_correct_pairs": total_timeline["order_correct"],
        "order_comparable_pairs": total_timeline["order_pairs"],
        "order_pair_accuracy": total_timeline["order_correct"] / total_timeline["order_pairs"] if total_timeline["order_pairs"] else None,
    }

    result["efficiency"] = {
        key: _time_summary(values.values()) for key, values in data["timing"].items()
    }
    reductions = []
    for case_id, manual_seconds in data["timing"]["manual_active"].items():
        system_seconds = data["timing"]["system_active"].get(case_id)
        if isinstance(manual_seconds, (int, float)) and isinstance(system_seconds, (int, float)) and manual_seconds > 0:
            reductions.append((manual_seconds - system_seconds) / manual_seconds)
    result["efficiency"]["system_active_reduction_vs_manual"] = _time_summary(reductions)
    changed_count = sum(data["changed"].values())
    result["efficiency"]["analyst_changed_final_vs_raw"] = {
        "changed": changed_count, "n": len(data["changed"]),
        "rate": changed_count / len(data["changed"]) if data["changed"] else None,
        "interpretation": "output difference proxy; edits were not semantically classified",
    }
    result["limitations"] = [
        "Đã gộp split/merge bằng 19 nhóm đánh giá: 20 Ground Truth run đã xác thực ánh xạ tới 21 context.",
        "Provenance trong case map ghi 274/276 Event ID là rule_based_provisional, 2 là manual review. Audit nhãn trước đó xác nhận 267 ID có liên kết event đã semantic-validated; 9 nhãn noise Suricata còn lại được ghi nhận trong review notes.",
        "Cả 20 Ground Truth run đều attack_present=true; không có incident benign để đo false-positive rate. Severity chỉ có Medium và High. attack_success gồm true/false/unknown nhưng output không có trường tương ứng để chấm.",
        "Gộp source/destination IP vì schema LLM thuần không biểu diễn vai trò IP; destination port được chấm riêng.",
        "Event của LLM thuần được nhận dạng bằng timestamp khớp chính xác hoặc alias được nhắc rõ; cách này không xác nhận mô tả event đúng về ngữ nghĩa.",
        "Semantic citation precision, hallucination/contradiction, omission, root cause và attack-chain accuracy cần nhãn người chấm; chấm bổ sung trên sáu case vẫn là một evaluator.",
        "LLM thuần schema 1.1 bắt buộc trường Event ID citation nhưng không có evidence validator; ID hợp lệ không chứng minh citation hỗ trợ nhận định.",
        "Baseline 21 context có một output mỗi context; repeatability được đo bổ sung trên sáu case, mỗi condition/case có năm output. Tổng 112 request gồm 52 retry; cả 60 output đều hợp lệ. Run-level IOC/ATT&CK/severity chỉ tính trên năm evaluation group hoàn chỉnh do R04 dùng chung GT run với context không được chọn. Prompt-injection thăm dò đã chạy 10 output và được chấm riêng.",
        "Cùng một Analyst làm Manual trước LLM; thời gian chỉ mang tính mô tả. Không có log đầy đủ để tính query/step hồi tố.",
    ]
    result["metadata"]["evaluation_groups"] = groups
    return result


def _pct(value):
    return "N/A" if value is None else f"{100 * value:.1f}%"


def _triple(metric):
    return f"{_pct(metric['precision'])} / {_pct(metric['recall'])} / {_pct(metric['f1'])}"


def render_report(result):
    names = {
        "manual": "Manual",
        "pure": "LLM thuần (citation-required v1.1)",
        "grounded_raw": "Grounded raw (ablation no-HITL)",
        "system_final": "Hệ thống đề xuất (Grounded + HITL)",
    }
    order = ["manual", "pure", "grounded_raw", "system_final"]
    label_method_text = ", ".join(
        f"{key}: {value}" for key, value in sorted(result["metadata"]["event_label_method_counts"].items())
    )
    severity_label_text = ", ".join(
        f"{key}: {value}" for key, value in sorted(result["metadata"]["severity_label_counts"].items())
    )
    success_label_text = ", ".join(
        f"{key}: {value}" for key, value in sorted(result["metadata"]["attack_success_label_counts"].items())
    )
    lines = [
        "# Báo cáo chấm offline MT6", "",
        f"Ngày tạo: {datetime.now(timezone.utc).date().isoformat()}", "",
        "## Phạm vi", "",
        f"- {result['metadata']['context_count']} incident context; {result['metadata']['ground_truth_run_count']} Ground Truth run; {result['metadata']['evaluation_group_count']} nhóm đánh giá sau xử lý split/merge.",
        f"- Case map: {result['metadata']['case_map_rows']} hàng; {result['metadata']['unique_context_event_ids']} Event ID khác nhau.",
        f"- LLM thuần schema 1.1: {result['metadata']['pure_api_attempt_count']} request hoàn tất, {result['metadata']['pure_retry_count']} retry trong batch cuối; đủ output cho 21 context. Một request schema ban đầu trả HTTP 400; sau khi đơn giản hóa schema, lần gọi mới hoàn tất.",
        f"- Provenance nhãn event: {label_method_text}. Run-level Ground Truth: 20/20 validated; attack_present: {result['metadata']['attack_present_counts']}; severity: {severity_label_text}; attack_success: {success_label_text}.",
        "- Ground Truth chỉ được đọc offline; không gửi API và không sửa context/output gốc.", "",
        "## So sánh các điều kiện", "",
        "IOC và ATT&CK dùng micro P/R/F1 theo evaluation group. Severity dùng exact-match. Event P/R tính trên event có nhãn attack hoặc supporting evidence.", "",
        "| Điều kiện | IOC P/R/F1 | ATT&CK P/R/F1 | ATT&CK exact | Severity exact | Event P/R/F1 | Median thời gian* |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    time_keys = {
        "manual": "manual_active", "pure": "pure_total_latency",
        "grounded_raw": "grounded_raw_api", "system_final": "system_active",
    }
    for condition in order:
        item = result["conditions"][condition]
        event = result["events"][condition]
        mitre, severity = item["mitre"], item["severity"]
        time = result["efficiency"][time_keys[condition]]["median"]
        time_text = "N/A" if time is None else f"{time:.1f}s"
        event_metric = {"precision": event["relevant_event_precision"], "recall": event["relevant_event_recall"], "f1": event["relevant_event_f1"]}
        lines.append(
            f"| {names[condition]} | {_triple(item['ioc_micro'])} ({item['ioc_micro']['tp']}/{item['ioc_micro']['fp']}/{item['ioc_micro']['fn']}) "
            f"| {_triple(mitre)} ({mitre['tp']}/{mitre['fp']}/{mitre['fn']}) "
            f"| {mitre['exact_match_count']}/{mitre['group_count']} ({_pct(mitre['exact_match'])}) "
            f"| {severity['correct']}/{severity['n']} ({_pct(severity['accuracy'])}) "
            f"| {_triple(event_metric)} | {time_text} |"
        )
    lines.extend([
        "", "*Các loại thời gian khác nhau giữa các điều kiện: Manual là analyst-active; LLM thuần là thời gian đến output thành công (batch cuối không retry); Grounded raw là API latency; hệ thống đề xuất là active workflow. Đây là mô tả, không phải so sánh nhân quả.",
        "", "### Trung bình theo evaluation group", "",
        "Mean/median/SD mẫu của score trên 19 nhóm (micro ở bảng trên là metric chính):", "",
        "| Điều kiện | IOC F1 mean/median/SD | ATT&CK F1 mean/median/SD | Severity exact mean/median/SD | Event F1 mean/median/SD |",
        "|---|---:|---:|---:|---:|",
    ])
    for condition in order:
        item = result["conditions"][condition]
        ev = result["events"][condition]["relevant_by_group"]["f1"]
        se = item["severity"]["per_group_mean"]
        fmt_stats = lambda stat: f"{_pct(stat['mean'])} / {_pct(stat['median'])} / {_pct(stat['sample_sd'])}"
        lines.append(
            f"| {names[condition]} | {fmt_stats(item['ioc_micro']['group_mean']['f1'])} "
            f"| {fmt_stats(item['mitre']['group_mean']['f1'])} "
            f"| {fmt_stats(se)} | {fmt_stats(ev)} |"
        )
    lines.extend([
        "", "### IOC theo loại có nhãn", "",
        "| Điều kiện | IP P/R/F1 (source+destination gộp) | Destination port P/R/F1 | Exact-match groups | IOC type không có GT |",
        "|---|---:|---:|---:|---|",
    ])
    for condition in order:
        item = result["conditions"][condition]
        extras = ", ".join(f"{key}: {value}" for key, value in sorted(item["unscored_ioc_types"].items())) or "—"
        lines.append(
            f"| {names[condition]} | {_triple(item['ioc_ip'])} ({item['ioc_ip']['tp']}/{item['ioc_ip']['fp']}/{item['ioc_ip']['fn']}) "
            f"| {_triple(item['ioc_destination_port'])} ({item['ioc_destination_port']['tp']}/{item['ioc_destination_port']['fp']}/{item['ioc_destination_port']['fn']}) "
            f"| {item['ioc_micro']['exact_match_count']}/{item['ioc_micro']['group_count']} | {extras} |"
        )
    lines.extend([
        "", "IOC IP source/destination được gộp vì schema LLM thuần không biểu diễn vai trò nguồn/đích. Domain, URL, username và `other` không có nhãn GT tương ứng nên không tính vào P/R/F1.",
        "", "### Event, timeline và citation", "",
        f"Ground Truth có {result['events']['ground_truth_event_count']} Event ID: {result['events']['relevant_event_count']} attack/supporting evidence, gồm {result['events']['attack_event_count']} attack evidence.",
        f"LLM thuần: {result['events']['pure_timeline']['exact_timestamp_matches']}/{result['events']['pure_timeline']['entries']} timeline entry khớp chính xác timestamp nguồn ({_pct(result['events']['pure_timeline']['exact_timestamp_match_rate'])}); thứ tự cặp timestamp đúng {result['events']['pure_timeline']['order_correct_pairs']}/{result['events']['pure_timeline']['order_comparable_pairs']} ({_pct(result['events']['pure_timeline']['order_pair_accuracy'])}).",
        "Attack-evidence-only recall theo condition: " + "; ".join(
            f"{names[condition]} {_pct(result['events'][condition]['attack_evidence_recall'])} ({result['events'][condition]['attack_evidence_hits']}/{result['events']['attack_event_count']})"
            for condition in order
        ) + ".",
        "", "| Điều kiện | Citation ID hợp lệ | Findings có citation / tổng findings |", "|---|---:|---:|",
    ])
    for condition in order:
        citation = result["citations"][condition]
        lines.append(
            f"| {names[condition]} | {citation['valid_citations']}/{citation['citation_count']} ({_pct(citation['citation_id_validity'])}) "
            f"| {citation['findings_with_citation']}/{citation['finding_count']} ({_pct(citation['finding_citation_attachment_rate'])}) |"
        )
    lines.extend([
        "", "LLM thuần schema 1.1 chỉ yêu cầu model tự gắn opaque Event ID; condition này không có validator. ID tồn tại không chứng minh citation hỗ trợ claim về ngữ nghĩa. Semantic citation precision cần người chấm và chưa có kết quả cho batch mới.",
        "", "### Severity và HITL", "", "| Điều kiện | Severity đúng / N | Exact-match |", "|---|---:|---:|",
    ])
    for condition in order:
        severity = result["conditions"][condition]["severity"]
        lines.append(f"| {names[condition]} | {severity['correct']}/{severity['n']} | {_pct(severity['accuracy'])} |")
    lines.extend([
        "", "Confusion theo severity (insufficient_evidence được giữ thành một lớp dự đoán riêng):", "",
        "| Điều kiện | Ground Truth | Dự đoán | Số nhóm |", "|---|---|---|---:|",
    ])
    for condition in order:
        for row in result["conditions"][condition]["severity"]["confusion"]:
            lines.append(f"| {names[condition]} | {row['ground_truth']} | {row['predicted']} | {row['count']} |")
    lines.extend([
        "", "Số mapping MITRE được model đánh dấu `insufficient_evidence`:", "",
        "| Điều kiện | Số mapping |", "|---|---:|",
    ])
    for condition in order:
        lines.append(f"| {names[condition]} | {result['conditions'][condition]['mitre_insufficient_evidence_mappings']} |")
    changed = result["efficiency"]["analyst_changed_final_vs_raw"]
    lines.extend([
        "", f"Output cuối khác raw grounded output ở {changed['changed']}/{changed['n']} context ({_pct(changed['rate'])}). Đây là output-difference proxy; chưa phân loại edit/add/reject hay xác nhận thay đổi là sửa đúng.",
        "", "### Thời gian (giây)", "", "| Đo lường | n | Mean | Median | SD mẫu |", "|---|---:|---:|---:|---:|",
    ])
    labels = {
        "manual_active": "Manual active time",
        "pure_latency": "LLM thuần successful response latency",
        "pure_total_latency": "LLM thuần total latency gồm retry",
        "grounded_raw_api": "Grounded raw API latency",
        "system_active": "System active workflow time",
    }
    for key, label in labels.items():
        metric = result["efficiency"][key]
        show = lambda value: "N/A" if value is None else f"{value:.1f}"
        lines.append(f"| {label} | {metric['n']} | {show(metric['mean'])} | {show(metric['median'])} | {show(metric['sample_sd'])} |")
    reduction = result["efficiency"]["system_active_reduction_vs_manual"]
    lines.extend([
        "", f"System active time giảm trung bình theo cặp so với Manual: {_pct(reduction['mean'])}; trung vị {_pct(reduction['median'])}. Cùng một Analyst làm Manual trước LLM nên không suy ra quan hệ nhân quả.",
        "", "## N/A và giới hạn", "",
    ])
    lines.extend(f"- {item}" for item in result["limitations"])
    return chr(10).join(lines) + chr(10)


def write_outputs(result, output_dir):
    destination = Path(output_dir).expanduser().resolve()
    if destination.exists() and any(destination.iterdir()):
        raise ValueError("Output directory must be empty; refusing to overwrite prior evaluation")
    destination.mkdir(parents=True, exist_ok=True)
    newline = chr(10)
    (destination / "score_summary.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + newline, encoding="utf-8",
    )
    (destination / "report.md").write_text(render_report(result), encoding="utf-8")
    fields = [
        "condition", "metric", "n", "tp", "fp", "fn", "micro_score",
        "group_mean", "group_median", "group_sd", "exact_match", "notes",
    ]
    with (destination / "score_summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for condition, data in result["conditions"].items():
            for metric_name, metric in (
                ("ioc_micro_f1", data["ioc_micro"]), ("ioc_ip_f1", data["ioc_ip"]),
                ("ioc_destination_port_f1", data["ioc_destination_port"]), ("mitre_micro_f1", data["mitre"]),
            ):
                macro = metric["group_mean"]["f1"]
                writer.writerow({
                    "condition": condition, "metric": metric_name, "n": metric["target_count"],
                    "tp": metric["tp"], "fp": metric["fp"], "fn": metric["fn"], "micro_score": metric["f1"],
                    "group_mean": macro["mean"], "group_median": macro["median"],
                    "group_sd": macro["sample_sd"], "exact_match": metric["exact_match"],
                    "notes": "micro score plus mean/median/sample SD across evaluation groups",
                })
            severity = data["severity"]
            writer.writerow({
                "condition": condition, "metric": "severity_exact_match", "n": severity["n"],
                "tp": severity["correct"], "fp": severity["n"] - severity["correct"], "fn": "",
                "micro_score": severity["accuracy"],
                "group_mean": severity["per_group_mean"]["mean"],
                "group_median": severity["per_group_mean"]["median"],
                "group_sd": severity["per_group_mean"]["sample_sd"],
                "exact_match": severity["accuracy"],
                "notes": "insufficient_evidence remains a distinct predicted class",
            })
            event = result["events"][condition]
            event_macro = event["relevant_by_group"]["f1"]
            writer.writerow({
                "condition": condition, "metric": "relevant_event_f1",
                "n": result["events"]["relevant_event_count"], "tp": event["relevant_hits"],
                "fp": event["predicted_event_count"] - event["relevant_hits"],
                "fn": result["events"]["relevant_event_count"] - event["relevant_hits"],
                "micro_score": event["relevant_event_f1"],
                "group_mean": event_macro["mean"], "group_median": event_macro["median"],
                "group_sd": event_macro["sample_sd"],
                "notes": "pure uses exact timestamp/alias; other conditions use Event ID references",
            })
    group_fields = [
        "group_id", "condition", "incident_ids", "gt_run_ids", "ioc_tp", "ioc_fp", "ioc_fn",
        "ioc_exact_match", "ioc_precision", "ioc_recall", "ioc_f1",
        "mitre_tp", "mitre_fp", "mitre_fn", "mitre_exact_match",
        "mitre_precision", "mitre_recall", "mitre_f1",
        "severity_gt", "severity_pred", "severity_match",
    ]
    with (destination / "per_group_scores.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=group_fields)
        writer.writeheader()
        for row in result["groups"]:
            writer.writerow({
                **row, "incident_ids": ";".join(row["incident_ids"]),
                "gt_run_ids": ";".join(row["gt_run_ids"]), "severity_gt": ";".join(row["severity_gt"]),
            })


def main(argv=None):
    parser = argparse.ArgumentParser(description="Score saved MT6 outputs offline; no LLM API calls.")
    for key in DEFAULTS:
        parser.add_argument(f"--{key.replace('_', '-')}", default=str(DEFAULTS[key]))
    args = parser.parse_args(argv)
    try:
        result = evaluate(args.case_map, args.ground_truth, args.system_root, args.pure_root)
        write_outputs(result, args.output_dir)
        print(json.dumps({
            "status": "completed", "evaluation_groups": result["metadata"]["evaluation_group_count"],
            "report": str(Path(args.output_dir).expanduser() / "report.md"),
        }, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
