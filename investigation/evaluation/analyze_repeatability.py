"""Offline validation and repeatability analysis for investigations-01."""

import argparse
import csv
import hashlib
import json
import random
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from investigation.evaluation.run_current_robustness import (
    PROJECT_ROOT,
    RUN_ROOT,
    ROBUSTNESS_ROOT,
    _canonical_hash,
    _repeatability_plan,
    _write_json,
)
from investigation.runtime.core.evidence_validator import validate_investigation_output


REPEATABILITY_ROOT = ROBUSTNESS_ROOT / "repeatability"
EVENT_ID_PATTERN = re.compile(r"EVT-BLIND-\d{4}-\d{5,6}(?!\d)")
TECHNIQUE_PATTERN = re.compile(r"T\d{4}(?:\.\d{3})?")
METRICS = ("json_exact", "severity_exact", "finding_count_exact",
           "attack_set_exact", "evidence_id_set_exact", "attack_set_jaccard",
           "evidence_id_set_jaccard")


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _severity(output):
    value = output.get("severity")
    return value.get("level") if isinstance(value, dict) else value


def _attack_ids(output):
    return set(TECHNIQUE_PATTERN.findall(
        json.dumps(output.get("mitre_attack", []), ensure_ascii=False)
    ))


def _evidence_ids(output):
    return set(EVENT_ID_PATTERN.findall(json.dumps(output, ensure_ascii=False)))


def _jaccard(left, right):
    union = left | right
    return len(left & right) / len(union) if union else 1.0


def _pair_metrics(left, right):
    return {
        "json_exact": left["result_sha256"] == right["result_sha256"],
        "severity_exact": left["severity"] == right["severity"],
        "finding_count_exact": left["finding_count"] == right["finding_count"],
        "attack_set_exact": left["attack_ids"] == right["attack_ids"],
        "evidence_id_set_exact": left["evidence_ids"] == right["evidence_ids"],
        "attack_set_jaccard": _jaccard(left["attack_ids"], right["attack_ids"]),
        "evidence_id_set_jaccard": _jaccard(left["evidence_ids"], right["evidence_ids"]),
    }


def _cluster_bootstrap(pair_groups, metric, *, samples=30_000, seed=20261221):
    group_values = list(pair_groups.values())
    rng = random.Random(seed)
    means = []
    for _ in range(samples):
        selected = [rng.choice(group_values) for _ in group_values]
        means.append(statistics.mean(pair[metric] for group in selected for pair in group))
    means.sort()
    return [means[int(0.025 * samples)], means[int(0.975 * samples) - 1]]


def analyze(*, write=False):
    manifest_path = REPEATABILITY_ROOT / "manifest.json"
    manifest = _read_json(manifest_path)
    requests = _repeatability_plan()
    if manifest.get("status") != "complete" or manifest.get("failed_count") != 0:
        raise ValueError("Repeatability run is not complete; refusing full-sample analysis")
    if manifest.get("completed_count") != len(requests) or len(manifest.get("outputs", [])) != len(requests):
        raise ValueError("Repeatability output count does not match the planned requests")

    rows = []
    groups = defaultdict(list)
    issue_totals = Counter()
    for record in manifest["outputs"]:
        key = (record["case_id"], record["condition"], record["repetition"])
        if key not in requests:
            raise ValueError(f"Unexpected repeatability output: {key}")
        model_context = requests[key]
        expected_context_hash = _canonical_hash(model_context)
        if record.get("context_sha256") != expected_context_hash:
            raise ValueError(f"Manifest context hash mismatch for {key}")
        result_path = PROJECT_ROOT / record["result_path"]
        metadata_path = PROJECT_ROOT / record["run_metadata_path"]
        if not result_path.is_file() or not metadata_path.is_file():
            raise FileNotFoundError(f"Missing repeatability output or metadata for {key}")
        output = _read_json(result_path)
        metadata = _read_json(metadata_path)
        if metadata.get("response_id") != record.get("response_id"):
            raise ValueError(f"Response ID mismatch for {key}")
        if metadata.get("context_sha256") != expected_context_hash:
            raise ValueError(f"Run metadata context hash mismatch for {key}")
        context = _read_json(RUN_ROOT / record["case_id"] / "context.json")
        validation = validate_investigation_output(context, output)
        result_sha256 = _sha256(result_path)
        validation["validated_output_sha256"] = result_sha256
        validation["repeatability_key"] = {
            "case_id": key[0], "condition": key[1], "repetition": key[2]
        }
        issue_counts = Counter(issue["code"] for issue in validation["issues"])
        issue_totals.update(issue_counts)
        validation_path = result_path.parent / "validation.json"
        row = {
            "case_id": key[0], "condition": key[1], "repetition": key[2],
            "response_id": record["response_id"],
            "requested_model": metadata.get("requested_model"),
            "returned_model": metadata.get("returned_model"),
            "context_sha256": expected_context_hash,
            "result_sha256": result_sha256,
            "validation_status": validation["status"],
            "schema_valid": validation["schema_valid"],
            "context_valid": validation["context_valid"],
            "issue_counts": issue_counts,
            "issue_codes": sorted(issue_counts),
            "finding_count": len(output.get("findings", [])),
            "severity": _severity(output),
            "attack_ids": _attack_ids(output),
            "evidence_ids": _evidence_ids(output),
            "result_path": record["result_path"],
            "validation_path": validation_path.relative_to(PROJECT_ROOT).as_posix(),
        }
        rows.append(row)
        groups[(key[0], key[1])].append(row)
        if write:
            _write_json(validation_path, validation)
            metadata.update({
                "evidence_validation_status": validation["status"],
                "schema_valid": validation["schema_valid"],
                "human_review_required": True,
                "posthoc_validation_path": row["validation_path"],
                "posthoc_validated_output_sha256": result_sha256,
            })
            _write_json(metadata_path, metadata)
            record.update({
                "schema_valid": validation["schema_valid"],
                "evidence_validation_status": validation["status"],
                "validation_path": row["validation_path"],
                "result_sha256": result_sha256,
            })

    if set(groups) != {(case, condition) for case, condition, _ in requests}:
        raise ValueError("Repeatability case-condition groups are incomplete")
    if any(len(items) != 3 for items in groups.values()):
        raise ValueError("Each repeatability group must contain three outputs")

    pair_groups = {}
    group_rows = []
    for key, items in groups.items():
        items.sort(key=lambda item: item["repetition"])
        pairs = [_pair_metrics(items[i], items[j]) for i in range(3) for j in range(i + 1, 3)]
        pair_groups[key] = pairs
        group_rows.append({
            "case_id": key[0], "condition": key[1], "replicate_count": len(items),
            "invalid_count": sum(item["validation_status"] == "invalid" for item in items),
            "requires_review_count": sum(item["validation_status"] == "requires_review" for item in items),
            "severity_identical_all_three": len({item["severity"] for item in items}) == 1,
            "finding_count_identical_all_three": len({item["finding_count"] for item in items}) == 1,
            "attack_set_identical_all_three": len({tuple(sorted(item["attack_ids"])) for item in items}) == 1,
            "evidence_id_set_identical_all_three": len({tuple(sorted(item["evidence_ids"])) for item in items}) == 1,
            "pairwise_json_exact": sum(pair["json_exact"] for pair in pairs),
            "pairwise_severity_exact": sum(pair["severity_exact"] for pair in pairs),
            "pairwise_finding_count_exact": sum(pair["finding_count_exact"] for pair in pairs),
            "pairwise_attack_set_exact": sum(pair["attack_set_exact"] for pair in pairs),
            "pairwise_evidence_id_set_exact": sum(pair["evidence_id_set_exact"] for pair in pairs),
        })

    pair_count = sum(len(pairs) for pairs in pair_groups.values())
    pair_metrics = {}
    for metric in METRICS:
        values = [pair[metric] for pairs in pair_groups.values() for pair in pairs]
        pair_metrics[metric] = {
            "exact_count": sum(values) if metric not in ("attack_set_jaccard", "evidence_id_set_jaccard") else None,
            "pair_count": pair_count,
            "mean": statistics.mean(values),
            "cluster_bootstrap_95_ci": _cluster_bootstrap(pair_groups, metric),
            "bootstrap_samples": 30_000,
            "bootstrap_seed": 20261221,
            "cluster_unit": "case_condition_group",
        }

    status_counts = Counter(row["validation_status"] for row in rows)
    summary = {
        "schema_version": "1.0",
        "run_id": "investigations-01",
        "experiment": "paired_condition_repeatability",
        "status": "complete",
        "ground_truth_used": False,
        "api_called_for_analysis": False,
        "sample_cases": manifest["sample_cases"],
        "conditions": manifest["conditions"],
        "repetitions_per_case_condition": manifest["repetitions_per_case_condition"],
        "planned_requests": manifest["request_count"],
        "completed_responses": manifest["completed_count"],
        "failed_requests": manifest["failed_count"],
        "schema_valid_outputs": sum(row["schema_valid"] for row in rows),
        "context_lineage_verified": len(rows),
        "unique_response_ids": len({row["response_id"] for row in rows}),
        "requested_models": sorted({row["requested_model"] for row in rows}),
        "returned_models": sorted({row["returned_model"] for row in rows}),
        "validator_status_counts": dict(status_counts),
        "validator_issue_counts": dict(sorted(issue_totals.items())),
        "outputs_with_any_validator_issue": sum(bool(row["issue_codes"]) for row in rows),
        "unique_result_hashes": len({row["result_sha256"] for row in rows}),
        "repeatability_groups": len(groups),
        "within_group_pair_count": pair_count,
        "pairwise_metrics": pair_metrics,
        "interpretation": [
            "Schema validity, validator status, and pairwise stability are separate measures.",
            "requires_review is not semantic confirmation; invalid outputs must not be presented as confirmed findings.",
            "Metrics describe six selected cases and two conditions; they do not establish general model accuracy.",
        ],
    }
    if write:
        manifest["posthoc_validation"] = {
            "summary_path": (REPEATABILITY_ROOT / "analysis_summary.json").relative_to(PROJECT_ROOT).as_posix(),
            "per_output_path": (REPEATABILITY_ROOT / "per_output_validation.csv").relative_to(PROJECT_ROOT).as_posix(),
            "per_group_path": (REPEATABILITY_ROOT / "per_group_stability.csv").relative_to(PROJECT_ROOT).as_posix(),
            "status_counts": dict(status_counts),
            "issue_counts": dict(sorted(issue_totals.items())),
            "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        _write_json(manifest_path, manifest)
        _write_json(REPEATABILITY_ROOT / "analysis_summary.json", summary)
        lines = [
            "# Repeatability analysis", "",
            "36 output mới trên 6 case, 2 điều kiện, 3 lần lặp mỗi nhóm. Các chỉ số dưới đây đo độ ổn định trong mẫu đã chọn; chúng không đo accuracy tổng quát.", "",
            "| Metric | Đồng nhất | Trung bình | Bootstrap 95% CI |", "|---|---:|---:|---:|",
        ]
        for metric, values in pair_metrics.items():
            exact = "—" if values["exact_count"] is None else f"{values['exact_count']}/{values['pair_count']}"
            interval = values["cluster_bootstrap_95_ci"]
            lines.append(f"| {metric} | {exact} | {values['mean']:.3f} | [{interval[0]:.3f}, {interval[1]:.3f}] |")
        lines.extend([
            "", f"Schema hợp lệ: {summary['schema_valid_outputs']}/{summary['completed_responses']}. Evidence validator: {status_counts.get('requires_review', 0)} cần rà soát, {status_counts.get('invalid', 0)} invalid.",
            f"Có {summary['outputs_with_any_validator_issue']} output chứa ít nhất một lỗi validator. Chi tiết nằm ở `per_output_validation.csv`; thống kê theo nhóm ở `per_group_stability.csv`.", "",
        ])
        (REPEATABILITY_ROOT / "analysis_summary.md").write_text("\n".join(lines), encoding="utf-8")
        for filename, data in (("per_output_validation.csv", rows), ("per_group_stability.csv", group_rows)):
            path = REPEATABILITY_ROOT / filename
            fieldnames = [key for key in data[0] if key not in ("issue_counts", "attack_ids", "evidence_ids")]
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=fieldnames)
                writer.writeheader()
                for item in data:
                    writer.writerow({key: ";".join(item[key]) if isinstance(item.get(key), list) else item.get(key)
                                     for key in fieldnames})
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="Save posthoc validation artifacts and sync metadata/manifest")
    args = parser.parse_args(argv)
    print(json.dumps(analyze(write=args.write), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
