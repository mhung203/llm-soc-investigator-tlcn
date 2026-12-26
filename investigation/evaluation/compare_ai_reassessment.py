"""Compare two completed AI evaluator runs without importing old evaluations."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "investigation/evaluation/ai_reassessment_2026-12"
TASKS = ("event_labels", "http_data_exfiltration", "llm_output_quality", "report_pair_quality")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def weighted_kappa(left: list[Any], right: list[Any], categories: list[Any]) -> float | None:
    n = len(left)
    if n == 0:
        return None
    k = len(categories)
    index = {value: i for i, value in enumerate(categories)}
    observed = [[0] * k for _ in range(k)]
    row = [0] * k
    col = [0] * k
    for a, b in zip(left, right):
        i, j = index[a], index[b]
        observed[i][j] += 1
        row[i] += 1
        col[j] += 1
    denom_scale = max(1, (k - 1) ** 2)
    numerator = 0.0
    expected_disagreement = 0.0
    for i in range(k):
        for j in range(k):
            weight = ((i - j) ** 2) / denom_scale
            numerator += weight * observed[i][j] / n
            expected_disagreement += weight * row[i] * col[j] / (n * n)
    if expected_disagreement == 0:
        return None
    return 1 - numerator / expected_disagreement


def cohen_kappa(left: list[Any], right: list[Any]) -> float | None:
    n = len(left)
    if n == 0:
        return None
    categories = sorted(set(left) | set(right))
    observed = sum(a == b for a, b in zip(left, right)) / n
    expected = sum((sum(a == category for a in left) / n) *
                   (sum(b == category for b in right) / n) for category in categories)
    return None if expected == 1 else (observed - expected) / (1 - expected)


def exact_agreement(left: list[Any], right: list[Any]) -> dict[str, Any]:
    n = len(left)
    return {"n": n, "agreements": sum(a == b for a, b in zip(left, right)),
            "agreement_rate": (sum(a == b for a, b in zip(left, right)) / n) if n else None}


def records_by_id(model_name: str, task: str) -> dict[str, dict[str, Any]]:
    folder = PACKAGE / model_name / "scores" / task
    results = {}
    for path in sorted(folder.glob("*.json")) if folder.exists() else []:
        item = read_json(path)
        results[item["item_id"]] = item["result"]
    return results


def compare() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    model_a = read_json(PACKAGE / "model_a/run_manifest.json")
    model_b = read_json(PACKAGE / "model_b/run_manifest.json")
    if model_a.get("status") != "complete" or model_b.get("status") != "complete":
        raise ValueError("Both model runs must be complete before comparison")
    summary: dict[str, Any] = {
        "evaluation_id": "ai_reassessment_2026-12",
        "evaluator_type": "two_independent_ai_models",
        "accuracy_claimed": False,
        "interpretation": "Agreement measures evaluator agreement only; it does not establish correctness.",
        "tasks": {},
    }
    disagreement_rows: list[dict[str, Any]] = []
    for task in TASKS:
        a, b = records_by_id("model_a", task), records_by_id("model_b", task)
        item_ids = sorted(set(a) & set(b))
        task_summary: dict[str, Any] = {
            "model_a_items": len(a), "model_b_items": len(b),
            "paired_items": len(item_ids),
            "unpaired_model_a": sorted(set(a) - set(item_ids)),
            "unpaired_model_b": sorted(set(b) - set(item_ids)),
            "metrics": {},
        }
        compare_fields: list[tuple[str, Any]] = []
        if task == "event_labels":
            compare_fields = [("label", lambda value: value["label"])]
        elif task == "http_data_exfiltration":
            compare_fields = [("decision", lambda value: value["decision"])]
        elif task == "llm_output_quality":
            for dimension in ("grounding", "citation_quality", "completeness", "calibration", "operational_value"):
                compare_fields.append((dimension, lambda value, d=dimension: value[d]["score"]))
        else:
            for candidate in ("candidate_a", "candidate_b"):
                for dimension in ("grounding", "citation_quality", "completeness", "calibration", "operational_value"):
                    compare_fields.append((f"{candidate}.{dimension}",
                                           lambda value, c=candidate, d=dimension: value[c][d]["score"]))
            compare_fields.append(("winner", lambda value: value["winner"]))
        for field, getter in compare_fields:
            left = [getter(a[item_id]) for item_id in item_ids]
            right = [getter(b[item_id]) for item_id in item_ids]
            agreement = exact_agreement(left, right)
            if field != "winner" and task in ("llm_output_quality", "report_pair_quality"):
                agreement["quadratic_weighted_kappa"] = weighted_kappa(left, right, [1, 2, 3, 4])
            elif field in ("label", "decision", "winner"):
                agreement["cohen_kappa"] = cohen_kappa(left, right)
            task_summary["metrics"][field] = agreement
            for item_id, va, vb in zip(item_ids, left, right):
                if va != vb:
                    disagreement_rows.append({"task": task, "item_id": item_id,
                                              "field": field, "model_a_value": va,
                                              "model_b_value": vb,
                                              "model_a_rationale": a[item_id],
                                              "model_b_rationale": b[item_id]})
        summary["tasks"][task] = task_summary
    summary["disagreement_count"] = len(disagreement_rows)
    return summary, disagreement_rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write comparison files to coordinator/")
    args = parser.parse_args()
    summary, disagreements = compare()
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.write:
        target = PACKAGE / "coordinator"
        if target.exists() and any(target.iterdir()):
            raise FileExistsError(f"Refusing to overwrite comparison folder: {target}")
        target.mkdir(parents=True, exist_ok=True)
        (target / "agreement_summary.json").write_text(json.dumps(summary, ensure_ascii=False,
                                                                    indent=2) + "\n", encoding="utf-8")
        if disagreements:
            with (target / "disagreements.csv").open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=disagreements[0].keys())
                writer.writeheader(); writer.writerows(disagreements)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
