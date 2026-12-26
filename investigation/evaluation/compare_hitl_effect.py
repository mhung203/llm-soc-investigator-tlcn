"""Unblind and summarize the separate HITL pairwise AI evaluation offline."""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "investigation/evaluation/hitl_effect_2026-12"
DIMENSIONS = ("grounding", "citation_quality", "completeness", "calibration", "operational_value")
SOURCES = ("grounded_raw", "analyst_final")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def exact_agreement(left: list[Any], right: list[Any]) -> dict[str, Any]:
    n = len(left)
    matches = sum(a == b for a, b in zip(left, right))
    return {"n": n, "agreements": matches,
            "agreement_rate": matches / n if n else None}


def cohen_kappa(left: list[Any], right: list[Any]) -> float | None:
    n = len(left)
    if not n:
        return None
    categories = sorted(set(left) | set(right))
    observed = sum(a == b for a, b in zip(left, right)) / n
    expected = sum((sum(a == c for a in left) / n) *
                   (sum(b == c for b in right) / n) for c in categories)
    return None if expected == 1 else (observed - expected) / (1 - expected)


def weighted_kappa(left: list[int], right: list[int]) -> float | None:
    n = len(left)
    if not n:
        return None
    categories = (1, 2, 3, 4)
    row = [sum(value == category for value in left) for category in categories]
    col = [sum(value == category for value in right) for category in categories]
    observed = sum(((a - b) ** 2 / 9) for a, b in zip(left, right)) / n
    expected = sum(((i - j) ** 2 / 9) * row[i] * col[j] / (n * n)
                   for i in range(4) for j in range(4))
    return None if expected == 0 else 1 - observed / expected


def load_scores(model: str) -> dict[str, dict[str, Any]]:
    manifest = read_json(PACKAGE / model / "run_manifest.json")
    if manifest.get("status") != "complete" or manifest.get("items_completed") != 22:
        raise ValueError(f"{model} must have all 22 completed scores")
    folder = PACKAGE / model / "scores/report_pair_quality"
    result = {}
    for path in sorted(folder.glob("*.json")):
        item = read_json(path)
        result[item["item_id"]] = item["result"]
    if len(result) != 22:
        raise ValueError(f"Expected 22 scores for {model}; found {len(result)}")
    return result


def source_candidate(result: dict[str, Any], mapping: dict[str, str], source: str) -> dict[str, Any]:
    candidate = next(name for name in ("candidate_a", "candidate_b")
                     if mapping[f"{name}_source"] == source)
    return result[candidate]


def winner_source(result: dict[str, Any], mapping: dict[str, str]) -> str:
    winner = result["winner"]
    return "tie" if winner == "tie" else mapping[f"{winner}_source"]


def compare() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    key = read_json(PACKAGE / "coordinator_key.json")["records"]
    mappings = {row["item_id"]: row for row in key}
    model_a, model_b = load_scores("model_a"), load_scores("model_b")
    item_ids = sorted(set(model_a) & set(model_b) & set(mappings))
    if len(item_ids) != 22:
        raise ValueError(f"Expected 22 paired evaluator scores; found {len(item_ids)}")

    summary: dict[str, Any] = {
        "evaluation_id": "hitl_effect_2026-12",
        "evaluator_type": "two_independent_ai_models",
        "pair_count": len(item_ids),
        "accuracy_claimed": False,
        "interpretation": (
            "Paired before/after score differences are descriptive and do not establish causal HITL improvement."
        ),
        "models": {},
        "between_model_agreement": {},
        "per_source_dimension_agreement": {},
    }
    disagreements: list[dict[str, Any]] = []
    mapped_winners: dict[str, list[str]] = {"model_a": [], "model_b": []}
    for model_name, results in (("model_a", model_a), ("model_b", model_b)):
        model_summary: dict[str, Any] = {"mean_scores_by_source": {}, "winner_counts": {},
                                         "analyst_minus_grounded": {}}
        for source in SOURCES:
            model_summary["mean_scores_by_source"][source] = {
                dimension: round(statistics.mean(
                    source_candidate(results[item_id], mappings[item_id], source)[dimension]["score"]
                    for item_id in item_ids), 6)
                for dimension in DIMENSIONS
            }
        wins = {source: 0 for source in (*SOURCES, "tie")}
        for item_id in item_ids:
            wins[winner_source(results[item_id], mappings[item_id])] += 1
        model_summary["winner_counts"] = wins
        for dimension in DIMENSIONS:
            deltas = [
                source_candidate(results[item_id], mappings[item_id], "analyst_final")[dimension]["score"]
                - source_candidate(results[item_id], mappings[item_id], "grounded_raw")[dimension]["score"]
                for item_id in item_ids
            ]
            model_summary["analyst_minus_grounded"][dimension] = {
                "mean_delta": round(statistics.mean(deltas), 6),
                "analyst_final_higher": sum(delta > 0 for delta in deltas),
                "equal": sum(delta == 0 for delta in deltas),
                "grounded_raw_higher": sum(delta < 0 for delta in deltas),
            }
        summary["models"][model_name] = model_summary
        mapped_winners[model_name] = [winner_source(results[item_id], mappings[item_id])
                                      for item_id in item_ids]

    summary["between_model_agreement"]["winner"] = exact_agreement(
        mapped_winners["model_a"], mapped_winners["model_b"])
    summary["between_model_agreement"]["winner"]["cohen_kappa"] = cohen_kappa(
        mapped_winners["model_a"], mapped_winners["model_b"])
    for source in SOURCES:
        summary["per_source_dimension_agreement"][source] = {}
        for dimension in DIMENSIONS:
            left = [source_candidate(model_a[item_id], mappings[item_id], source)[dimension]["score"]
                    for item_id in item_ids]
            right = [source_candidate(model_b[item_id], mappings[item_id], source)[dimension]["score"]
                     for item_id in item_ids]
            metric = exact_agreement(left, right)
            metric["quadratic_weighted_kappa"] = weighted_kappa(left, right)
            summary["per_source_dimension_agreement"][source][dimension] = metric
            for item_id, a_score, b_score in zip(item_ids, left, right):
                if a_score != b_score:
                    disagreements.append({
                        "item_id": item_id, "case_id": mappings[item_id]["case_id"],
                        "source": source, "dimension": dimension,
                        "model_a_score": a_score, "model_b_score": b_score,
                        "model_a_rationale": source_candidate(
                            model_a[item_id], mappings[item_id], source)[dimension]["rationale"],
                        "model_b_rationale": source_candidate(
                            model_b[item_id], mappings[item_id], source)[dimension]["rationale"],
                    })
    summary["disagreement_count"] = len(disagreements)
    return summary, disagreements


def write_summary(summary: dict[str, Any], disagreements: list[dict[str, Any]]) -> None:
    output = PACKAGE / "coordinator"
    output.mkdir(parents=True, exist_ok=True)
    (output / "hitl_effect_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if disagreements:
        with (output / "disagreements.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=disagreements[0].keys())
            writer.writeheader()
            writer.writerows(disagreements)
    a, b = summary["models"]["model_a"], summary["models"]["model_b"]
    lines = [
        "# Grounded raw và Analyst-final: đánh giá AI độc lập",
        "",
        "22 cặp cùng context được chấm mù bởi hai model. Đây là so sánh trước/sau mô tả;",
        "không chứng minh quan hệ nhân quả hay tác động HITL tổng quát.",
        "",
        "| Nguồn | Chiều | Model A TB | Model B TB | Đồng thuận | Weighted κ |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for source in SOURCES:
        source_a = a["mean_scores_by_source"][source]
        source_b = b["mean_scores_by_source"][source]
        for dimension in DIMENSIONS:
            metric = summary["per_source_dimension_agreement"][source][dimension]
            rate = metric["agreement_rate"]
            kappa = metric["quadratic_weighted_kappa"]
            lines.append(f"| {source} | {dimension} | {source_a[dimension]:.3f} | "
                         f"{source_b[dimension]:.3f} | {metric['agreements']}/22 "
                         f"({rate:.1%}) | {kappa:.3f} |")
    lines.extend(["", "## Model chọn báo cáo thắng", "",
                  f"- Model A: {a['winner_counts']}",
                  f"- Model B: {b['winner_counts']}",
                  f"- Đồng thuận winner: {summary['between_model_agreement']['winner']['agreements']}/22; "
                  f"Cohen’s κ = {summary['between_model_agreement']['winner']['cohen_kappa']:.3f}.",
                  "", "Các score lỗi không được tổng hợp vào đây. Score chi tiết nằm riêng trong",
                  "`model_a/scores/` và `model_b/scores/`. Rationale bất đồng nằm trong",
                  "`disagreements.csv`.", ""])
    (output / "assessment_summary.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    summary, disagreements = compare()
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.write:
        write_summary(summary, disagreements)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
