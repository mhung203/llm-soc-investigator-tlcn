"""Prepare a blinded Grounded-raw versus Analyst-final review package offline."""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from investigation.evaluation.run_ai_reassessment import canonical_hash, write_json


RUN = ROOT / "system_runs/investigations-01"
PACKAGE = ROOT / "investigation/evaluation/hitl_effect_2026-12"
MODELS = {
    "model_a": {"provider": "openai", "model": "gpt-6-luna"},
    "model_b": {"provider": "deepseek", "model": "deepseek-flash"},
}
SEED = 20261224


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def contains_ground_truth(value: Any) -> bool:
    if isinstance(value, dict):
        prohibited = {"ground_truth", "ground_truth_label", "reference_label",
                      "reviewer_label", "adjudicated_label"}
        return any(str(key).lower() in prohibited or contains_ground_truth(item)
                   for key, item in value.items())
    if isinstance(value, list):
        return any(contains_ground_truth(item) for item in value)
    return False


def build_package(*, write: bool) -> dict[str, Any]:
    cases = sorted(path for path in RUN.glob("case-*") if path.is_dir())
    if len(cases) != 22:
        raise ValueError(f"Expected 22 current cases; found {len(cases)}")
    rng = random.Random(SEED)
    packets, key = [], []
    for index, case_dir in enumerate(cases, 1):
        case_id = case_dir.name
        context = read_json(case_dir / "context.json")
        grounded_record = read_json(case_dir / "llm_grounded/report.json")
        final_record = read_json(case_dir / "final/report.json")
        if grounded_record.get("status") != "awaiting_analyst_review":
            raise ValueError(f"Grounded-raw report is not in the expected state: {case_id}")
        if final_record.get("status") != "analyst_finalized":
            raise ValueError(f"Analyst-final report is not finalized: {case_id}")
        context_hash = grounded_record.get("context_sha256")
        if not context_hash or context_hash != final_record.get("context_sha256"):
            raise ValueError(f"Grounded-raw and Analyst-final context differ: {case_id}")
        if contains_ground_truth(context):
            raise ValueError(f"Ground Truth field found in model context: {case_id}")
        grounded_raw = grounded_record.get("llm", {}).get("result")
        analyst_final = final_record.get("result")
        if not isinstance(grounded_raw, dict) or not isinstance(analyst_final, dict):
            raise ValueError(f"Missing report result: {case_id}")

        item_id = f"HITL-PAIR-{index:04d}"
        if rng.getrandbits(1):
            candidate_a, candidate_b = grounded_raw, analyst_final
            mapping = {"candidate_a_source": "grounded_raw",
                       "candidate_b_source": "analyst_final"}
        else:
            candidate_a, candidate_b = analyst_final, grounded_raw
            mapping = {"candidate_a_source": "analyst_final",
                       "candidate_b_source": "grounded_raw"}
        packet = {"item_id": item_id, "task": "report_pair_quality",
                  "context": context, "candidate_a": candidate_a,
                  "candidate_b": candidate_b}
        packets.append(packet)
        key.append({"item_id": item_id, "case_id": case_id, **mapping})

    digest = canonical_hash(packets)
    result = {"evaluation_id": "hitl_effect_2026-12", "run_id": "investigations-01",
              "items": len(packets), "input_sha256": digest,
              "models": MODELS, "write": write}
    if not write:
        return result
    if PACKAGE.exists() and any(path.name != "README.md" for path in PACKAGE.iterdir()):
        raise FileExistsError(f"Refusing to overwrite nonempty package: {PACKAGE}")
    PACKAGE.mkdir(parents=True, exist_ok=True)
    for packet in packets:
        write_json(PACKAGE / "inputs" / "report_pair_quality" / f"{packet['item_id']}.json", packet)
    write_json(PACKAGE / "coordinator_key.json", {
        "warning": "Do not send this mapping to either evaluator.", "records": key})
    manifest = {
        "schema_version": "1.0", "evaluation_id": "hitl_effect_2026-12",
        "run_id": "investigations-01", "evaluator_type": "two_independent_ai_models",
        "comparison": "GROUNDED_RAW_vs_Analyst-final", "models": MODELS,
        "items_per_model": len(packets), "total_model_evaluations": 2 * len(packets),
        "input_sha256": digest, "old_review_scores_in_inputs": False,
        "ground_truth_in_model_inputs": False, "blind_candidate_order": True,
        "automatic_retry": True,
        "limitations": [
            "Scores compare saved pre-review and Analyst-final reports; they do not establish causal HITL improvement.",
            "Evaluator agreement is not evidence of correctness.",
            "SOC Analyst remains the final decision maker.",
        ],
    }
    write_json(PACKAGE / "manifest.json", manifest)
    for name, info in MODELS.items():
        write_json(PACKAGE / name / "run_manifest.json", {
            "evaluator_type": "AI", "provider": info["provider"],
            "requested_model": info["model"], "status": "prepared_not_run",
            "items_expected": len(packets), "items_completed": 0,
            "items_failed": 0, "automatic_retry": True, "api_called": False,
            "requests": [],
        })
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write blinded packets and manifests")
    args = parser.parse_args()
    print(json.dumps(build_package(write=args.write), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
