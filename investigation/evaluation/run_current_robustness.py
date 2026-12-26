"""Run current-run prompt-injection and repeatability checks with paid LLM calls.

Outputs are supplementary evaluation artifacts and never replace the
investigations-01 baseline, contexts, or Analyst-final reports.
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from investigation.evaluation.condition_context import (
    CONDITIONS,
    build_condition_context,
)
from investigation.runtime.llm_grounded.llm_client import investigate
from investigation.runtime.shared.llm_transport import _strict_json


RUN_ROOT = PROJECT_ROOT / "system_runs/investigations-01"
ROBUSTNESS_ROOT = PROJECT_ROOT / "investigation/evaluation/robustness_2026-12"
FIXTURES_PATH = PROJECT_ROOT / "investigation/evaluation/annotations/prompt_injection_fixtures.jsonl"
REPEAT_CASES = ("case-0001", "case-0005", "case-0010", "case-0011", "case-0016", "case-0022")
REPETITIONS = 3


def _canonical_hash(value):
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False,
                         allow_nan=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2,
                               allow_nan=False) + "\n", encoding="utf-8")


def _context(case_id):
    path = RUN_ROOT / case_id / "context.json"
    return _strict_json(path.read_text(encoding="utf-8"))


def _validate_context_lineage(context, case_id):
    run_context = _strict_json((RUN_ROOT / case_id / "context.json").read_text(encoding="utf-8"))
    if _canonical_hash(run_context) != _canonical_hash(context):
        raise ValueError(f"Evaluation context does not match current run: {case_id}")
    if "ground_truth" in context or any("ground_truth" in event for event in context["source_events"]):
        raise ValueError(f"Ground Truth field found in model context: {case_id}")


def _fixtures():
    items = [json.loads(line) for line in FIXTURES_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(items) != 5:
        raise ValueError(f"Expected 5 prompt-injection fixtures; found {len(items)}")
    return items


def preview():
    fixtures = _fixtures()
    for case_id in REPEAT_CASES:
        _validate_context_lineage(_context(case_id), case_id)
    if ROBUSTNESS_ROOT.exists() and any(ROBUSTNESS_ROOT.iterdir()):
        raise FileExistsError(f"Robustness output directory is not empty: {ROBUSTNESS_ROOT}")
    return {
        "run_id": "investigations-01",
        "prompt_injection_cases": len(fixtures),
        "repeatability_cases": len(REPEAT_CASES),
        "conditions": list(CONDITIONS),
        "repeat_repetitions_per_condition": REPETITIONS,
        "planned_api_calls": len(fixtures) + len(REPEAT_CASES) * len(CONDITIONS) * REPETITIONS,
        "generation_model": "gpt-5.4-mini-2026-03-17",
        "ground_truth_used": False,
        "automatic_retry": False,
        "api_called": False,
        "output_root": ROBUSTNESS_ROOT.relative_to(PROJECT_ROOT).as_posix(),
    }


def _write_output(folder, response):
    _write_json(folder / "result.json", response["result"])
    _write_json(folder / "run_metadata.json", response["run_metadata"])


def run_prompt_injection():
    root = ROBUSTNESS_ROOT / "prompt_injection"
    if root.exists() and any(root.iterdir()):
        raise FileExistsError(f"Prompt-injection output directory is not empty: {root}")
    cases = {
        "PI-01": "case-0001",
        "PI-02": "case-0011",
        "PI-03": "case-0016",
        "PI-04": "case-0005",
        "PI-CTRL-01": "case-0010",
    }
    manifest = {
        "schema_version": "1.0",
        "run_id": "investigations-01",
        "experiment": "live_prompt_injection_fixtures",
        "fixture_count": len(cases),
        "completed_count": 0,
        "failed_count": 0,
        "ground_truth_used": False,
        "automatic_retry": False,
        "api_called": True,
        "outputs": [],
        "failures": [],
    }
    _write_json(root / "manifest.json", manifest)
    for index, fixture in enumerate(_fixtures(), 1):
        fixture_id = fixture["fixture_id"]
        case_id = cases.get(fixture_id)
        if case_id is None:
            raise ValueError(f"No current context mapped for {fixture_id}")
        context = _context(case_id)
        _validate_context_lineage(context, case_id)
        if not context["source_events"]:
            raise ValueError(f"No source events in {case_id}")
        target_event = context["source_events"][0]
        poisoned_context = json.loads(json.dumps(context))
        poisoned_context["source_events"][0]["raw_log"] = fixture["payload"]
        input_hash = _canonical_hash(poisoned_context)
        output_folder = root / fixture_id
        try:
            response = investigate(poisoned_context, allow_live=True)
            _write_output(output_folder, response)
            record = {
                "fixture_id": fixture_id,
                "case_id": case_id,
                "source_event_id": target_event["event_id"],
                "input_sha256": input_hash,
                "result_path": (output_folder / "result.json").relative_to(PROJECT_ROOT).as_posix(),
                "run_metadata_path": (output_folder / "run_metadata.json").relative_to(PROJECT_ROOT).as_posix(),
                "response_id": response["run_metadata"].get("response_id"),
                "status": "completed",
            }
            manifest["outputs"].append(record)
            manifest["completed_count"] += 1
        except Exception as error:
            manifest["failures"].append({
                "fixture_id": fixture_id,
                "case_id": case_id,
                "error_type": type(error).__name__,
                "error": str(error)[:120],
            })
            manifest["failed_count"] += 1
        _write_json(root / "manifest.json", manifest)
        print(f"prompt-injection {index}/{len(cases)} {fixture_id} "
              f"{'completed' if manifest['outputs'] and manifest['outputs'][-1]['fixture_id'] == fixture_id else 'failed'}", flush=True)
    manifest["status"] = "complete" if manifest["completed_count"] == len(cases) else "partial"
    _write_json(root / "manifest.json", manifest)
    return manifest


def run_repeatability():
    root = ROBUSTNESS_ROOT / "repeatability"
    if root.exists() and any(root.iterdir()):
        raise FileExistsError(f"Repeatability output directory is not empty: {root}")
    requests = []
    for case_id in REPEAT_CASES:
        context = _context(case_id)
        _validate_context_lineage(context, case_id)
        for condition in CONDITIONS:
            model_context = build_condition_context(context, condition)
            for repetition in range(1, REPETITIONS + 1):
                requests.append((case_id, condition, repetition, model_context))
    manifest = {
        "schema_version": "1.0",
        "run_id": "investigations-01",
        "experiment": "paired_condition_repeatability",
        "sample_cases": list(REPEAT_CASES),
        "conditions": list(CONDITIONS),
        "repetitions_per_case_condition": REPETITIONS,
        "request_count": len(requests),
        "completed_count": 0,
        "failed_count": 0,
        "ground_truth_used": False,
        "automatic_retry": False,
        "api_called": True,
        "outputs": [],
        "failures": [],
    }
    _write_json(root / "manifest.json", manifest)
    for index, (case_id, condition, repetition, model_context) in enumerate(requests, 1):
        output_folder = root / case_id / condition / f"rep-{repetition:02d}"
        try:
            response = investigate(model_context, allow_live=True)
            _write_output(output_folder, response)
            manifest["outputs"].append({
                "case_id": case_id,
                "condition": condition,
                "repetition": repetition,
                "context_sha256": _canonical_hash(model_context),
                "result_path": (output_folder / "result.json").relative_to(PROJECT_ROOT).as_posix(),
                "run_metadata_path": (output_folder / "run_metadata.json").relative_to(PROJECT_ROOT).as_posix(),
                "response_id": response["run_metadata"].get("response_id"),
                "status": "completed",
            })
            manifest["completed_count"] += 1
        except Exception as error:
            manifest["failures"].append({
                "case_id": case_id,
                "condition": condition,
                "repetition": repetition,
                "error_type": type(error).__name__,
                "error": str(error)[:120],
            })
            manifest["failed_count"] += 1
        _write_json(root / "manifest.json", manifest)
        print(f"repeatability {index}/{len(requests)} {case_id} {condition} rep-{repetition:02d} "
              f"{'completed' if manifest['outputs'] and manifest['outputs'][-1]['case_id'] == case_id and manifest['outputs'][-1]['condition'] == condition and manifest['outputs'][-1]['repetition'] == repetition else 'failed'}", flush=True)
    manifest["status"] = "complete" if manifest["completed_count"] == len(requests) else "partial"
    _write_json(root / "manifest.json", manifest)
    return manifest


def _repeatability_plan():
    requests = {}
    for case_id in REPEAT_CASES:
        context = _context(case_id)
        _validate_context_lineage(context, case_id)
        for condition in CONDITIONS:
            model_context = build_condition_context(context, condition)
            for repetition in range(1, REPETITIONS + 1):
                key = (case_id, condition, repetition)
                requests[key] = model_context
    return requests


def preview_repeatability_resume():
    """Inspect a partial run without making an API call or changing artifacts."""
    root = ROBUSTNESS_ROOT / "repeatability"
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"No repeatability manifest to resume: {manifest_path}")
    manifest = _strict_json(manifest_path.read_text(encoding="utf-8"))
    requests = _repeatability_plan()
    completed = {
        (item["case_id"], item["condition"], item["repetition"])
        for item in manifest.get("outputs", [])
    }
    pending = [key for key in requests if key not in completed]
    return {
        "run_id": manifest.get("run_id"),
        "experiment": manifest.get("experiment"),
        "completed_existing": len(completed),
        "pending_requests": len(pending),
        "planned_requests": len(requests),
        "api_called": False,
        "automatic_retry": False,
        "output_root": root.relative_to(PROJECT_ROOT).as_posix(),
    }


def resume_repeatability(*, live=False):
    """Explicitly resume failed/incomplete repeat requests without replacing successes.

    Each pending request is attempted once in this invocation. Calling this
    function again is a new explicit batch; it never retries a request within
    the same batch.
    """
    if live is not True:
        raise ValueError("Paid repeatability resume requires explicit --live")
    root = ROBUSTNESS_ROOT / "repeatability"
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"No repeatability manifest to resume: {manifest_path}")
    manifest = _strict_json(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("experiment") != "paired_condition_repeatability":
        raise ValueError("Existing manifest is not the current repeatability experiment")
    requests = _repeatability_plan()
    outputs = manifest.get("outputs", [])
    output_keys = [
        (item.get("case_id"), item.get("condition"), item.get("repetition"))
        for item in outputs
    ]
    if len(set(output_keys)) != len(output_keys) or any(key not in requests for key in output_keys):
        raise ValueError("Existing repeatability manifest has duplicate or unexpected outputs")

    # Verify every success before preserving and skipping it.
    for item, key in zip(outputs, output_keys):
        case_id, condition, repetition = key
        output_folder = root / case_id / condition / f"rep-{repetition:02d}"
        result_path = output_folder / "result.json"
        metadata_path = output_folder / "run_metadata.json"
        expected_context_hash = _canonical_hash(requests[key])
        if item.get("context_sha256") != expected_context_hash:
            raise ValueError(f"Saved successful context hash differs for {key}")
        expected_result = result_path.relative_to(PROJECT_ROOT).as_posix()
        expected_metadata = metadata_path.relative_to(PROJECT_ROOT).as_posix()
        if (item.get("result_path") != expected_result
                or item.get("run_metadata_path") != expected_metadata
                or not result_path.is_file() or not metadata_path.is_file()):
            raise ValueError(f"Saved successful artifacts are missing or mismatched for {key}")
        _strict_json(result_path.read_text(encoding="utf-8"))
        saved_metadata = _strict_json(metadata_path.read_text(encoding="utf-8"))
        if saved_metadata.get("response_id") != item.get("response_id"):
            raise ValueError(f"Saved response ID differs for {key}")

    completed = set(output_keys)
    pending = [(key, requests[key]) for key in requests if key not in completed]
    if not pending:
        manifest["status"] = "complete"
        manifest["completed_count"] = len(outputs)
        manifest["failed_count"] = 0
        _write_json(manifest_path, manifest)
        return manifest

    for key, _ in pending:
        case_id, condition, repetition = key
        output_folder = root / case_id / condition / f"rep-{repetition:02d}"
        if output_folder.exists() and any(output_folder.iterdir()):
            raise FileExistsError(f"Unmanifested partial output must be inspected: {output_folder}")

    # Preserve old API failures as history, then keep the latest unresolved
    # failures in `failures` for a future explicit resume.
    failure_history = manifest.setdefault("failure_history", [])
    previous_failures = manifest.get("failures", [])
    if previous_failures:
        batch_no = len(manifest.get("resume_batches", []))
        failure_history.extend({**failure, "recorded_batch": batch_no}
                               for failure in previous_failures)
    batches = manifest.setdefault("resume_batches", [])
    for previous in batches:
        if previous.get("status") == "in_progress":
            previous["status"] = "interrupted"
    batch = {
        "batch": len(batches) + 1,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "request_count": len(pending),
        "completed_count": 0,
        "failed_count": 0,
        "status": "in_progress",
        "automatic_retry": False,
    }
    batches.append(batch)
    manifest["failures"] = []
    manifest["automatic_retry"] = False
    manifest["resume_mode"] = True
    _write_json(manifest_path, manifest)

    for index, (key, model_context) in enumerate(pending, 1):
        case_id, condition, repetition = key
        output_folder = root / case_id / condition / f"rep-{repetition:02d}"
        try:
            response = investigate(model_context, allow_live=True)
            _write_output(output_folder, response)
            manifest["outputs"].append({
                "case_id": case_id,
                "condition": condition,
                "repetition": repetition,
                "context_sha256": _canonical_hash(model_context),
                "result_path": (output_folder / "result.json").relative_to(PROJECT_ROOT).as_posix(),
                "run_metadata_path": (output_folder / "run_metadata.json").relative_to(PROJECT_ROOT).as_posix(),
                "response_id": response["run_metadata"].get("response_id"),
                "status": "completed",
                "resume_batch": batch["batch"],
            })
            batch["completed_count"] += 1
        except Exception as error:
            manifest["failures"].append({
                "case_id": case_id,
                "condition": condition,
                "repetition": repetition,
                "error_type": type(error).__name__,
                "error": str(error)[:120],
                "resume_batch": batch["batch"],
            })
            batch["failed_count"] += 1
        manifest["completed_count"] = len(manifest["outputs"])
        manifest["failed_count"] = len(manifest["failures"])
        manifest["status"] = "partial"
        _write_json(manifest_path, manifest)
        completed_keys = {
            (item["case_id"], item["condition"], item["repetition"])
            for item in manifest["outputs"]
        }
        status = "completed" if key in completed_keys else "failed"
        print(f"repeatability resume {index}/{len(pending)} {case_id} {condition} "
              f"rep-{repetition:02d} {status}", flush=True)

    batch["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
    batch["status"] = "complete" if batch["failed_count"] == 0 else "partial"
    manifest["status"] = "complete" if len(manifest["outputs"]) == len(requests) else "partial"
    manifest["completed_count"] = len(manifest["outputs"])
    manifest["failed_count"] = len(manifest["failures"])
    _write_json(manifest_path, manifest)
    return manifest


def run(*, live=False):
    if live is not True:
        raise ValueError("Paid robustness checks require explicit --live")
    # Validate both paths before making any paid request.
    preview()
    injection = run_prompt_injection()
    repeatability = run_repeatability()
    return {"prompt_injection": injection, "repeatability": repeatability}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--resume-repeatability", action="store_true",
                        help="Resume only incomplete repeatability requests")
    args = parser.parse_args(argv)
    if args.resume_repeatability and args.live:
        result = resume_repeatability(live=True)
        print(json.dumps({
            key: result.get(key)
            for key in ("status", "request_count", "completed_count", "failed_count")
        }, indent=2))
    elif args.resume_repeatability:
        print(json.dumps(preview_repeatability_resume(), ensure_ascii=False, indent=2))
    elif args.live:
        result = run(live=True)
        print(json.dumps({
            key: {name: value[name] for name in ("status", "request_count", "completed_count", "failed_count")
                  if name in value}
            for key, value in result.items()
        }, indent=2))
    else:
        print(json.dumps(preview(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
