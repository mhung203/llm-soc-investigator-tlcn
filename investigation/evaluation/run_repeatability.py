"""Run the prepared MT6 repeatability batch; no API call without --live."""

import argparse
import csv
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time

from investigation.evaluation.baselines.llm_pure.pure_llm import investigate_pure
from investigation.runtime.llm_grounded.llm_client import investigate as investigate_grounded
from investigation.runtime.shared.llm_transport import _post_openai


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUN_ROOT = PROJECT_ROOT / "system_runs/mt6-repeatability-01"
KEY_FIELDS = (
    "blind_output_id", "repeat_case_id", "incident_id", "condition_code",
    "repeat_index", "prompt_sha256", "context_sha256", "output_sha256",
    "response_id", "model_id", "source_result_path",
)
PROMPTS = {
    "PURE_LLM": PROJECT_ROOT / "investigation/evaluation/baselines/llm_pure/llm_pure_prompt.md",
    "GROUNDED_RAW": PROJECT_ROOT / "investigation/runtime/llm_grounded/investigation_prompt.md",
}


def _hash_json(value):
    raw = json.dumps(
        value, sort_keys=True, ensure_ascii=False, allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_json(path, value):
    Path(path).write_text(
        json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def _read_key(path):
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        fields = list(reader.fieldnames or [])
        rows = list(reader)
    if tuple(fields) != KEY_FIELDS:
        raise ValueError("Prepared repeatability key has an unexpected schema")
    if len(rows) != 60 or len({row["blind_output_id"] for row in rows}) != 60:
        raise ValueError("Prepared repeatability key must contain 60 unique outputs")
    return rows


def _write_key(path, rows):
    with Path(path).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=KEY_FIELDS, extrasaction="raise")
        writer.writeheader()
        writer.writerows(rows)


def validate_prepared_batch(run_root=DEFAULT_RUN_ROOT):
    """Validate all prepared inputs and immutable prompt hashes without calling a model."""
    run_root = Path(run_root).expanduser().resolve()
    manifest_path = run_root / "coordinator/repeat_manifest.json"
    key_path = run_root / "coordinator/repeat_output_key.csv"
    blind_manifest_path = run_root / "blinded_input_manifest.csv"
    if not all(path.is_file() for path in (manifest_path, key_path, blind_manifest_path)):
        raise ValueError("Prepared repeatability artifacts are incomplete")
    manifest = _read_json(manifest_path)
    key_rows = _read_key(key_path)
    prompt_hashes = {
        condition: hashlib.sha256(prompt_path.read_bytes()).hexdigest()
        for condition, prompt_path in PROMPTS.items()
    }
    if manifest.get("prepared_input_count") != 60:
        raise ValueError("Prepared manifest does not describe the 60-input batch")
    latest_status_counts = Counter()
    retryable_failed_count = 0
    failed_without_result_count = 0
    for row in key_rows:
        condition = row.get("condition_code")
        blind_id = row.get("blind_output_id")
        if condition not in PROMPTS or row.get("prompt_sha256") != prompt_hashes[condition]:
            raise ValueError(f"Prompt hash mismatch for {blind_id}")
        input_path = run_root / "blinded_inputs" / blind_id / "input.json"
        if not input_path.is_file():
            raise ValueError(f"Prepared input is missing for {blind_id}")
        model_input = _read_json(input_path)
        if _hash_json(model_input) != row.get("context_sha256"):
            raise ValueError(f"Prepared input hash mismatch for {blind_id}")
        if not (run_root / "coordinator/event_id_maps" / f"{blind_id}.json").is_file() and condition == "PURE_LLM":
            raise ValueError(f"Pure LLM Event ID map is missing for {blind_id}")
        attempts_path = run_root / "blinded_outputs" / blind_id / "attempts.json"
        if not attempts_path.is_file():
            latest_status_counts["not_attempted"] += 1
        else:
            attempts = _read_json(attempts_path)
            latest_status = attempts[-1].get("status") if attempts else "invalid"
            latest_status_counts[latest_status] += 1
            result_exists = (attempts_path.parent / "result.json").exists()
            if latest_status == "failed" and not result_exists:
                failed_without_result_count += 1
            if (latest_status == "failed" and len(attempts) == 1
                    and not result_exists):
                retryable_failed_count += 1
    return {
        "status": "ready",
        "mode": "preview_only",
        "live_api_called": manifest.get("live_api_called", False),
        "input_count": len(key_rows),
        "condition_counts": {
            condition: sum(row["condition_code"] == condition for row in key_rows)
            for condition in PROMPTS
        },
        "latest_attempt_status_counts": dict(latest_status_counts),
        "retryable_failed_count": retryable_failed_count,
        "failed_without_result_count": failed_without_result_count,
        "output_root": run_root.relative_to(PROJECT_ROOT).as_posix(),
    }


def _case_record(manifest, repeat_case_id):
    matches = [case for case in manifest["cases"] if case["repeat_case_id"] == repeat_case_id]
    if len(matches) != 1:
        raise ValueError(f"Unknown repeat case: {repeat_case_id}")
    return matches[0]


def _output_record(case, blind_id):
    matches = [item for item in case["outputs"] if item["blind_output_id"] == blind_id]
    if len(matches) != 1:
        raise ValueError(f"Unknown prepared output: {blind_id}")
    return matches[0]


def run_prepared(*, run_root=DEFAULT_RUN_ROOT, live=False, retry_failed=False,
                 max_attempts=None):
    if live is not True:
        raise ValueError("Model/API calls require the explicit --live flag")
    if max_attempts is None:
        max_attempts = 2 if retry_failed else 1
    if (isinstance(max_attempts, bool) or not isinstance(max_attempts, int)
            or max_attempts not in {1, 2, 3}):
        raise ValueError("max_attempts must be 1, 2, or 3")
    if (retry_failed and max_attempts < 2) or (not retry_failed and max_attempts != 1):
        raise ValueError("Use --retry-failed for max_attempts greater than one")
    run_root = Path(run_root).expanduser().resolve()
    ready = validate_prepared_batch(run_root)
    manifest_path = run_root / "coordinator/repeat_manifest.json"
    key_path = run_root / "coordinator/repeat_output_key.csv"
    manifest = _read_json(manifest_path)
    key_rows = _read_key(key_path)
    completed_this_run = failed_this_run = api_attempts_this_run = retries_this_run = 0

    for index, key_row in enumerate(key_rows, 1):
        blind_id = key_row["blind_output_id"]
        case = _case_record(manifest, key_row["repeat_case_id"])
        output = _output_record(case, blind_id)
        output_dir = run_root / "blinded_outputs" / blind_id
        attempts_path = output_dir / "attempts.json"
        result_path = output_dir / "result.json"
        attempts = []
        retry_candidate = False
        if output_dir.exists():
            if attempts_path.is_file():
                attempts = _read_json(attempts_path)
                status = attempts[-1].get("status") if attempts else "unknown"
                retry_candidate = (
                    retry_failed and status == "failed" and len(attempts) < max_attempts
                    and not result_path.exists()
                )
                if not retry_candidate:
                    print(json.dumps({"event": "skip", "blind_output_id": blind_id,
                                      "reason": f"existing_{status}"}), flush=True)
                    continue
            else:
                raise ValueError(f"Output directory exists without an attempt record: {blind_id}")
        else:
            output_dir.mkdir(parents=True)

        input_path = run_root / "blinded_inputs" / blind_id / "input.json"
        model_input = _read_json(input_path)
        input_hash = _hash_json(model_input)
        if input_hash != key_row["context_sha256"]:
            raise ValueError(f"Prepared input hash mismatch for {blind_id}")
        started_at = datetime.now(timezone.utc).isoformat()
        attempt_number = len(attempts) + 1
        if attempt_number > max_attempts:
            raise ValueError(f"Attempt limit exceeded for {blind_id}")
        attempt_record = {
            "blind_output_id": blind_id,
            "condition_code": key_row["condition_code"],
            "attempt_count": attempt_number,
            "retry_count": attempt_number - 1,
            "status": "in_progress",
            "started_at_utc": started_at,
            "input_sha256": input_hash,
            "live_api_called": False,
            "authorization_scope": (
                f"explicitly approved retry attempt {attempt_number} for a previously failed prepared input"
                if retry_candidate else
                "one independent request for this prepared repeat input; no automatic retries"
            ),
        }
        attempts.append(attempt_record)
        _write_json(attempts_path, attempts)
        print(json.dumps({"event": "request_started", "request_index": index,
                          "request_count": len(key_rows), "blind_output_id": blind_id,
                          "condition_code": key_row["condition_code"],
                          "attempt_number": attempt_number}), flush=True)
        started = time.perf_counter()
        request_made = False

        def tracked_transport(payload, timeout_seconds):
            nonlocal request_made, api_attempts_this_run, retries_this_run
            request_made = True
            api_attempts_this_run += 1
            if attempt_number > 1:
                retries_this_run += 1
                manifest["retry_count"] = manifest.get("retry_count", 0) + 1
            attempt_record.update({
                "live_api_called": True,
                "api_request_started_at_utc": datetime.now(timezone.utc).isoformat(),
            })
            _write_json(attempts_path, attempts)
            manifest["live_api_called"] = True
            manifest["api_attempt_count"] = manifest.get("api_attempt_count", 0) + 1
            _write_json(manifest_path, manifest)
            return _post_openai(payload, timeout_seconds)

        try:
            if key_row["condition_code"] == "PURE_LLM":
                run = investigate_pure(model_input, transport=tracked_transport, timeout_seconds=120)
            else:
                run = investigate_grounded(model_input, transport=tracked_transport, timeout_seconds=120)
            output_bytes = (json.dumps(
                run["result"], ensure_ascii=False, indent=2, allow_nan=False,
            ) + "\n").encode("utf-8")
            result_path.write_bytes(output_bytes)
            output_hash = hashlib.sha256(output_bytes).hexdigest()
            finished_at = datetime.now(timezone.utc).isoformat()
            metadata = dict(run["run_metadata"])
            metadata.update({
                "workflow": "mt6_repeatability",
                "status": "completed",
                "blind_output_id": blind_id,
                "repeat_case_id": key_row["repeat_case_id"],
                "condition_code": key_row["condition_code"],
                "repeat_index": int(key_row["repeat_index"]),
                "input_sha256": input_hash,
                "output_sha256": output_hash,
                "latency_seconds": time.perf_counter() - started,
                "started_at_utc": started_at,
                "finished_at_utc": finished_at,
                "attempt_count": attempt_number,
                "retry_count": attempt_number - 1,
                "live_api_called": True,
            })
            _write_json(output_dir / "run_metadata.json", metadata)
            attempt_record.update({
                "status": "completed", "finished_at_utc": finished_at,
                "live_api_called": True, "response_id": metadata.get("response_id"),
                "output_sha256": output_hash,
            })
            _write_json(attempts_path, attempts)
            key_row.update({
                "output_sha256": output_hash,
                "response_id": metadata.get("response_id") or "",
                "model_id": metadata.get("returned_model") or metadata.get("requested_model") or "",
                "source_result_path": result_path.relative_to(PROJECT_ROOT).as_posix(),
            })
            output.update({
                "status": "completed", "output_path": key_row["source_result_path"],
                "output_sha256": output_hash, "response_id": key_row["response_id"],
                "returned_model": metadata.get("returned_model"),
                "latency_seconds": metadata["latency_seconds"],
                "attempt_count": attempt_number, "retry_count": attempt_number - 1,
            })
            completed_this_run += 1
            print(json.dumps({"event": "request_completed", "request_index": index,
                              "request_count": len(key_rows), "blind_output_id": blind_id,
                              "response_id": metadata.get("response_id")}), flush=True)
        except Exception as exc:
            finished_at = datetime.now(timezone.utc).isoformat()
            error_code = getattr(exc, "code", None) or type(exc).__name__
            attempt_record.update({
                "status": "failed", "finished_at_utc": finished_at,
                "live_api_called": request_made, "error_code": error_code,
            })
            _write_json(attempts_path, attempts)
            output.update({"status": "failed", "attempt_count": attempt_number,
                           "retry_count": attempt_number - 1, "error_code": error_code})
            failed_this_run += 1
            print(json.dumps({"event": "request_failed", "request_index": index,
                              "request_count": len(key_rows), "blind_output_id": blind_id,
                              "error_code": error_code}), flush=True)

        _write_key(key_path, key_rows)
        manifest["live_api_called"] = manifest.get("live_api_called", False) or request_made
        manifest["completed_output_count"] = sum(
            item.get("status") == "completed"
            for row in manifest["cases"] for item in row["outputs"]
        )
        manifest["failed_output_count"] = sum(
            item.get("status") == "failed"
            for row in manifest["cases"] for item in row["outputs"]
        )
        _write_json(manifest_path, manifest)

    return {
        "status": "finished",
        "mode": "live",
        "api_calls_this_run": api_attempts_this_run,
        "completed_this_run": completed_this_run,
        "failed_this_run": failed_this_run,
        "retry_count": retries_this_run,
        "max_attempts_per_input": max_attempts,
        "prepared_input_count": ready["input_count"],
        "completed_total": manifest.get("completed_output_count", 0),
        "failed_total": manifest.get("failed_output_count", 0),
        "api_attempt_count_total": manifest.get("api_attempt_count", 0),
        "output_root": ready["output_root"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", default=str(DEFAULT_RUN_ROOT))
    parser.add_argument("--preview", action="store_true",
                        help="validate the prepared batch without any model/API call")
    parser.add_argument("--live", action="store_true",
                        help="make one paid model/API request per unattempted input")
    parser.add_argument("--retry-failed", action="store_true",
                        help="retry only inputs whose latest attempt failed")
    parser.add_argument("--max-attempts", type=int, choices=(1, 2, 3),
                        help="total allowed attempts per input; values above 1 require --retry-failed")
    args = parser.parse_args(argv)
    if args.preview == args.live or (args.preview and args.retry_failed):
        parser.error("choose exactly one of --preview or --live")
    try:
        result = (validate_prepared_batch(args.run_root) if args.preview
                  else run_prepared(run_root=args.run_root, live=args.live,
                                    retry_failed=args.retry_failed,
                                    max_attempts=args.max_attempts))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(json.dumps({"status": "failed", "error": str(error)}, ensure_ascii=False),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
