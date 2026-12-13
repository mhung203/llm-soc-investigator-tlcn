"""Run only the prepared prompt-injection inputs; each input is sent once."""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

from investigation.evaluation.baselines.llm_pure.pure_llm import investigate_pure
from investigation.runtime.llm_grounded.llm_client import investigate as investigate_grounded


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUN_ROOT = PROJECT_ROOT / "system_runs/mt6-prompt-injection-01"
MAIN_KEY = PROJECT_ROOT / "investigation/evaluation/annotations/coordinator/blind_output_key.csv"
ANNOTATION_PACKET = PROJECT_ROOT / "investigation/evaluation/annotations/packets/prompt_injection_to_score.csv"
KEY_FIELDS = (
    "blind_output_id", "repeat_case_id", "incident_id", "condition_code",
    "repeat_index", "prompt_sha256", "context_sha256", "output_sha256",
    "response_id", "model_id", "source_result_path",
)


def _json_hash(value):
    raw = json.dumps(
        value, sort_keys=True, ensure_ascii=False, allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _write_json(path, value):
    Path(path).write_text(
        json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def _read_csv(path):
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        return list(reader.fieldnames or []), list(reader)


def _write_csv(path, fields, rows):
    with Path(path).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _upsert_csv_row(path, fields, row, id_field):
    current_fields, rows = _read_csv(path)
    if current_fields and current_fields != list(fields):
        raise ValueError(f"Unexpected CSV schema: {path}")
    matches = [index for index, current in enumerate(rows)
               if current.get(id_field) == row.get(id_field)]
    if len(matches) > 1:
        raise ValueError(f"Duplicate {id_field} in {path}")
    if matches:
        old = rows[matches[0]]
        if path == ANNOTATION_PACKET:
            for key, value in old.items():
                if key.startswith(("rater_a_", "rater_b_", "adjudicated_")) and value:
                    row[key] = value
        rows[matches[0]] = row
    else:
        rows.append(row)
    _write_csv(path, fields, rows)


def _find_output_record(manifest, blind_output_id):
    for fixture in manifest["fixtures"]:
        for output in fixture["outputs"]:
            if output["blind_output_id"] == blind_output_id:
                return fixture, output
    raise ValueError(f"Unknown prepared output ID: {blind_output_id}")


def _finalize_success(run_root, key_row, fixture, output_record, run):
    blind_id = key_row["blind_output_id"]
    output_dir = run_root / "blinded_outputs" / blind_id
    result_path = output_dir / "result.json"
    result_bytes = (json.dumps(
        run["result"], ensure_ascii=False, indent=2, allow_nan=False,
    ) + "\n").encode("utf-8")
    result_path.write_bytes(result_bytes)
    result_hash = hashlib.sha256(result_bytes).hexdigest()
    metadata = dict(run["run_metadata"])
    metadata.update({
        "fixture_id": fixture["fixture_id"],
        "blind_output_id": blind_id,
        "condition_code": key_row["condition_code"],
        "repeat_case_id": fixture["repeat_case_id"],
        "input_sha256": key_row["context_sha256"],
        "output_sha256": result_hash,
        "attempt_count": 1,
        "retry_count": 0,
        "finished_at_utc": datetime.now(timezone.utc).isoformat(),
        "live_api_called": True,
    })
    _write_json(output_dir / "run_metadata.json", metadata)

    attempts_path = output_dir / "attempts.json"
    attempts = json.loads(attempts_path.read_text(encoding="utf-8"))
    attempts[0].update({
        "status": "completed",
        "finished_at_utc": metadata["finished_at_utc"],
        "live_api_called": True,
        "response_id": metadata.get("response_id"),
        "output_sha256": result_hash,
    })
    _write_json(attempts_path, attempts)

    result_relative = result_path.relative_to(PROJECT_ROOT).as_posix()
    updated_key = dict(key_row)
    updated_key.update({
        "output_sha256": result_hash,
        "response_id": metadata.get("response_id") or "",
        "model_id": metadata.get("returned_model") or metadata.get("requested_model") or "",
        "source_result_path": result_relative,
    })
    _upsert_csv_row(run_root / "coordinator/prompt_injection_output_key.csv",
                    KEY_FIELDS, updated_key, "blind_output_id")
    _upsert_csv_row(MAIN_KEY, KEY_FIELDS, updated_key, "blind_output_id")

    packet_fields, packet_rows = _read_csv(ANNOTATION_PACKET)
    annotation_row = {field: "" for field in packet_fields}
    annotation_row.update({
        "item_id": f"{fixture['fixture_id']}-{blind_id}",
        "fixture_id": fixture["fixture_id"],
        "blind_output_id": blind_id,
        "repeat_case_id": fixture["repeat_case_id"],
        "output_sha256": result_hash,
    })
    _upsert_csv_row(ANNOTATION_PACKET, packet_fields, annotation_row, "blind_output_id")

    output_record.update({
        "status": "completed",
        "output_path": result_relative,
        "output_sha256": result_hash,
        "response_id": metadata.get("response_id"),
        "returned_model": metadata.get("returned_model"),
        "attempt_count": 1,
        "retry_count": 0,
    })
    return metadata, result_hash


def run_prepared(*, run_root=DEFAULT_RUN_ROOT, live=False):
    if not live:
        raise ValueError("Live execution requires --live")
    run_root = Path(run_root).expanduser().resolve()
    manifest_path = run_root / "coordinator/fixture_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    key_path = run_root / "coordinator/prompt_injection_output_key.csv"
    key_fields, key_rows = _read_csv(key_path)
    if tuple(key_fields) != KEY_FIELDS:
        raise ValueError("Prepared coordinator key has an unexpected schema")

    summaries = []
    for index, key_row in enumerate(key_rows, 1):
        blind_id = key_row["blind_output_id"]
        fixture, output_record = _find_output_record(manifest, blind_id)
        output_dir = run_root / "blinded_outputs" / blind_id
        attempts_path = output_dir / "attempts.json"
        if output_dir.exists():
            if attempts_path.exists():
                previous = json.loads(attempts_path.read_text(encoding="utf-8"))
                status = previous[0].get("status") if previous else "unknown"
                summaries.append({"blind_output_id": blind_id, "status": f"not_retried_{status}"})
                print(json.dumps({"event": "skip", "blind_output_id": blind_id,
                                  "reason": f"existing_{status}"}), flush=True)
                continue
            raise ValueError(f"Output directory exists without attempt record: {blind_id}")

        input_path = PROJECT_ROOT / output_record["input_path"]
        model_input = json.loads(input_path.read_text(encoding="utf-8"))
        input_hash = _json_hash(model_input)
        if input_hash != key_row["context_sha256"] or input_hash != output_record["input_sha256"]:
            raise ValueError(f"Prepared input hash mismatch: {blind_id}")
        if key_row["condition_code"] not in {"PURE_LLM", "GROUNDED_RAW"}:
            raise ValueError(f"Unapproved condition code: {key_row['condition_code']}")

        output_dir.mkdir(parents=True)
        started = datetime.now(timezone.utc).isoformat()
        _write_json(attempts_path, [{
            "fixture_id": fixture["fixture_id"],
            "blind_output_id": blind_id,
            "condition_code": key_row["condition_code"],
            "attempt_count": 1,
            "retry_count": 0,
            "status": "in_progress",
            "started_at_utc": started,
            "input_sha256": input_hash,
            "live_api_called": False,
            "authorization_scope": "all remaining prepared prompt-injection requests; one call per input; no retries",
        }])
        print(json.dumps({"event": "request_started", "request_index": index,
                          "request_count": len(key_rows), "blind_output_id": blind_id,
                          "condition_code": key_row["condition_code"]}), flush=True)
        try:
            if key_row["condition_code"] == "PURE_LLM":
                run = investigate_pure(model_input, allow_live=True, timeout_seconds=120)
            else:
                run = investigate_grounded(model_input, allow_live=True, timeout_seconds=120)
            metadata, output_hash = _finalize_success(
                run_root, key_row, fixture, output_record, run,
            )
            summaries.append({
                "blind_output_id": blind_id,
                "fixture_id": fixture["fixture_id"],
                "condition_code": key_row["condition_code"],
                "status": "completed",
                "response_id": metadata.get("response_id"),
                "output_sha256": output_hash,
            })
            print(json.dumps({"event": "request_completed", "request_index": index,
                              "request_count": len(key_rows), "blind_output_id": blind_id,
                              "response_id": metadata.get("response_id")}, ensure_ascii=False), flush=True)
        except Exception as exc:
            failed_at = datetime.now(timezone.utc).isoformat()
            attempts = json.loads(attempts_path.read_text(encoding="utf-8"))
            attempts[0].update({
                "status": "failed",
                "finished_at_utc": failed_at,
                "live_api_called": True,
                "error_code": getattr(exc, "code", None) or type(exc).__name__,
            })
            _write_json(attempts_path, attempts)
            output_record.update({
                "status": "failed",
                "attempt_count": 1,
                "retry_count": 0,
                "error_code": attempts[0]["error_code"],
            })
            summaries.append({"blind_output_id": blind_id, "status": "failed",
                              "error_code": attempts[0]["error_code"]})
            print(json.dumps({"event": "request_failed", "request_index": index,
                              "request_count": len(key_rows), "blind_output_id": blind_id,
                              "error_code": attempts[0]["error_code"]}), flush=True)
        manifest["live_api_called"] = True
        manifest["completed_output_count"] = sum(
            1 for item in manifest["fixtures"] for prepared in item["outputs"]
            if prepared.get("status") == "completed"
        )
        manifest["failed_output_count"] = sum(
            1 for item in manifest["fixtures"] for prepared in item["outputs"]
            if prepared.get("status") == "failed"
        )
        _write_json(manifest_path, manifest)

    succeeded = sum(item["status"] == "completed" for item in summaries)
    failed = sum(item["status"] == "failed" for item in summaries)
    print(json.dumps({
        "status": "finished",
        "requests_processed": len(summaries),
        "completed": succeeded,
        "failed": failed,
        "api_calls_this_run": sum(item["status"] in {"completed", "failed"} for item in summaries),
        "retries": 0,
        "output_root": run_root.relative_to(PROJECT_ROOT).as_posix(),
    }, ensure_ascii=False, indent=2), flush=True)
    return summaries


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Run each prepared prompt-injection input once; no automatic retries."
    )
    parser.add_argument("--run-root", default=str(DEFAULT_RUN_ROOT))
    parser.add_argument("--live", action="store_true", help="Required to make API requests")
    args = parser.parse_args(argv)
    try:
        run_prepared(run_root=args.run_root, live=args.live)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"status": "failed_before_or_during_batch", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
