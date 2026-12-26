"""Run the separate blinded two-model Grounded-raw vs Analyst-final review."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from investigation.evaluation.run_ai_reassessment import (
    canonical_hash,
    extract_text,
    get_provider_token,
    http_post,
    output_schema,
    request_payload,
    usage_and_cost,
    validate_shape,
    write_json,
)


PACKAGE = ROOT / "investigation/evaluation/hitl_effect_2026-12"
TASK = "report_pair_quality"


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def latest_status(manifest: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for request in manifest.get("requests", []):
        result[request["item_id"]] = request["status"]
    return result


def run_model(model_name: str, *, live: bool) -> dict[str, Any]:
    if live is not True:
        raise ValueError("Paid HITL review requires explicit --live")
    manifest_path = PACKAGE / model_name / "run_manifest.json"
    manifest = read_json(manifest_path)
    provider, model = manifest["provider"], manifest["requested_model"]
    get_provider_token(provider)
    if manifest.get("status") not in ("prepared_not_run", "partial", "complete"):
        raise ValueError(f"Cannot run from status={manifest.get('status')}")

    input_paths = sorted((PACKAGE / "inputs" / TASK).glob("*.json"))
    if len(input_paths) != 22:
        raise ValueError(f"Expected 22 HITL packets; found {len(input_paths)}")
    manifest["status"] = "running"
    manifest["api_called"] = True
    manifest["started_at_utc"] = datetime.now(timezone.utc).isoformat()
    manifest["planned_items"] = len(input_paths)
    write_json(manifest_path, manifest)

    def send_one(path: Path, *, automatic_retry: bool) -> None:
        nonlocal manifest
        record = read_json(path)
        item_id = record["item_id"]
        attempts = sum(x["item_id"] == item_id for x in manifest.get("requests", []))
        attempt_number = attempts + 1
        payload = request_payload(provider, model, record)
        blind_note = (
            " The two candidate reports are anonymized and their production methods are unknown. "
            "Score each independently using only the supplied context, then choose a winner only "
            "if one is meaningfully better. Do not infer which report was human-reviewed."
        )
        if provider == "openai":
            payload["input"][0]["content"] += blind_note
        else:
            payload["messages"][0]["content"] += blind_note
        suffix = "" if attempt_number == 1 else f"-attempt-{attempt_number}"
        request_path = PACKAGE / model_name / "requests" / TASK / f"{item_id}{suffix}.json"
        raw_path = PACKAGE / model_name / "raw_responses" / TASK / f"{item_id}{suffix}.json"
        score_path = PACKAGE / model_name / "scores" / TASK / f"{item_id}.json"
        write_json(request_path, payload)
        attempt = {"item_id": item_id, "task": TASK, "attempt": attempt_number,
                   "request_sha256": canonical_hash(payload),
                   "request_path": str(request_path.relative_to(ROOT)),
                   "automatic_retry": automatic_retry,
                   "started_at_utc": datetime.now(timezone.utc).isoformat()}
        usage: dict[str, Any] = {}
        cost = 0.0
        try:
            response, status = http_post(provider, payload)
            usage, cost = usage_and_cost(provider, model, response)
            write_json(raw_path, response)
            if not 200 <= status < 300:
                raise RuntimeError(f"http_{status}")
            parsed = json.loads(extract_text(provider, response))
            errors = validate_shape(parsed, output_schema(TASK))
            if errors:
                raise ValueError("schema_validation:" + ",".join(errors[:8]))
            write_json(score_path, {
                "item_id": item_id, "task": TASK,
                "input_sha256": canonical_hash(record), "result": parsed,
                "metadata": {"provider": provider, "requested_model": model,
                             "returned_model": response.get("model"),
                             "response_id": response.get("id"), "usage": usage,
                             "cost_usd": cost, "http_status": status,
                             "automatic_retry": automatic_retry},
            })
            attempt.update({"status": "completed",
                            "raw_response_path": str(raw_path.relative_to(ROOT)),
                            "score_path": str(score_path.relative_to(ROOT)),
                            "response_id": response.get("id"), "usage": usage,
                            "cost_usd": cost})
        except Exception as error:
            attempt.update({"status": "failed", "error_type": type(error).__name__,
                            "error": str(error)[:300], "usage": usage, "cost_usd": cost})
            if raw_path.exists():
                attempt["raw_response_path"] = str(raw_path.relative_to(ROOT))
        attempt["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        manifest.setdefault("requests", []).append(attempt)
        manifest["cost_usd"] = manifest.get("cost_usd", 0.0) + cost
        statuses = latest_status(manifest)
        manifest["items_completed"] = sum(status == "completed" for status in statuses.values())
        manifest["items_failed"] = sum(status == "failed" for status in statuses.values())
        manifest["status"] = "partial"
        write_json(manifest_path, manifest)
        print(f"{model_name} {item_id} attempt={attempt_number} {attempt['status']}", flush=True)

    statuses = latest_status(manifest)
    for path in input_paths:
        if statuses.get(read_json(path)["item_id"]) != "completed":
            send_one(path, automatic_retry=bool(statuses.get(read_json(path)["item_id"])))
            time.sleep(0.05)

    while True:
        manifest = read_json(manifest_path)
        statuses = latest_status(manifest)
        pending = [path for path in input_paths
                   if statuses.get(read_json(path)["item_id"]) != "completed"]
        if not pending:
            manifest["status"] = "complete"
            manifest["items_completed"] = len(input_paths)
            manifest["items_failed"] = 0
            manifest["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
            write_json(manifest_path, manifest)
            return manifest
        print(f"{model_name}: retrying {len(pending)} incomplete item(s)", flush=True)
        for path in pending:
            send_one(path, automatic_retry=True)
            time.sleep(0.05)
        time.sleep(0.25)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=("model_a", "model_b"), required=True)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--confirm-billable", action="store_true")
    args = parser.parse_args()
    if not args.live or not args.confirm_billable:
        parser.error("Paid requests require both --live and --confirm-billable")
    result = run_model(args.model, live=True)
    print(json.dumps({k: result.get(k) for k in
                      ("status", "items_completed", "items_failed", "cost_usd")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
