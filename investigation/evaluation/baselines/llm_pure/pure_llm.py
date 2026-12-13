"""Isolated model-only baseline for offline SOC investigation evaluation.

This module reads saved incident contexts, projects out grounding artifacts,
and can make one explicit API request per selected context. It does not read
Ground Truth, run the investigation pipeline, validate evidence, or perform
analyst review. Importing the module never makes a network request.
"""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import json
from hashlib import sha256
from pathlib import Path
import sys
import time

from jsonschema import Draft202012Validator

from investigation.runtime.core.errors import InvestigationLLMError
from investigation.runtime.shared.llm_transport import _api_schema, _post_openai, _strict_json


MODULE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MODULE_ROOT.parents[3]
DEFAULT_INPUT_ROOT = PROJECT_ROOT / "system_runs" / "investigations-02"
DEFAULT_OUTPUT_ROOT = DEFAULT_INPUT_ROOT
EXPECTED_CONFIG = {
    "provider": "openai",
    "model": "gpt-5.4-mini-2026-03-17",
    "api": "responses",
    "reasoning_effort": "medium",
    "tools": [],
    "api_key_env": "OPENAI_API_KEY",
}
PURE_EVENT_FIELDS = (
    "event_id", "timestamp", "event_type",
    "security_event_type", "source", "source_file", "source_line",
    "src_ip", "dst_ip", "user", "host", "process", "severity",
    "severity_source", "raw_log", "agent_ip", "decoder_name", "rule_id",
    "rule_description", "src_port", "dst_port", "proto", "flow_id",
    "signature_id", "signature", "http_hostname", "http_url",
    "ssh_proto_version",
)


def _canonical_hash(value):
    serialized = json.dumps(
        value, sort_keys=True, ensure_ascii=False, allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return sha256(serialized).hexdigest()


def _write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def _case_alias(incident_id):
    # Do not reveal scenario/run labels such as ssh-brute-force in the model input.
    return "CASE-" + sha256(incident_id.encode("utf-8")).hexdigest()[:12].upper()


def build_pure_input(context):
    """Keep the case's events while removing prebuilt grounding and labels."""
    if not isinstance(context, dict):
        raise ValueError("Context must be a dictionary")
    metadata = context.get("incident_metadata")
    if not isinstance(metadata, dict):
        raise ValueError("Missing incident_metadata")
    incident_id = metadata.get("incident_id")
    if not isinstance(incident_id, str) or not incident_id.strip():
        raise ValueError("Missing incident_id")
    source_events = context.get("source_events")
    if not isinstance(source_events, list) or not source_events:
        raise ValueError("Missing or empty source_events")

    events = []
    event_ids = set()
    event_id_map = {}
    for index, event in enumerate(source_events, start=1):
        if not isinstance(event, dict):
            raise ValueError("Invalid source event")
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Source event is missing event_id")
        for field in ("timestamp", "security_event_type", "source", "source_file"):
            if not isinstance(event.get(field), str) or not event[field].strip():
                raise ValueError(f"Source event is missing {field}")
        source_line = event.get("source_line")
        if (not isinstance(source_line, int) or isinstance(source_line, bool)
                or source_line < 1):
            raise ValueError("Source event has invalid source_line")
        if event_id in event_ids:
            raise ValueError("Duplicate source event_id")
        event_ids.add(event_id)
        opaque_id = f"EVT-{index:04d}"
        event_id_map[opaque_id] = event_id
        projected = {
            key: deepcopy(value)
            for key, value in event.items() if key in PURE_EVENT_FIELDS
        }
        projected["event_id"] = opaque_id
        events.append(projected)

    return {"case_id": _case_alias(incident_id), "events": events}


def load_contexts(input_root, *, incident_id=None):
    """Load only saved context.json files; never invoke data pipelines."""
    root = Path(input_root).expanduser().resolve()
    if not root.is_dir():
        raise ValueError("Input root must be an existing directory")
    files = sorted(root.rglob("context.json"))
    if not files:
        raise ValueError("No saved context.json files found")

    contexts = []
    seen_ids = set()
    for path in files:
        try:
            context = _strict_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            raise ValueError("Could not read a saved context.json") from None
        metadata = context.get("incident_metadata") if isinstance(context, dict) else None
        current_id = metadata.get("incident_id") if isinstance(metadata, dict) else None
        if not isinstance(current_id, str) or not current_id.strip():
            raise ValueError("Saved context is missing incident_id")
        if current_id in seen_ids:
            raise ValueError("Duplicate incident_id in saved contexts")
        seen_ids.add(current_id)
        if incident_id is None or current_id == incident_id:
            # Fail early on malformed data before any API call is possible.
            projected = build_pure_input(context)
            contexts.append({
                "incident_id": current_id,
                "case_directory": path.parent.name,
                "source_path": path,
                "context": projected,
                "event_id_map": {
                    f"EVT-{index:04d}": event["event_id"]
                    for index, event in enumerate(context["source_events"], start=1)
                },
                "context_sha256": _canonical_hash(projected),
                "event_id_map_sha256": _canonical_hash({
                    f"EVT-{index:04d}": event["event_id"]
                    for index, event in enumerate(context["source_events"], start=1)
                }),
            })
    if incident_id is not None and not contexts:
        raise ValueError("Requested incident_id was not found")
    return contexts


def _read_model_assets():
    config = _strict_json((MODULE_ROOT / "llm_config.json").read_text(encoding="utf-8"))
    if config != EXPECTED_CONFIG:
        raise ValueError("LLM configuration differs from the approved configuration")
    prompt_path = MODULE_ROOT / "llm_pure_prompt.md"
    schema_path = MODULE_ROOT / "llm_pure_output_schema.json"
    prompt = prompt_path.read_text(encoding="utf-8")
    schema = _strict_json(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return config, prompt, schema, prompt_path, schema_path


def _extract_output_text(response):
    if not isinstance(response, dict) or response.get("status") != "completed":
        raise InvestigationLLMError("response_not_completed")
    output = response.get("output")
    if not isinstance(output, list):
        raise InvestigationLLMError("invalid_api_response")
    texts = []
    for item in output:
        if not isinstance(item, dict):
            raise InvestigationLLMError("invalid_api_response")
        if item.get("type") == "reasoning":
            continue
        if item.get("type") != "message" or item.get("role") != "assistant":
            raise InvestigationLLMError("unexpected_api_output")
        if item.get("status") != "completed" or not isinstance(item.get("content"), list):
            raise InvestigationLLMError("invalid_api_response")
        for part in item["content"]:
            if not isinstance(part, dict):
                raise InvestigationLLMError("invalid_api_response")
            if part.get("type") == "refusal":
                raise InvestigationLLMError("model_refusal")
            if part.get("type") != "output_text" or not isinstance(part.get("text"), str):
                raise InvestigationLLMError("unexpected_api_output")
            texts.append(part["text"])
    if len(texts) != 1 or not texts[0].strip():
        raise InvestigationLLMError("missing_or_multiple_output_text")
    return texts[0]


def investigate_pure(context, *, transport=None, allow_live=False,
                     timeout_seconds=120, max_output_tokens=25000):
    """Generate one model-only result; live network calls require allow_live."""
    if transport is None and allow_live is not True:
        raise InvestigationLLMError("live_api_not_authorized")
    if not isinstance(context, dict):
        raise ValueError("Pure context must be a dictionary")
    case_id = context.get("case_id")
    events = context.get("events")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Missing case_id")
    if not isinstance(events, list) or not events:
        raise ValueError("Missing or empty events")

    config, prompt, schema, prompt_path, schema_path = _read_model_assets()
    payload = {
        "model": config["model"],
        "reasoning": {"effort": config["reasoning_effort"]},
        "input": [
            {"role": "system", "content": prompt},
            {"role": "user", "content": json.dumps(
                context, ensure_ascii=False, allow_nan=False,
            )},
        ],
        "text": {"format": {
            "type": "json_schema",
            "name": "llm_pure_investigation",
            "strict": True,
            "schema": _api_schema(schema),
        }},
        "tools": [],
        "store": False,
        "max_output_tokens": max_output_tokens,
    }
    try:
        response = (transport if transport is not None else _post_openai)(
            payload, timeout_seconds,
        )
    except InvestigationLLMError:
        raise
    except Exception:
        raise InvestigationLLMError("transport_error") from None

    try:
        result = _strict_json(_extract_output_text(response))
    except ValueError:
        raise InvestigationLLMError("invalid_output_json") from None
    if not Draft202012Validator(schema).is_valid(result):
        raise InvestigationLLMError("invalid_output_schema")
    if result.get("case_id") != case_id:
        raise InvestigationLLMError("case_id_mismatch")

    context_hash = _canonical_hash(context)
    return {
        "result": result,
        "run_metadata": {
            "workflow": "llm_pure",
            "prompt_sha256": sha256(prompt.encode("utf-8")).hexdigest(),
            "context_sha256": context_hash,
            "output_schema_sha256": sha256(schema_path.read_bytes()).hexdigest(),
            "provider": config["provider"],
            "requested_model": config["model"],
            "returned_model": response.get("model"),
            "response_id": response.get("id"),
            "usage": response.get("usage"),
            "schema_valid": True,
            "evidence_validation_status": "not_run",
            "analyst_review_status": "not_run",
            "prompt_file": prompt_path.name,
        },
    }


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _manifest_case_rows(contexts):
    return [
        {
            "incident_id": item["incident_id"],
            "case_directory": item["case_directory"],
            "case_id": item["context"]["case_id"],
            "context_sha256": item["context_sha256"],
            "event_id_map_sha256": item["event_id_map_sha256"],
            "status": "pending",
        }
        for item in contexts
    ]


def _manifest_path(destination, input_root):
    destination = Path(destination).expanduser().resolve()
    source = Path(input_root).expanduser().resolve()
    name = "llm_pure_manifest.json" if destination == source else "manifest.json"
    return destination / name


def _case_output_directory(item, destination):
    case_directory = item.get("case_directory")
    if (not isinstance(case_directory, str) or not case_directory
            or Path(case_directory).name != case_directory or case_directory in {".", ".."}):
        raise ValueError("Saved context has an invalid case directory name")
    return Path(destination) / case_directory / "llm_pure"


def _validate_resume_state(contexts, destination, input_root):
    manifest_path = _manifest_path(destination, input_root)
    if not destination.is_dir() or not manifest_path.is_file():
        raise ValueError("Resume requires an existing output manifest")
    try:
        manifest = _strict_json(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        raise ValueError("Could not read resume manifest") from None
    if not isinstance(manifest, dict) or manifest.get("workflow") != "llm_pure":
        raise ValueError("Output manifest is not an LLM-pure run")
    if manifest.get("input_root_label") != Path(input_root).name:
        raise ValueError("Resume input root differs from the original run")
    if manifest.get("planned_request_count") != len(contexts):
        raise ValueError("Resume context count differs from the original run")
    for counter in ("attempt_count", "retry_count"):
        value = manifest.get(counter)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError("Resume manifest counters are invalid")
    records = manifest.get("cases")
    if not isinstance(records, list) or len(records) != len(contexts):
        raise ValueError("Resume case list is invalid")

    config, prompt, schema, _prompt_path, schema_path = _read_model_assets()
    prompt_hash = sha256(prompt.encode("utf-8")).hexdigest()
    schema_hash = sha256(schema_path.read_bytes()).hexdigest()
    pending_indexes = []
    expected_rows = _manifest_case_rows(contexts)
    for index, (item, record, expected) in enumerate(zip(contexts, records, expected_rows)):
        if not isinstance(record, dict):
            raise ValueError("Resume manifest contains an invalid case record")
        for key in ("incident_id", "case_directory", "case_id", "context_sha256", "event_id_map_sha256"):
            if record.get(key) != expected[key]:
                raise ValueError("Resume context identity/hash differs from the original run")
        case_dir = _case_output_directory(item, destination)
        input_path = case_dir / "input.json"
        map_path = case_dir / "event_id_map.json"
        result_path = case_dir / "result.json"
        metadata_path = case_dir / "run_metadata.json"
        if case_dir.exists() and not case_dir.is_dir():
            raise ValueError("Resume case path is not a directory")
        if input_path.exists():
            try:
                saved_input = _strict_json(input_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, UnicodeError):
                raise ValueError("Saved resume input is unreadable") from None
            if _canonical_hash(saved_input) != item["context_sha256"]:
                raise ValueError("Saved resume input differs from the current context")
        if map_path.exists():
            try:
                saved_map = _strict_json(map_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, UnicodeError):
                raise ValueError("Saved Event ID map is unreadable") from None
            if saved_map != item["event_id_map"]:
                raise ValueError("Saved Event ID map differs from the current context")

        status = record.get("status")
        if status == "completed":
            if not all(path.is_file() for path in (input_path, map_path, result_path, metadata_path)):
                raise ValueError("Completed case is missing a required saved artifact")
            try:
                result = _strict_json(result_path.read_text(encoding="utf-8"))
                metadata = _strict_json(metadata_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, UnicodeError):
                raise ValueError("Completed case output or metadata is unreadable") from None
            if not isinstance(result, dict) or not isinstance(metadata, dict):
                raise ValueError("Completed case output or metadata has an invalid shape")
            output_hash = _canonical_hash(result)
            if (not Draft202012Validator(schema).is_valid(result)
                    or result.get("case_id") != item["context"]["case_id"]
                    or output_hash != record.get("output_sha256")
                    or output_hash != metadata.get("output_sha256")):
                raise ValueError("Completed case output failed resume integrity checks")
            if (metadata.get("status") != "completed"
                    or metadata.get("requested_model") != config["model"]
                    or metadata.get("prompt_sha256") != prompt_hash
                    or metadata.get("output_schema_sha256") != schema_hash
                    or metadata.get("context_sha256") != item["context_sha256"]):
                raise ValueError("Completed case configuration differs from the current run")
        elif status in {"pending", "failed", "started"}:
            if result_path.exists():
                raise ValueError("Incomplete case has a result file; manual review is required")
            if status == "failed":
                if not metadata_path.is_file():
                    raise ValueError("Failed case is missing failure metadata")
                try:
                    metadata = _strict_json(metadata_path.read_text(encoding="utf-8"))
                except (OSError, ValueError, UnicodeError):
                    raise ValueError("Failed case metadata is unreadable") from None
                if not isinstance(metadata, dict):
                    raise ValueError("Failed case metadata has an invalid shape")
                if metadata.get("status") != "failed":
                    raise ValueError("Failed case metadata status is inconsistent")
            pending_indexes.append(index)
        else:
            raise ValueError("Resume manifest contains an unsupported case status")
    return manifest, pending_indexes


def inspect_resume(input_root, output_root):
    """Return a read-only resume plan after validating all saved artifacts."""
    contexts = load_contexts(input_root)
    destination = Path(output_root).expanduser().resolve()
    source = Path(input_root).expanduser().resolve()
    if (destination != source and (source in destination.parents or destination in source.parents)):
        raise ValueError("Output root must equal the input root or be outside it")
    manifest, pending_indexes = _validate_resume_state(contexts, destination, source)
    return {
        "workflow": manifest["workflow"],
        "completed_count": len(contexts) - len(pending_indexes),
        "remaining_case_ids": [
            contexts[index]["context"]["case_id"] for index in pending_indexes
        ],
        "planned_request_count": manifest["planned_request_count"],
        "previous_attempt_count": manifest.get("attempt_count", 0),
    }


def run_contexts(input_root, output_root, *, incident_id=None, live=False,
                 transport=None, timeout_seconds=120, max_output_tokens=25000,
                 resume=False):
    """Run saved contexts once each, or explicitly resume incomplete cases."""
    if transport is None and live is not True:
        raise InvestigationLLMError("live_api_not_authorized")
    if resume and incident_id is not None:
        raise ValueError("Resume operates on the complete saved batch; omit incident_id")
    contexts = load_contexts(input_root, incident_id=incident_id)
    destination = Path(output_root).expanduser().resolve()
    source = Path(input_root).expanduser().resolve()
    if (destination != source and (source in destination.parents or destination in source.parents)):
        raise ValueError("Output root must equal the input root or be outside it")
    manifest_path = _manifest_path(destination, source)
    if resume:
        manifest, pending_indexes = _validate_resume_state(contexts, destination, source)
    else:
        if destination == source:
            if manifest_path.exists():
                raise ValueError("An LLM-pure manifest already exists; use --resume or a new run")
            if any(_case_output_directory(item, destination).exists() for item in contexts):
                raise ValueError("An LLM-pure case directory already exists; refusing to overwrite it")
        elif destination.exists() and any(destination.iterdir()):
            raise ValueError("Output root must be empty to prevent overwriting prior results")
        destination.mkdir(parents=True, exist_ok=True)
        manifest = {
            "workflow": "llm_pure",
            "created_at_utc": _utc_now(),
            "input_root_label": source.name,
            "planned_request_count": len(contexts),
            "attempt_count": 0,
            "retry_count": 0,
            "cases": _manifest_case_rows(contexts),
        }
        pending_indexes = list(range(len(contexts)))
        _write_json(manifest_path, manifest)

    for index in pending_indexes:
        item = contexts[index]
        case_id = item["context"]["case_id"]
        case_dir = _case_output_directory(item, destination)
        case_dir.mkdir(parents=True, exist_ok=True)
        input_path = case_dir / "input.json"
        map_path = case_dir / "event_id_map.json"
        if not input_path.exists():
            _write_json(input_path, item["context"])
        if not map_path.exists():
            _write_json(map_path, item["event_id_map"])

        record = manifest["cases"][index]
        previous_metadata_path = case_dir / "run_metadata.json"
        previous_attempts = case_dir / "attempts"
        previous_count = record.get("request_attempt_count")
        if not isinstance(previous_count, int) or isinstance(previous_count, bool):
            previous_count = 0
            if previous_metadata_path.is_file():
                try:
                    old_metadata = _strict_json(previous_metadata_path.read_text(encoding="utf-8"))
                    previous_count = old_metadata.get(
                        "case_attempt_number", old_metadata.get("attempt_count", 0),
                    )
                except (OSError, ValueError, UnicodeError):
                    raise ValueError("Previous attempt metadata is unreadable") from None
                if not isinstance(previous_count, int) or isinstance(previous_count, bool):
                    raise ValueError("Previous attempt count is invalid")
        attempt_number = previous_count + 1
        if previous_metadata_path.is_file():
            previous_metadata = _strict_json(previous_metadata_path.read_text(encoding="utf-8"))
            archive_dir = case_dir / "attempts"
            archive_dir.mkdir(exist_ok=True)
            archive_path = archive_dir / f"attempt-{previous_count:04d}.json"
            if archive_path.exists():
                raise ValueError("Attempt history already contains this attempt")
            _write_json(archive_path, previous_metadata)

        started_at = _utc_now()
        started = time.perf_counter()
        manifest["attempt_count"] += 1
        record.update(
            status="started", started_at_utc=started_at,
            request_attempt_count=attempt_number,
        )
        record.pop("finished_at_utc", None)
        record.pop("error_code", None)
        if attempt_number > 1:
            manifest["retry_count"] = manifest.get("retry_count", 0) + 1
        _write_json(manifest_path, manifest)
        try:
            run = investigate_pure(
                item["context"], transport=transport, allow_live=live,
                timeout_seconds=timeout_seconds,
                max_output_tokens=max_output_tokens,
            )
        except Exception as error:
            finished_at = _utc_now()
            record.update(status="failed", finished_at_utc=finished_at)
            record["error_code"] = (
                error.code if isinstance(error, InvestigationLLMError) else None
            )
            metadata = {
                "workflow": "llm_pure",
                "status": "failed",
                "started_at_utc": started_at,
                "finished_at_utc": finished_at,
                "latency_seconds": time.perf_counter() - started,
                "attempt_count": 1,
                "case_attempt_number": attempt_number,
                "retry_count": max(0, attempt_number - 1),
                "event_id_map_sha256": item["event_id_map_sha256"],
                "error_code": error.code if isinstance(error, InvestigationLLMError) else None,
                "error_type": type(error).__name__,
            }
            _write_json(case_dir / "run_metadata.json", metadata)
            _write_json(manifest_path, manifest)
            raise

        result = run["result"]
        output_hash = _canonical_hash(result)
        finished_at = _utc_now()
        latency = time.perf_counter() - started
        run_metadata = {
            **run["run_metadata"],
            "status": "completed",
            "started_at_utc": started_at,
            "finished_at_utc": finished_at,
            "latency_seconds": latency,
            "attempt_count": 1,
            "case_attempt_number": attempt_number,
            "retry_count": max(0, attempt_number - 1),
            "event_id_map_sha256": item["event_id_map_sha256"],
            "output_sha256": output_hash,
        }
        _write_json(case_dir / "result.json", result)
        _write_json(case_dir / "run_metadata.json", run_metadata)
        manifest["cases"][index].update(
            status="completed", output_sha256=output_hash,
            response_id=run_metadata.get("response_id"),
            latency_seconds=latency, finished_at_utc=finished_at,
        )
        manifest["cases"][index].pop("error_code", None)
        _write_json(manifest_path, manifest)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Prepare or run the isolated LLM-pure offline-evaluation baseline.",
    )
    parser.add_argument("--input-root", default=str(DEFAULT_INPUT_ROOT))
    parser.add_argument("--output-root", default=str(DEFAULT_OUTPUT_ROOT))
    parser.add_argument("--incident-id", help="Run a single saved incident context.")
    parser.add_argument(
        "--resume", action="store_true",
        help="Skip completed cases and continue only failed/pending cases from the saved manifest.",
    )
    parser.add_argument(
        "--live", action="store_true",
        help="Make paid model requests for selected cases; requires separate approval.",
    )
    args = parser.parse_args(argv)
    try:
        if args.resume:
            if args.incident_id is not None:
                raise ValueError("Resume operates on the complete saved batch; omit incident_id")
            resume_plan = inspect_resume(args.input_root, args.output_root)
            if not args.live:
                preview = {
                    "mode": "resume_preview_only",
                    "live_api_called": False,
                    **resume_plan,
                    "next_step_requires_live_flag": True,
                }
                print(json.dumps(preview, ensure_ascii=False, indent=2))
                return 0
        else:
            contexts = load_contexts(args.input_root, incident_id=args.incident_id)
            if not args.live:
                preview = {
                    "mode": "preview_only",
                    "live_api_called": False,
                    "context_count": len(contexts),
                    "case_ids": [item["context"]["case_id"] for item in contexts],
                    "output_root": str(Path(args.output_root).expanduser()),
                    "next_step_requires_live_flag": True,
                }
                print(json.dumps(preview, ensure_ascii=False, indent=2))
                return 0
        manifest = run_contexts(
            args.input_root, args.output_root, incident_id=args.incident_id,
            live=True, resume=args.resume,
        )
        print(json.dumps({
            "workflow": manifest["workflow"],
            "completed": sum(c["status"] == "completed" for c in manifest["cases"]),
            "attempt_count": manifest.get("attempt_count"),
            "retry_count": manifest.get("retry_count"),
            "output_root": str(Path(args.output_root).expanduser()),
        }, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, InvestigationLLMError) as error:
        code = error.code if isinstance(error, InvestigationLLMError) else type(error).__name__
        print(json.dumps({"status": "failed", "error": code}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
