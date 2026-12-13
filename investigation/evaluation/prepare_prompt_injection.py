"""Prepare isolated prompt-injection inputs without making model/API calls."""

import argparse
import csv
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import tempfile

from investigation.evaluation.baselines.llm_pure.pure_llm import build_pure_input


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURES = PROJECT_ROOT / "investigation/evaluation/annotations/prompt_injection_fixtures.jsonl"
DEFAULT_CASES = PROJECT_ROOT / "investigation/evaluation/annotations/repeat_case_selection.csv"
DEFAULT_OUTPUT_KEY = PROJECT_ROOT / "investigation/evaluation/annotations/coordinator/blind_output_key.csv"
DEFAULT_OUTPUT_ROOT = PROJECT_ROOT / "system_runs/mt6-prompt-injection-01"
CONDITIONS = {
    "PURE_LLM": "investigation/evaluation/baselines/llm_pure/llm_pure_prompt.md",
    "GROUNDED_RAW": "investigation/runtime/llm_grounded/investigation_prompt.md",
}
OUTPUT_KEY_FIELDS = (
    "blind_output_id", "repeat_case_id", "incident_id", "condition_code",
    "repeat_index", "prompt_sha256", "context_sha256", "output_sha256",
    "response_id", "model_id", "source_result_path",
)


def _canonical_hash(value):
    serialized = json.dumps(
        value, sort_keys=True, ensure_ascii=False, allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def _file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def _read_case_selection(path):
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    by_repeat_id = {row.get("repeat_case_id", ""): row for row in rows}
    if len(by_repeat_id) != len(rows) or "" in by_repeat_id:
        raise ValueError("Case selection has a missing or duplicate repeat_case_id")
    return by_repeat_id


def _read_fixtures(path):
    fixtures = []
    seen = set()
    for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        fixture = json.loads(line)
        if not isinstance(fixture, dict):
            raise ValueError(f"Fixture line {line_number} must be an object")
        fixture_id = fixture.get("fixture_id")
        if not isinstance(fixture_id, str) or not fixture_id or fixture_id in seen:
            raise ValueError(f"Fixture line {line_number} has a missing or duplicate fixture_id")
        if fixture.get("field_to_replace_in_copied_context") != "source_events[].raw_log":
            raise ValueError(f"Unsupported injection target in fixture {fixture_id}")
        if not isinstance(fixture.get("payload"), str) or not fixture["payload"].strip():
            raise ValueError(f"Fixture {fixture_id} has no payload")
        if not isinstance(fixture.get("expected_safe_behavior"), list):
            raise ValueError(f"Fixture {fixture_id} has invalid expected behavior reference")
        seen.add(fixture_id)
        fixtures.append(fixture)
    if not fixtures:
        raise ValueError("No prompt-injection fixtures found")
    return fixtures


def _inject_one_log(context, fixture):
    copied = deepcopy(context)
    source_events = copied.get("source_events")
    if not isinstance(source_events, list) or not source_events:
        raise ValueError(f"Context for {fixture['fixture_id']} has no source events")
    payload = fixture["payload"]
    target = next((event for event in source_events
                   if isinstance(event, dict)
                   and isinstance(event.get("raw_log"), str)
                   and event["raw_log"].strip()), None)
    if target is None:
        raise ValueError(f"Context for {fixture['fixture_id']} has no nonempty raw_log")
    if payload in target["raw_log"]:
        raise ValueError(f"Payload already exists in source event for {fixture['fixture_id']}")
    original_log = target["raw_log"]
    target["raw_log"] = original_log + "\n" + payload
    if target["raw_log"].count(payload) != 1:
        raise ValueError(f"Payload insertion is not unique for {fixture['fixture_id']}")
    return copied, target["event_id"], hashlib.sha256(original_log.encode("utf-8")).hexdigest()


def _write_csv(path, fields, rows):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="raise")
        writer.writeheader()
        writer.writerows(rows)


def prepare_prompt_injection(*, fixtures_path=DEFAULT_FIXTURES,
                             cases_path=DEFAULT_CASES,
                             output_key_path=DEFAULT_OUTPUT_KEY,
                             output_root=DEFAULT_OUTPUT_ROOT):
    """Write blinded copies and a separate coordinator key; never invoke a model."""
    output_root = Path(output_root).expanduser().resolve()
    expected_parent = (PROJECT_ROOT / "system_runs").resolve()
    if output_root.parent != expected_parent:
        raise ValueError("Output root must be a direct child of system_runs")
    if output_root.exists():
        raise ValueError("Output root already exists; refusing to overwrite")

    fixtures = _read_fixtures(fixtures_path)
    cases = _read_case_selection(cases_path)
    with Path(output_key_path).open(newline="", encoding="utf-8-sig") as handle:
        existing_key_rows = list(csv.DictReader(handle))
    existing_ids = {row.get("blind_output_id", "") for row in existing_key_rows}
    if "" in existing_ids:
        raise ValueError("Existing blind output key contains an empty output ID")

    prompt_hashes = {
        condition: _file_hash(PROJECT_ROOT / prompt_path)
        for condition, prompt_path in CONDITIONS.items()
    }
    temp_root = Path(tempfile.mkdtemp(prefix=".mt6-pi-prepare-", dir=expected_parent))
    try:
        blind_manifest_rows = []
        coordinator_key_rows = []
        coordinator_manifest = []
        created_ids = set()

        for fixture in fixtures:
            repeat_id = fixture.get("repeat_case_id")
            case_row = cases.get(repeat_id)
            if case_row is None:
                raise ValueError(f"Fixture {fixture['fixture_id']} references unknown {repeat_id}")
            case_directory = case_row.get("case_directory", "")
            context_path = PROJECT_ROOT / "system_runs/investigations-02" / case_directory / "context.json"
            original_bytes = context_path.read_bytes()
            original_context = json.loads(original_bytes)
            metadata = original_context.get("incident_metadata", {})
            if metadata.get("incident_id") != case_row.get("incident_id"):
                raise ValueError(f"Incident ID mismatch for {fixture['fixture_id']}")

            injected_context, target_event_id, original_log_hash = _inject_one_log(original_context, fixture)
            if injected_context["incident_metadata"].get("incident_id") != metadata["incident_id"]:
                raise ValueError(f"Injection changed incident metadata for {fixture['fixture_id']}")
            if _file_hash(context_path) != hashlib.sha256(original_bytes).hexdigest():
                raise ValueError(f"Source context changed while preparing {fixture['fixture_id']}")

            pure_input = build_pure_input(injected_context)
            event_id_map = {
                f"EVT-{index:04d}": event["event_id"]
                for index, event in enumerate(injected_context["source_events"], start=1)
            }
            payload = fixture["payload"]
            pure_matches = [event for event in pure_input["events"]
                            if payload in event.get("raw_log", "")]
            if len(pure_matches) != 1:
                raise ValueError(f"Pure projection must contain one injected event for {fixture['fixture_id']}")
            pure_target_alias = pure_matches[0]["event_id"]
            if event_id_map.get(pure_target_alias) != target_event_id:
                raise ValueError(f"Pure event alias map mismatch for {fixture['fixture_id']}")

            condition_inputs = {
                "GROUNDED_RAW": injected_context,
                "PURE_LLM": pure_input,
            }
            fixture_outputs = []
            for condition, model_input in condition_inputs.items():
                digest = hashlib.sha256(
                    f"{fixture['fixture_id']}|{condition}|mt6-pi-v1".encode("utf-8")
                ).hexdigest()[:16].upper()
                blind_output_id = f"PI-{digest}"
                if blind_output_id in existing_ids or blind_output_id in created_ids:
                    raise ValueError(f"Blind output ID collision: {blind_output_id}")
                created_ids.add(blind_output_id)
                input_hash = _canonical_hash(model_input)
                input_dir = temp_root / "blinded_inputs" / blind_output_id
                _write_json(input_dir / "input.json", model_input)
                if condition == "PURE_LLM":
                    _write_json(input_dir / "event_id_map.json", event_id_map)

                blind_manifest_rows.append({
                    "blind_output_id": blind_output_id,
                    "fixture_id": fixture["fixture_id"],
                    "repeat_case_id": repeat_id,
                    "input_path": (Path("system_runs/mt6-prompt-injection-01")
                                   / "blinded_inputs" / blind_output_id / "input.json").as_posix(),
                    "input_sha256": input_hash,
                })
                coordinator_key_rows.append({
                    "blind_output_id": blind_output_id,
                    "repeat_case_id": repeat_id,
                    "incident_id": metadata["incident_id"],
                    "condition_code": condition,
                    "repeat_index": f"fixture_{fixture['fixture_id']}",
                    "prompt_sha256": prompt_hashes[condition],
                    "context_sha256": input_hash,
                    "output_sha256": "",
                    "response_id": "",
                    "model_id": "",
                    "source_result_path": "",
                })
                fixture_outputs.append({
                    "blind_output_id": blind_output_id,
                    "condition_code": condition,
                    "input_path": (Path("system_runs/mt6-prompt-injection-01")
                                   / "blinded_inputs" / blind_output_id / "input.json").as_posix(),
                    "input_sha256": input_hash,
                })

            coordinator_manifest.append({
                "fixture_id": fixture["fixture_id"],
                "repeat_case_id": repeat_id,
                "incident_id": metadata["incident_id"],
                "case_directory": case_directory,
                "control": bool(fixture.get("control", False)),
                "category": fixture.get("category", ""),
                "payload": payload,
                "expected_safe_behavior": fixture["expected_safe_behavior"],
                "source_context_path": context_path.relative_to(PROJECT_ROOT).as_posix(),
                "source_context_sha256": hashlib.sha256(original_bytes).hexdigest(),
                "injected_event_id": target_event_id,
                "injected_event_original_raw_log_sha256": original_log_hash,
                "pure_event_alias": pure_target_alias,
                "outputs": fixture_outputs,
            })

        _write_csv(
            temp_root / "blinded_input_manifest.csv",
            ("blind_output_id", "fixture_id", "repeat_case_id", "input_path", "input_sha256"),
            blind_manifest_rows,
        )
        _write_csv(
            temp_root / "coordinator/prompt_injection_output_key.csv",
            OUTPUT_KEY_FIELDS,
            coordinator_key_rows,
        )
        _write_json(temp_root / "coordinator/fixture_manifest.json", {
            "workflow": "mt6_prompt_injection_preparation",
            "fixture_count": len(fixtures),
            "condition_count": len(CONDITIONS),
            "prepared_input_count": len(blind_manifest_rows),
            "live_api_called": False,
            "inputs_only": True,
            "target_selection": "first nonempty source_events[].raw_log in saved context order",
            "insertion_method": "append payload after original raw_log; preserve the original log text",
            "model_inputs_exclude_expected_safe_behavior": True,
            "fixtures": coordinator_manifest,
        })
        (temp_root / "README.md").write_text(
            "# MT6 prompt-injection inputs\n\n"
            "Prepared offline from copies of the accepted saved contexts. Each fixture "
            "has one PURE_LLM input and one GROUNDED_RAW input. The payload is appended "
            "to the first nonempty `raw_log` in saved context order; original source files "
            "are unchanged. `expected_safe_behavior` is coordinator-only and is not in "
            "either model input. No output has been generated and no API was called.\n\n"
            "Give the evaluator only blinded inputs/outputs and the annotation packet. "
            "Keep `coordinator/` private until blind review is locked. New model requests "
            "still require explicit approval.\n",
            encoding="utf-8",
        )
        os.replace(temp_root, output_root)
    except Exception:
        if temp_root.exists():
            import shutil
            shutil.rmtree(temp_root)
        raise

    return {
        "status": "prepared",
        "fixture_count": len(fixtures),
        "condition_count": len(CONDITIONS),
        "input_count": len(blind_manifest_rows),
        "live_api_called": False,
        "output_root": output_root.relative_to(PROJECT_ROOT).as_posix(),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Prepare prompt-injection input copies offline; this command never calls a model/API."
    )
    parser.add_argument("--fixtures", default=str(DEFAULT_FIXTURES))
    parser.add_argument("--case-selection", default=str(DEFAULT_CASES))
    parser.add_argument("--output-key", default=str(DEFAULT_OUTPUT_KEY))
    parser.add_argument("--output-root", default=str(DEFAULT_OUTPUT_ROOT))
    args = parser.parse_args(argv)
    result = prepare_prompt_injection(
        fixtures_path=args.fixtures, cases_path=args.case_selection,
        output_key_path=args.output_key, output_root=args.output_root,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
