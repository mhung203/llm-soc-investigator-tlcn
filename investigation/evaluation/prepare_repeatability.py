"""Prepare independent repeat inputs without making model/API calls."""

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
DEFAULT_SELECTION = PROJECT_ROOT / "investigation/evaluation/annotations/repeat_case_selection.csv"
DEFAULT_OUTPUT_KEY = PROJECT_ROOT / "investigation/evaluation/annotations/coordinator/blind_output_key.csv"
DEFAULT_OUTPUT_ROOT = PROJECT_ROOT / "system_runs/mt6-repeatability-01"
REPEAT_COUNT = 5
CONDITIONS = {
    "PURE_LLM": "investigation/evaluation/baselines/llm_pure/llm_pure_prompt.md",
    "GROUNDED_RAW": "investigation/runtime/llm_grounded/investigation_prompt.md",
}
OUTPUT_KEY_FIELDS = (
    "blind_output_id", "repeat_case_id", "incident_id", "condition_code",
    "repeat_index", "prompt_sha256", "context_sha256", "output_sha256",
    "response_id", "model_id", "source_result_path",
)
BLIND_MANIFEST_FIELDS = (
    "blind_output_id", "repeat_case_id", "repeat_index", "input_path",
    "input_sha256",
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


def _write_csv(path, fields, rows):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="raise")
        writer.writeheader()
        writer.writerows(rows)


def _read_selection(path):
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    if len(rows) != 6:
        raise ValueError("Repeat selection must contain exactly six cases")
    seen = set()
    for row in rows:
        repeat_id = row.get("repeat_case_id", "")
        if not repeat_id or repeat_id in seen:
            raise ValueError("Repeat selection has a missing or duplicate repeat_case_id")
        seen.add(repeat_id)
        if row.get("repeat_count_per_condition") != str(REPEAT_COUNT):
            raise ValueError(f"Unexpected repeat count for {repeat_id}")
    return rows


def prepare_repeatability(*, selection_path=DEFAULT_SELECTION,
                          output_key_path=DEFAULT_OUTPUT_KEY,
                          output_root=DEFAULT_OUTPUT_ROOT):
    """Write blinded copies and coordinator key for 5 × 6 × 2 model calls."""
    output_root = Path(output_root).expanduser().resolve()
    system_runs_root = (PROJECT_ROOT / "system_runs").resolve()
    if output_root.parent != system_runs_root:
        raise ValueError("Output root must be a direct child of system_runs")
    if output_root.exists():
        raise ValueError("Output root already exists; refusing to overwrite")

    selection = _read_selection(selection_path)
    with Path(output_key_path).open(newline="", encoding="utf-8-sig") as handle:
        baseline_key = list(csv.DictReader(handle))
    existing_ids = {row.get("blind_output_id", "") for row in baseline_key}
    if "" in existing_ids:
        raise ValueError("Existing blind output key contains an empty output ID")

    prompt_hashes = {
        condition: _file_hash(PROJECT_ROOT / prompt_path)
        for condition, prompt_path in CONDITIONS.items()
    }
    temp_root = Path(tempfile.mkdtemp(prefix=".mt6-repeat-prepare-", dir=system_runs_root))
    try:
        key_rows = []
        blind_rows = []
        records = []
        created_ids = set()

        for case in selection:
            repeat_id = case["repeat_case_id"]
            case_directory = case["case_directory"]
            incident_id = case["incident_id"]
            context_path = PROJECT_ROOT / "system_runs/investigations-02" / case_directory / "context.json"
            original_bytes = context_path.read_bytes()
            source_context = json.loads(original_bytes)
            metadata = source_context.get("incident_metadata", {})
            if metadata.get("incident_id") != incident_id:
                raise ValueError(f"Incident ID mismatch in repeat case {repeat_id}")

            condition_inputs = {
                "GROUNDED_RAW": deepcopy(source_context),
                "PURE_LLM": build_pure_input(source_context),
            }
            case_outputs = []
            for condition, model_input in condition_inputs.items():
                for repeat_index in range(1, REPEAT_COUNT + 1):
                    seed = f"{repeat_id}|{condition}|{repeat_index}|mt6-repeat-v1"
                    blind_id = "RP-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16].upper()
                    if blind_id in existing_ids or blind_id in created_ids:
                        raise ValueError(f"Blind output ID collision: {blind_id}")
                    created_ids.add(blind_id)

                    input_hash = _canonical_hash(model_input)
                    input_dir = temp_root / "blinded_inputs" / blind_id
                    _write_json(input_dir / "input.json", model_input)
                    if condition == "PURE_LLM":
                        event_id_map = {
                            f"EVT-{index:04d}": event["event_id"]
                            for index, event in enumerate(source_context["source_events"], start=1)
                        }
                        _write_json(
                            temp_root / "coordinator/event_id_maps" / f"{blind_id}.json",
                            event_id_map,
                        )

                    input_relative = (
                        Path("system_runs/mt6-repeatability-01")
                        / "blinded_inputs" / blind_id / "input.json"
                    ).as_posix()
                    blind_rows.append({
                        "blind_output_id": blind_id,
                        "repeat_case_id": repeat_id,
                        "repeat_index": repeat_index,
                        "input_path": input_relative,
                        "input_sha256": input_hash,
                    })
                    key_rows.append({
                        "blind_output_id": blind_id,
                        "repeat_case_id": repeat_id,
                        "incident_id": incident_id,
                        "condition_code": condition,
                        "repeat_index": repeat_index,
                        "prompt_sha256": prompt_hashes[condition],
                        "context_sha256": input_hash,
                        "output_sha256": "",
                        "response_id": "",
                        "model_id": "",
                        "source_result_path": "",
                    })
                    case_outputs.append({
                        "blind_output_id": blind_id,
                        "condition_code": condition,
                        "repeat_index": repeat_index,
                        "input_path": input_relative,
                        "input_sha256": input_hash,
                        "status": "prepared",
                    })
            records.append({
                "repeat_case_id": repeat_id,
                "incident_id": incident_id,
                "case_directory": case_directory,
                "context_path": context_path.relative_to(PROJECT_ROOT).as_posix(),
                "context_sha256": hashlib.sha256(original_bytes).hexdigest(),
                "profile": case.get("profile", ""),
                "outputs": case_outputs,
            })
            if _file_hash(context_path) != hashlib.sha256(original_bytes).hexdigest():
                raise ValueError(f"Source context changed while preparing {repeat_id}")

        if len(key_rows) != 60:
            raise ValueError(f"Expected 60 inputs, prepared {len(key_rows)}")
        _write_csv(temp_root / "blinded_input_manifest.csv", BLIND_MANIFEST_FIELDS, blind_rows)
        _write_csv(temp_root / "coordinator/repeat_output_key.csv", OUTPUT_KEY_FIELDS, key_rows)
        _write_json(temp_root / "coordinator/repeat_manifest.json", {
            "workflow": "mt6_repeatability_preparation",
            "case_count": len(selection),
            "repeat_count_per_condition": REPEAT_COUNT,
            "condition_codes": list(CONDITIONS),
            "prepared_input_count": len(key_rows),
            "live_api_called": False,
            "ground_truth_in_model_inputs": False,
            "inputs_only": True,
            "cases": records,
        })
        (temp_root / "README.md").write_text(
            "# MT6 repeatability inputs\n\n"
            "Prepared offline for six selected cases, five repeats per condition, and "
            "PURE_LLM/GROUNDED_RAW: 60 input copies total. Each repeat reuses the same "
            "saved context and condition prompt; only the API generation is independent. "
            "No Ground Truth is included in model inputs. Existing baseline outputs are "
            "unchanged. No model/API call has been made. Keep `coordinator/` private "
            "until blind scoring is locked. Every new API request requires approval.\n",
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
        "case_count": len(selection),
        "repeat_count_per_condition": REPEAT_COUNT,
        "condition_count": len(CONDITIONS),
        "input_count": len(key_rows),
        "live_api_called": False,
        "output_root": output_root.relative_to(PROJECT_ROOT).as_posix(),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Prepare repeatability inputs offline; this command never calls a model/API."
    )
    parser.add_argument("--selection", default=str(DEFAULT_SELECTION))
    parser.add_argument("--output-key", default=str(DEFAULT_OUTPUT_KEY))
    parser.add_argument("--output-root", default=str(DEFAULT_OUTPUT_ROOT))
    args = parser.parse_args(argv)
    result = prepare_repeatability(
        selection_path=args.selection, output_key_path=args.output_key,
        output_root=args.output_root,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
