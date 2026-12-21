"""Prepare one scenario-blind evaluation input set without reading labels/API."""

import hashlib
import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
RUN_ROOT = PROJECT_ROOT / "system_runs/investigations-01"
EVALUATION_ROOT = PROJECT_ROOT / "investigation/evaluation/evaluation_results/final"


def _canonical_hash(value):
    serialized = json.dumps(
        value, sort_keys=True, ensure_ascii=False, allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def _write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def prepare_p0_contexts(run_root=RUN_ROOT):
    run_root = Path(run_root)
    run_manifest_path = run_root / "manifest.json"
    if not run_manifest_path.is_file():
        raise FileNotFoundError(f"Missing current system run: {run_manifest_path}")
    run_manifest = json.loads(run_manifest_path.read_text(encoding="utf-8"))
    if run_manifest.get("implementation_version") != "integrated-4.3":
        raise ValueError("P0 inputs require the current integrated-4.3 run")
    if run_manifest.get("status") != "ready":
        raise ValueError("P0 inputs require a ready system run")
    if run_manifest.get("scenario_blind") is not True:
        raise ValueError("P0 inputs require canonical scenario-blind run contexts")

    output_root = EVALUATION_ROOT / "inputs"
    coordinator_root = EVALUATION_ROOT / "coordinator" / "scenario_blind_aliases"
    manifest_path = EVALUATION_ROOT / "input_manifest.json"
    if output_root.exists() or coordinator_root.exists() or manifest_path.exists():
        raise FileExistsError("P0 evaluation inputs already exist; refusing to overwrite")

    run_entries = run_manifest.get("incidents", {})
    if run_manifest.get("incident_count") != len(run_entries):
        raise ValueError("System run incident count does not match its manifest")
    records = []
    output_root.mkdir(parents=True)
    try:
        for model_incident_id, run_entry in sorted(
                run_entries.items(), key=lambda pair: pair[1]["folder"]):
            incident_name = run_entry["folder"]
            source_context_path = run_root / incident_name / "context.json"
            source_alias_path = (
                run_root / "coordinator" / "scenario_blind_aliases"
                / f"{incident_name}.json"
            )
            if not source_context_path.is_file() or not source_alias_path.is_file():
                raise FileNotFoundError(
                    f"Canonical context or coordinator map is missing: {incident_name}")
            context_bytes = source_context_path.read_bytes()
            context = json.loads(context_bytes)
            alias_map = json.loads(source_alias_path.read_text(encoding="utf-8"))
            if _canonical_hash(context) != run_entry["context_sha256"]:
                raise ValueError(f"Canonical context hash mismatch: {incident_name}")
            if context.get("incident_metadata", {}).get("incident_id") != model_incident_id:
                raise ValueError(f"Canonical context ID mismatch: {incident_name}")
            if context.get("policy", {}).get("scenario_blind_evaluation") is not True:
                raise ValueError(f"Canonical context is not scenario blind: {incident_name}")
            original_incident_id = alias_map.get("incident_ids", {}).get(model_incident_id)
            if not original_incident_id:
                raise ValueError(f"Coordinator incident map is incomplete: {incident_name}")
            event_aliases = alias_map.get("event_ids", {})
            if (set(event_aliases) != set(context.get("evidence_event_ids", []))
                    or len(set(event_aliases.values())) != len(event_aliases)):
                raise ValueError(f"Coordinator evidence map is incomplete: {incident_name}")

            context_path = output_root / incident_name / "context.json"
            alias_path = coordinator_root / f"{incident_name}.json"
            context_path.parent.mkdir(parents=True, exist_ok=True)
            context_path.write_bytes(context_bytes)
            _write_json(alias_path, alias_map)
            records.append({
                "incident_id": original_incident_id,
                "model_incident_id": model_incident_id,
                "incident_folder": incident_name,
                "input_path": context_path.relative_to(PROJECT_ROOT).as_posix(),
                "input_sha256": hashlib.sha256(context_path.read_bytes()).hexdigest(),
                "alias_map_path": alias_path.relative_to(PROJECT_ROOT).as_posix(),
                "alias_map_sha256": hashlib.sha256(alias_path.read_bytes()).hexdigest(),
                "scenario_in_context": "scenario" in context["incident_metadata"],
                "source_event_count": len(context["source_events"]),
                "knowledge_document_count": len(
                    context["knowledge_context"]["knowledge_documents"]
                ),
            })

        if len(records) != len(run_entries):
            raise ValueError("Not every system-run incident received a blind context")
        if any(record["scenario_in_context"] for record in records):
            raise ValueError("Scenario label leaked into one or more model contexts")
        manifest = {
            "schema_version": "1.0",
            "run_id": run_manifest["run_id"],
            "workflow": "p0_scenario_blind_context_preparation",
            "artifact_root": EVALUATION_ROOT.relative_to(PROJECT_ROOT).as_posix(),
            "source_run_manifest_sha256": hashlib.sha256(
                run_manifest_path.read_bytes()
            ).hexdigest(),
            "incident_count": len(records),
            "scenario_blind": True,
            "ground_truth_used": False,
            "api_called": False,
            "records": records,
        }
        _write_json(manifest_path, manifest)
        return manifest
    except Exception:
        # Only remove files this function created during the failed preparation.
        import shutil
        shutil.rmtree(output_root, ignore_errors=True)
        shutil.rmtree(coordinator_root, ignore_errors=True)
        if manifest_path.exists():
            manifest_path.unlink()
        raise


if __name__ == "__main__":
    result = prepare_p0_contexts()
    print(f"Scenario-blind contexts: {result['incident_count']}")
    print(f"Ground Truth used: {result['ground_truth_used']}")
    print(f"API called: {result['api_called']}")
