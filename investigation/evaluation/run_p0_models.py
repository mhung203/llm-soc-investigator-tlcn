"""Run the paired, scenario-blind LLM conditions for the single P0 evaluation."""

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from investigation.runtime.core.evidence_validator import validate_investigation_output
from investigation.runtime.llm_grounded.llm_client import investigate


PROJECT_ROOT = Path(__file__).resolve().parents[2]
RUN_ROOT = PROJECT_ROOT / "system_runs/investigations-01"
EVALUATION_ROOT = PROJECT_ROOT / "investigation/evaluation/evaluation_results/final"
CONDITIONS = ("PURE_LLM", "GROUNDED_RAW")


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


def build_condition_context(context, condition):
    """Keep every field equal except whether retrieved KB documents are present."""
    if condition not in CONDITIONS:
        raise ValueError(f"Unsupported P0 condition: {condition}")
    if not isinstance(context, dict):
        raise ValueError("Model context must be an object")
    metadata = context.get("incident_metadata")
    knowledge = context.get("knowledge_context")
    if not isinstance(metadata, dict) or not isinstance(knowledge, dict):
        raise ValueError("Scenario-blind context is missing required sections")
    if "scenario" in metadata or context.get("policy", {}).get("scenario_blind_evaluation") is not True:
        raise ValueError("Model input is not scenario-blind")

    result = deepcopy(context)
    if condition == "PURE_LLM":
        result["knowledge_context"] = {
            "schema_version": knowledge.get("schema_version", "2.0"),
            "incident_id": metadata["incident_id"],
            "observed_event_types": deepcopy(knowledge.get("observed_event_types", [])),
            "document_count": 0,
            "knowledge_documents": [],
            "retrieval_query": {
                "objective": "Review observed events, missing information, and contradictions.",
                "event_types": deepcopy(knowledge.get("observed_event_types", [])),
                "top_k": knowledge.get("retrieval_query", {}).get("top_k", 2),
                "candidate_count": 0,
                "selected_ids": [],
                "semantic_relevance_independently_evaluated": False,
            },
            "policy": deepcopy(knowledge.get("policy", {})),
        }
    return result


def prepare_model_requests(run_root=RUN_ROOT, evaluation_root=EVALUATION_ROOT):
    run_root = Path(run_root)
    evaluation_root = Path(evaluation_root)
    manifest_path = evaluation_root / "input_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing prepared P0 input manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("scenario_blind") is not True or manifest.get("ground_truth_used") is not False:
        raise ValueError("P0 model inputs must be scenario-blind and Ground-Truth-free")
    source_manifest_path = run_root / "manifest.json"
    if (not source_manifest_path.is_file()
            or hashlib.sha256(source_manifest_path.read_bytes()).hexdigest()
            != manifest.get("source_run_manifest_sha256")):
        raise ValueError("P0 inputs do not match the current system run manifest")
    requests = []
    for record in manifest.get("records", []):
        context_path = PROJECT_ROOT / record["input_path"]
        context_bytes = context_path.read_bytes()
        if hashlib.sha256(context_bytes).hexdigest() != record["input_sha256"]:
            raise ValueError(f"Prepared P0 input hash mismatch: {record['input_path']}")
        context = json.loads(context_bytes)
        for condition in CONDITIONS:
            model_context = build_condition_context(context, condition)
            requests.append({
                "incident_folder": record["incident_folder"],
                "condition": condition,
                "context": model_context,
                "context_sha256": _canonical_hash(model_context),
                "input_bytes": len(json.dumps(
                    model_context, ensure_ascii=False, allow_nan=False,
                ).encode("utf-8")),
            })
    if len(requests) != 2 * manifest.get("incident_count", 0):
        raise ValueError("Prepared model request count does not match P0 case count")
    return requests, manifest


def preview_p0_models(run_root=RUN_ROOT, evaluation_root=EVALUATION_ROOT):
    requests, manifest = prepare_model_requests(run_root, evaluation_root)
    return {
        "run_id": manifest["run_id"],
        "incident_count": manifest["incident_count"],
        "conditions": list(CONDITIONS),
        "request_count": len(requests),
        "requests_by_condition": {
            condition: sum(request["condition"] == condition for request in requests)
            for condition in CONDITIONS
        },
        "model": json.loads(
            (PROJECT_ROOT / "investigation/runtime/llm_grounded/llm_config.json")
            .read_text(encoding="utf-8")
        )["model"],
        "prompt_schema_shared": True,
        "scenario_blind": True,
        "ground_truth_used": False,
        "api_called": False,
        "input_bytes_total": sum(request["input_bytes"] for request in requests),
        "largest_input_bytes": max(request["input_bytes"] for request in requests),
    }


def run_p0_models(run_root=RUN_ROOT, *, live=False, evaluation_root=EVALUATION_ROOT):
    if live is not True:
        raise ValueError("Live P0 model run requires explicit live=True")
    run_root = Path(run_root)
    evaluation_root = Path(evaluation_root)
    output_root = evaluation_root / "model_outputs"
    requests, input_manifest = prepare_model_requests(run_root, evaluation_root)
    input_manifest_path = evaluation_root / "input_manifest.json"
    input_manifest_sha256 = hashlib.sha256(input_manifest_path.read_bytes()).hexdigest()
    run_manifest_path = output_root / "run_manifest.json"
    if run_manifest_path.exists():
        run_manifest = json.loads(run_manifest_path.read_text(encoding="utf-8"))
        if run_manifest.get("input_manifest_sha256") != input_manifest_sha256:
            raise ValueError("Existing P0 outputs belong to a different input manifest")
        if (run_manifest.get("request_count") != len(requests)
                or run_manifest.get("conditions") != list(CONDITIONS)):
            raise ValueError("Existing P0 output manifest has incompatible request settings")
        if run_manifest.get("status") not in {"running", "failed", "partial"}:
            raise FileExistsError(f"P0 model batch is not resumable: {run_manifest.get('status')}")
        failures = list(run_manifest.get("failures", []))
        if run_manifest.get("failure"):
            failures.append(run_manifest.pop("failure"))
        run_manifest["failures"] = failures
    else:
        if output_root.exists() and any(output_root.iterdir()):
            raise FileExistsError(f"P0 model output folder is not empty: {output_root}")
        output_root.mkdir(parents=True, exist_ok=True)
        run_manifest = {
            "schema_version": "1.0",
            "run_id": input_manifest["run_id"],
            "workflow": "single_p0_paired_model_evaluation",
            "artifact_root": evaluation_root.relative_to(PROJECT_ROOT).as_posix(),
            "input_manifest_path": input_manifest_path.relative_to(PROJECT_ROOT).as_posix(),
            "status": "running",
            "request_count": len(requests),
            "completed_count": 0,
            "failed_count": 0,
            "automatic_retry": False,
            "conditions": list(CONDITIONS),
            "input_manifest_sha256": input_manifest_sha256,
            "api_called": True,
            "outputs": [],
            "failures": [],
        }

    completed_keys = {
        (item["condition"], item["incident_folder"])
        for item in run_manifest.get("outputs", [])
    }
    failed_keys = {
        (item["condition"], item["incident_folder"])
        for item in run_manifest.get("failures", [])
    }
    if completed_keys & failed_keys:
        raise ValueError("A P0 request is marked both completed and failed")
    run_manifest["completed_count"] = len(completed_keys)
    run_manifest["failed_count"] = len(failed_keys)
    run_manifest["status"] = "running"
    _write_json(run_manifest_path, run_manifest)

    for request in requests:
        request_key = (request["condition"], request["incident_folder"])
        if request_key in completed_keys or request_key in failed_keys:
            continue
        folder = output_root / request["condition"] / request["incident_folder"]
        if folder.exists() and any(folder.iterdir()):
            failure = {
                "condition": request["condition"],
                "incident_folder": request["incident_folder"],
                "error_type": "partial_output_artifact",
                "message": "Output files exist without a completed manifest record; request was not repeated.",
            }
            run_manifest["failures"].append(failure)
            failed_keys.add(request_key)
            run_manifest["failed_count"] = len(failed_keys)
            _write_json(run_manifest_path, run_manifest)
            continue
        try:
            response = investigate(request["context"], allow_live=True)
            validation = validate_investigation_output(
                request["context"], response["result"],
            )
            result_path = folder / "result.json"
            _write_json(result_path, response["result"])
            _write_json(folder / "run_metadata.json", response["run_metadata"])
            _write_json(folder / "posthoc_validation.json", validation)
            record = {
                "condition": request["condition"],
                "incident_folder": request["incident_folder"],
                "result_path": result_path.relative_to(PROJECT_ROOT).as_posix(),
                "validation_path": (folder / "posthoc_validation.json").relative_to(PROJECT_ROOT).as_posix(),
                "run_metadata_path": (folder / "run_metadata.json").relative_to(PROJECT_ROOT).as_posix(),
                "context_sha256": request["context_sha256"],
                "result_sha256": hashlib.sha256(result_path.read_bytes()).hexdigest(),
                "status": "completed",
                "posthoc_validation_is_not_model_feedback": True,
            }
            run_manifest["completed_count"] += 1
            completed_keys.add(request_key)
        except Exception as error:
            failure = {
                "condition": request["condition"],
                "incident_folder": request["incident_folder"],
                "error_type": type(error).__name__,
                "message": str(error),
            }
            run_manifest["failures"].append(failure)
            failed_keys.add(request_key)
            run_manifest["failed_count"] = len(failed_keys)
            _write_json(run_manifest_path, run_manifest)
            continue
        run_manifest["outputs"].append(record)
        _write_json(run_manifest_path, run_manifest)

    outputs_by_incident = {}
    for output in run_manifest["outputs"]:
        outputs_by_incident.setdefault(output["incident_folder"], set()).add(output["condition"])
    run_manifest["paired_incident_count"] = sum(
        set(CONDITIONS).issubset(conditions) for conditions in outputs_by_incident.values()
    )
    run_manifest["unpaired_outputs"] = [
        {"incident_folder": incident, "completed_conditions": sorted(conditions)}
        for incident, conditions in sorted(outputs_by_incident.items())
        if not set(CONDITIONS).issubset(conditions)
    ]
    accounted = len(completed_keys) + len(failed_keys)
    if accounted == len(requests):
        run_manifest["status"] = "ready" if not failed_keys else "completed_with_failures"
    else:
        run_manifest["status"] = "partial"
    run_manifest["api_called"] = True
    _write_json(run_manifest_path, run_manifest)
    return run_manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", default=str(RUN_ROOT))
    parser.add_argument("--live", action="store_true", help="Send the approved paid model requests")
    args = parser.parse_args(argv)
    if not args.live:
        print(json.dumps(preview_p0_models(args.run_root), ensure_ascii=False, indent=2))
        return
    result = run_p0_models(args.run_root, live=True)
    print(json.dumps({
        key: result[key]
        for key in ("run_id", "status", "request_count", "completed_count", "failed_count")
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
