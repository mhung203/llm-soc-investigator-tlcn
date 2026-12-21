"""Rebuild a versioned normalized/correlation baseline from raw SOC logs.

This script reads only alerts.json, archives.json and suricata_eve.json.
It does not open event labels or Ground Truth files and never overwrites an
existing baseline directory.
"""

import re
from hashlib import sha256
from pathlib import Path

from correlation.incident_audit import audit_incident_evidence
from data_processing.classify_events import process_file
from data_processing.merge_events import merge_events
from data_processing.normalize_suricata import normalize_file as normalize_suricata
from data_processing.normalize_wazuh import normalize_file as normalize_wazuh
from investigation.runtime.core.context_builder import load_source_events
from soc.pipeline import (
    PROJECT,
    correlate_normalized_events,
    now,
    schema_check,
    write_json,
)


DATASET = PROJECT / "dataset" / "runs"
BASELINE = PROJECT / "data_processing" / "normalized" / "incident_correlation_baseline_v2"
LOG_NAMES = ("alerts.json", "archives.json", "suricata_eve.json")


def source_directory(group, run_id):
    path = DATASET / group / run_id
    if run_id == "EX-001":
        path = path / "retry-01"
    return path


def _hash(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def _implementation_hashes():
    paths = (
        "scripts/rebuild_versioned_baseline.py",
        "data_processing/normalize_wazuh.py",
        "data_processing/normalize_suricata.py",
        "data_processing/merge_events.py",
        "data_processing/classify_events.py",
        "data_processing/normalized_schema.json",
        "data_processing/correlation_key_config.json",
        "correlation/common.py",
        "correlation/engine.py",
        "correlation/ssh_rules.py",
        "correlation/http_rules.py",
        "correlation/incident_builder.py",
        "correlation/incident_schema.json",
    )
    return {name: _hash(PROJECT / name) for name in paths}


def rebuild():
    if BASELINE.exists():
        raise FileExistsError(f"Refusing to overwrite versioned baseline: {BASELINE}")

    BASELINE.mkdir(parents=True)
    manifest = {
        "schema_version": "1.0",
        "baseline_id": "incident_correlation_baseline_v2",
        "mode": "raw_to_normalized_to_correlation",
        "created_at": now(),
        "updated_at": now(),
        "status": "preparing",
        "ground_truth_used": False,
        "source_run_count": 0,
        "normalized_event_count": 0,
        "incident_count": 0,
        "inputs": [],
        "files_sha256": _implementation_hashes(),
    }
    write_json(BASELINE / "manifest.json", manifest)

    try:
        run_summaries = []
        for group, prefix in (("brute_force", "BF"), ("data_exfiltration", "EX")):
            run_ids = sorted(
                path.name for path in (DATASET / group).iterdir()
                if path.is_dir() and re.fullmatch(rf"{prefix}-\d{{3}}", path.name)
            )
            for run_id in run_ids:
                source = source_directory(group, run_id)
                if not source.is_dir():
                    raise FileNotFoundError(f"Missing raw source directory: {source}")
                destination = BASELINE / run_id
                destination.mkdir()
                counts = {}
                for name in LOG_NAMES:
                    path = source / name
                    if not path.is_file():
                        if name == "suricata_eve.json":
                            continue
                        raise FileNotFoundError(f"Missing required source log: {path}")
                    manifest["inputs"].append({"path": str(path), "sha256": _hash(path)})
                    if name == "suricata_eve.json":
                        count, skipped = normalize_suricata(
                            path, destination / "suricata_eve.jsonl", run_id)
                        counts["suricata"] = count
                    else:
                        source_name = name.removesuffix(".json")
                        count, skipped = normalize_wazuh(
                            path, destination / f"wazuh_{source_name}.jsonl",
                            source_name, run_id)
                        counts[f"wazuh_{source_name}"] = count
                    if skipped:
                        raise ValueError(f"{run_id}: skipped {skipped} rows from {name}")

                merged_path = destination / "merged_events.jsonl"
                merge_events(destination, merged_path)
                classified_path = destination / "classified_events.jsonl"
                process_file(merged_path, classified_path)
                merged_count = sum(1 for line in merged_path.read_text(encoding="utf-8").splitlines() if line.strip())
                classified_count = sum(1 for line in classified_path.read_text(encoding="utf-8").splitlines() if line.strip())
                if merged_count != classified_count:
                    raise ValueError(f"{run_id}: merged/classified event count mismatch")
                run_summaries.append({
                    "run_id": run_id,
                    "scenario_source": group,
                    "normalized_counts": counts,
                    "merged_count": merged_count,
                    "classified_count": classified_count,
                    "status": "PASS",
                })

        if len(run_summaries) != 20:
            raise ValueError(f"Expected 20 source runs, found {len(run_summaries)}")

        events = load_source_events(BASELINE)
        for event in events.values():
            schema_check(event, "data_processing/normalized_schema.json")
        correlation, incidents, unresolved = correlate_normalized_events(events)
        for incident in incidents:
            schema_check(incident, "correlation/incident_schema.json")

        write_json(BASELINE / "correlation.json", correlation)
        write_json(BASELINE / "incidents.json", incidents)
        write_json(BASELINE / "unresolved_evidence.json", unresolved)
        write_json(BASELINE / "evidence_audit.json",
                   audit_incident_evidence(incidents, events))
        write_json(BASELINE / "batch_summary.json", {
            "source_run_count": len(run_summaries),
            "normalized_event_count": len(events),
            "incident_count": len(incidents),
            "incidents_by_scenario": {
                scenario: sum(item["scenario"] == scenario for item in incidents)
                for scenario in ("ssh_brute_force", "http_data_exfiltration")
            },
            "runs": run_summaries,
        })
        manifest.update(
            status="ready",
            updated_at=now(),
            source_run_count=len(run_summaries),
            normalized_event_count=len(events),
            incident_count=len(incidents),
        )
    except Exception as error:
        manifest.update(
            status="failed",
            updated_at=now(),
            error_type=type(error).__name__,
            error=str(error),
        )
        write_json(BASELINE / "manifest.json", manifest)
        raise

    write_json(BASELINE / "manifest.json", manifest)
    print(f"Baseline directory: {BASELINE}")
    print(f"Source runs: {manifest['source_run_count']}")
    print(f"Normalized events: {manifest['normalized_event_count']}")
    print(f"Incidents: {manifest['incident_count']}")


if __name__ == "__main__":
    rebuild()
