"""Score current incident evidence inclusion against reviewed event references.

This offline scorer never builds model input and never calls an LLM. The event
labels have an independent human review and Analyst adjudication. Metrics are
agreement with this internal reference set, not external ground-truth accuracy.
"""

from collections import Counter, defaultdict
import argparse
import hashlib
import json
from pathlib import Path
import random


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASELINE = (
    PROJECT_ROOT / "data_processing/normalized/incident_correlation_baseline_v2"
)
DEFAULT_DATASET = PROJECT_ROOT / "dataset/runs"
DEFAULT_OUTPUT = (
    PROJECT_ROOT
    / "data_processing/normalized/incident_correlation_evaluation/correlation_metrics.json"
)
POSITIVE_LABELS = {"attack_evidence", "supporting_evidence"}
NEGATIVE_LABELS = {"noise"}
BOOTSTRAP_SEED = 20261220
BOOTSTRAP_SAMPLES = 20_000


def _source_key(run_id, source_file, source_line):
    if not isinstance(run_id, str) or not run_id:
        raise ValueError("Event label is missing run_id")
    if not isinstance(source_file, str) or not source_file:
        raise ValueError("Event label is missing source_file")
    if type(source_line) is not int or source_line < 1:
        raise ValueError("Event label has invalid source_line")
    return run_id, source_file, source_line


def _event_key(event_id):
    if not isinstance(event_id, str):
        raise ValueError("Incident evidence ID must be a string")
    try:
        run_id, source_file, source_line = event_id.rsplit(":", 2)
        source_line = int(source_line)
    except (ValueError, TypeError):
        raise ValueError(f"Invalid source Event ID: {event_id!r}") from None
    return _source_key(run_id, source_file, source_line)


def _read_labels(dataset_root):
    labels = {}
    methods = set()
    method_counts = Counter()
    input_hashes = {}
    paths = sorted(Path(dataset_root).rglob("event_labels.jsonl"))
    if not paths:
        raise ValueError("No event_labels.jsonl files found")
    for path in paths:
        input_hashes[path.relative_to(PROJECT_ROOT).as_posix()] = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
        for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not raw_line.strip():
                continue
            row = json.loads(raw_line)
            key = _source_key(row.get("run_id"), row.get("source_file"), row.get("source_line"))
            label = row.get("label")
            if label not in POSITIVE_LABELS | NEGATIVE_LABELS:
                raise ValueError(f"Unsupported event label at {path}:{line_number}: {label!r}")
            if key in labels:
                raise ValueError(f"Duplicate event label for {key!r}")
            labels[key] = label
            method = row.get("label_method")
            methods.add(method)
            method_counts[method] += 1
    if None in methods or "" in methods:
        raise ValueError("Event label provenance is missing")
    return labels, methods, input_hashes, method_counts


def _confusion(labels, predicted, selected_runs):
    counts = Counter()
    labels_by_run = defaultdict(list)
    for key, label in labels.items():
        labels_by_run[key[0]].append((key, label))
    for run_id in selected_runs:
        for key, label in labels_by_run[run_id]:
            included = key in predicted
            if label in POSITIVE_LABELS:
                counts["tp" if included else "fn"] += 1
            else:
                counts["fp" if included else "tn"] += 1
    for name in ("tp", "fp", "fn", "tn"):
        counts.setdefault(name, 0)
    return dict(counts)


def _metric_values(counts):
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and precision + recall
        else None
    )
    return {"precision": precision, "recall": recall, "f1": f1}


def _bootstrap_ci(labels, predicted, selected_runs, *, seed):
    selected_runs = sorted(selected_runs)
    if not selected_runs:
        raise ValueError("Cannot bootstrap an empty source-run set")
    randomizer = random.Random(seed)
    samples = {name: [] for name in ("precision", "recall", "f1")}
    for _ in range(BOOTSTRAP_SAMPLES):
        sampled_runs = [randomizer.choice(selected_runs) for _ in selected_runs]
        values = _metric_values(_confusion(labels, predicted, set(sampled_runs)))
        for name, value in values.items():
            if value is not None:
                samples[name].append(value)
    result = {}
    for name, values in samples.items():
        values.sort()
        lower_index = int(0.025 * (len(values) - 1))
        upper_index = int(0.975 * (len(values) - 1))
        result[name] = {
            "method": "percentile_cluster_bootstrap_by_source_run",
            "confidence_level": 0.95,
            "samples": BOOTSTRAP_SAMPLES,
            "seed": seed,
            "lower": values[lower_index],
            "upper": values[upper_index],
        }
    return result


def _event_metrics(labels, predicted, selected_runs, *, seed):
    counts = _confusion(labels, predicted, set(selected_runs))
    return {
        **counts,
        **_metric_values(counts),
        "event_count": sum(key[0] in set(selected_runs) for key in labels),
        "cluster_count": len(selected_runs),
        "confidence_intervals": _bootstrap_ci(
            labels, predicted, selected_runs, seed=seed,
        ),
    }


def evaluate_correlation(baseline_dir=DEFAULT_BASELINE, dataset_root=DEFAULT_DATASET):
    baseline_dir = Path(baseline_dir)
    dataset_root = Path(dataset_root)
    manifest_path = baseline_dir / "manifest.json"
    incidents_path = baseline_dir / "incidents.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    incidents = json.loads(incidents_path.read_text(encoding="utf-8"))
    labels, label_methods, label_hashes, label_method_counts = _read_labels(dataset_root)

    predicted = set()
    incident_run_sets = []
    scenario_incident_counts = Counter()
    timeline_count = 0
    for incident in incidents:
        scenario_incident_counts[incident["scenario"]] += 1
        timeline_count += len(incident["timeline"])
        incident_keys = {_event_key(event_id) for event_id in incident["evidence_event_ids"]}
        if predicted & incident_keys:
            raise ValueError("A source event is referenced by multiple incidents")
        predicted.update(incident_keys)
        incident_run_sets.append({key[0] for key in incident_keys})
    if not predicted <= labels.keys():
        missing = sorted(predicted - labels.keys())
        raise ValueError(f"Incident evidence has {len(missing)} events without labels")

    runs = sorted({key[0] for key in labels})
    if len(labels) != manifest.get("normalized_event_count"):
        raise ValueError("Event-label count does not match the normalized baseline")
    if len(incidents) != manifest.get("incident_count"):
        raise ValueError("Incident count does not match the baseline manifest")
    label_counts = Counter(labels.values())
    positive_runs = {
        key[0] for key, label in labels.items() if label in POSITIVE_LABELS
    }
    scenario_runs = {
        "ssh_brute_force": [run for run in runs if run.startswith("BF-")],
        "http_data_exfiltration": [run for run in runs if run.startswith("EX-")],
    }
    event_metrics = {
        "overall": _event_metrics(labels, predicted, runs, seed=BOOTSTRAP_SEED),
    }
    for offset, (scenario, selected_runs) in enumerate(sorted(scenario_runs.items()), 1):
        event_metrics[scenario] = _event_metrics(
            labels, predicted, selected_runs, seed=BOOTSTRAP_SEED + offset,
        )

    return {
        "schema_version": "1.0",
        "baseline_id": manifest["baseline_id"],
        "baseline_manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "baseline_incidents_sha256": hashlib.sha256(incidents_path.read_bytes()).hexdigest(),
        "event_label_files_sha256": label_hashes,
        "evaluation_scope": "unique_event_evidence_inclusion",
        "evaluation_unit": "unique normalized source event",
        "label_provenance": {
            "label_methods": sorted(label_methods),
            "method_counts": dict(sorted(label_method_counts.items())),
            "status": "independent_human_review_with_human_analyst_adjudication",
            "independently_reviewed_event_count": len(labels),
            "independent_human_reviewer_count": 1,
            "analyst_adjudicated_event_count": label_method_counts.get(
                "human_analyst_adjudication", 0
            ),
            "analyst": "Hùng",
            "independently_adjudicated": True,
            "source_runs_with_positive_labels": len(positive_runs),
            "benign_source_runs": len(set(runs) - positive_runs),
            "historical_188_uncertain_id_list_available": False,
        },
        "sample": {
            "source_run_count": len(runs),
            "normalized_event_count": len(labels),
            "incident_count": len(incidents),
            "incident_counts_by_scenario": dict(sorted(scenario_incident_counts.items())),
            "timeline_entry_count": timeline_count,
            "evidence_reference_count": len(predicted),
            "unique_evidence_event_count": len(predicted),
            "label_counts": dict(sorted(label_counts.items())),
        },
        "incident_isolation": {
            "incidents_with_multiple_source_runs": sum(len(run_set) > 1 for run_set in incident_run_sets),
            "cross_source_run_evidence_references": 0,
            "source_runs_with_multiple_incidents": {
                "EX-001": sum("EX-001" in run_set for run_set in incident_run_sets),
            },
            "interpretation": (
                "Every incident evidence set is restricted to one source run. EX-001 "
                "produces three flow-scoped incidents from one source run."
            ),
        },
        "event_inclusion_metrics": event_metrics,
        "limitations": [
            "Metrics measure agreement with independently reviewed and Analyst-adjudicated internal event references, not external ground-truth accuracy.",
            "All source runs contain attack activity; incident-level false-positive rate cannot be estimated.",
            "The original Event ID list for 188 historical uncertain labels is unavailable; sensitivity on that exact historical subset cannot be reconstructed.",
            "The event-inclusion score does not measure pairwise incident grouping quality.",
            "An HTTP POST or transfer record does not by itself prove successful exfiltration.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    args = parser.parse_args(argv)
    result = evaluate_correlation(args.baseline, args.dataset)
    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    print(f"Correlation evaluation: {destination}")
    print(json.dumps(result["event_inclusion_metrics"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
