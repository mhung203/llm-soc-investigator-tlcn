import json
from copy import deepcopy
from pathlib import Path

from knowledge_base.context_builder import build_knowledge_context

PROJECT_ROOT = Path(__file__).resolve().parents[3]

DEFAULT_EVENTS_ROOT = (
    PROJECT_ROOT / "data_processing" / "normalized"
    / "incident_correlation_baseline_v2"
)
DEFAULT_INCIDENTS_PATH = DEFAULT_EVENTS_ROOT / "incidents.json"


def load_incidents(incidents_path=None):
    """Read and validate frozen incident groups."""
    path = (
        Path(incidents_path)
        if incidents_path is not None
        else DEFAULT_INCIDENTS_PATH
    )

    with path.open("r", encoding="utf-8") as f:
        incidents = json.load(f)

    if not isinstance(incidents, list):
        raise ValueError("Incidents must be a JSON list")

    seen_ids = set()

    for index, incident in enumerate(incidents):
        if not isinstance(incident, dict):
            raise ValueError(f"Invalid incident at index {index}")

        incident_id = incident.get("incident_id")

        if not isinstance(incident_id, str) or not incident_id:
            raise ValueError(f"Missing incident_id at index {index}")

        if incident_id in seen_ids:
            raise ValueError(f"Duplicate incident_id: {incident_id}")

        seen_ids.add(incident_id)

    return incidents


def load_source_events(events_root=None):
    """Build a source-event index keyed by original event_id.

    Returns:
        dict[str, dict]: event_id -> normalized source event.

    Raises:
        ValueError: Invalid, missing, or duplicate event IDs.
    """
    root = (
        Path(events_root)
        if events_root is not None
        else DEFAULT_EVENTS_ROOT
    )

    files = sorted(root.glob("*/classified_events.jsonl"))

    if not files:
        raise FileNotFoundError(
            f"No classified event files found in {root}"
        )

    event_index = {}

    for path in files:
        with path.open("r", encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue

                event = json.loads(line)

                if not isinstance(event, dict):
                    raise ValueError(
                        f"Invalid event: {path}:{line_number}"
                    )

                event_id = event.get("event_id")

                if not isinstance(event_id, str) or not event_id:
                    raise ValueError(
                        f"Missing event_id: {path}:{line_number}"
                    )

                if event_id in event_index:
                    raise ValueError(
                        f"Duplicate source event_id: {event_id}"
                    )

                if not event.get("timestamp"):
                    raise ValueError(
                        f"Missing timestamp: {event_id}"
                    )

                if not event.get("security_event_type"):
                    raise ValueError(
                        f"Missing security_event_type: {event_id}"
                    )

                event_index[event_id] = event

    return event_index


def build_investigation_context(incident, source_events, *, objective=None, top_k=2,
                                scenario_blind=False):
    """Build one evidence-separated context without drawing conclusions.

    Only allowlisted fields are copied. Missing or inconsistent references
    raise ValueError; neither input is modified. Existing knowledge retrieval
    provides guidance in a separate field, never incident evidence. Enrichment
    and derived relationships are added to the selected source events only.
    """
    from data_processing.enrichment import observation_groups
    from correlation.evidence_relationships import relationships

    if not isinstance(incident, dict) or not isinstance(source_events, dict):
        raise ValueError("Incident and source_events must be dictionaries")
    if type(scenario_blind) is not bool:
        raise ValueError("scenario_blind must be a boolean")

    for field in ("incident_id", "start_time", "end_time", "correlation_explanation"):
        if not isinstance(incident.get(field), str) or not incident[field].strip():
            raise ValueError(f"Missing or invalid incident field: {field}")
    if incident.get("scenario") not in {"ssh_brute_force", "http_data_exfiltration"}:
        raise ValueError("Unsupported incident scenario")
    if not isinstance(incident.get("entities"), dict):
        raise ValueError("Invalid incident entities")
    limitations = incident.get("limitations")
    if not isinstance(limitations, list) or not all(isinstance(x, str) for x in limitations):
        raise ValueError("Invalid incident limitations")

    def checked_ids(value, label):
        if not isinstance(value, list) or not value:
            raise ValueError(f"Missing or empty {label}")
        if not all(isinstance(x, str) and x.strip() for x in value):
            raise ValueError(f"Invalid Event ID in {label}")
        if len(value) != len(set(value)):
            raise ValueError(f"Duplicate Event ID in {label}")
        return value

    evidence_ids = checked_ids(incident.get("evidence_event_ids"), "evidence_event_ids")
    timeline = incident.get("timeline")
    if not isinstance(timeline, list) or not timeline:
        raise ValueError("Missing or empty timeline")
    timeline_fields = (
        "timestamp", "security_event_type", "role", "event_ids",
        "sshd_pid", "direction", "link_basis",
    )
    copied_timeline = []
    timeline_ids = set()
    for entry in timeline:
        if not isinstance(entry, dict):
            raise ValueError("Invalid timeline entry")
        for field in ("timestamp", "security_event_type"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"Invalid timeline {field}")
        if entry.get("role") not in {"primary", "supporting"}:
            raise ValueError("Invalid timeline role")
        timeline_ids.update(checked_ids(entry.get("event_ids"), "timeline event_ids"))
        copied_timeline.append({k: deepcopy(entry[k]) for k in timeline_fields if k in entry})
    if timeline_ids != set(evidence_ids):
        raise ValueError("Timeline and evidence Event IDs do not match")

    event_fields = (
        "event_id", "original_event_id", "timestamp", "event_type",
        "security_event_type", "source", "source_file", "source_line",
        "src_ip", "dst_ip", "user", "host", "process", "severity",
        "severity_source", "raw_log", "agent_ip", "decoder_name", "rule_id",
        "rule_description", "src_port", "dst_port", "proto", "flow_id",
        "signature_id", "signature", "http_hostname", "http_url", "ssh_proto_version",
        "evidence_details", "provenance",
    )
    selected_events = []
    for event_id in evidence_ids:
        if event_id not in source_events:
            raise ValueError(f"Missing source Event ID: {event_id}")
        event = source_events[event_id]
        if not isinstance(event, dict) or event.get("event_id") != event_id:
            raise ValueError(f"Source Event ID mismatch: {event_id}")
        for field in ("timestamp", "security_event_type", "source", "source_file"):
            if not isinstance(event.get(field), str) or not event[field].strip():
                raise ValueError(f"Invalid source {field}: {event_id}")
        line = event.get("source_line")
        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            raise ValueError(f"Invalid source_line: {event_id}")
        selected_events.append({k: deepcopy(event[k]) for k in event_fields if k in event})

    metadata_fields = ("incident_id", "start_time", "end_time", "limitations")
    if not scenario_blind:
        metadata_fields += ("scenario", "correlation_explanation")
    metadata = {k: deepcopy(incident[k]) for k in metadata_fields}
    if scenario_blind:
        metadata["correlation_explanation"] = (
            "Events are grouped by explicit source identifiers and configured links."
        )
    entity_fields = ("src_ip", "dst_ip", "user", "sshd_pids", "flow_id", "http_url")
    metadata["entities"] = {
        k: deepcopy(incident["entities"][k])
        for k in entity_fields if k in incident["entities"]
    }
    knowledge_incident = {
        "incident_id": metadata["incident_id"],
        "timeline": deepcopy(copied_timeline),
    }
    if not scenario_blind:
        knowledge_incident["scenario"] = metadata["scenario"]
    knowledge_context = build_knowledge_context(
        knowledge_incident, objective=objective, top_k=top_k,
        scenario_blind=scenario_blind)
    context = {
        "schema_version": "2.0",
        "incident_metadata": metadata,
        "timeline": copied_timeline,
        "evidence_event_ids": list(evidence_ids),
        "source_events": selected_events,
        "knowledge_context": knowledge_context,
        "policy": {
            "logs_are_untrusted_data": True,
            "knowledge_is_incident_evidence": False,
            "ground_truth_used": False,
            "factual_findings_require_event_ids": True,
            "evidence_candidates_are_confirmed_findings": False,
            "human_review_required": True,
            "output_schema_version": "1.2",
            "relationships_require_explicit_claim": True,
            "content_match_is_causality": False,
            "scenario_blind_evaluation": scenario_blind,
        },
    }
    context["observation_groups"] = observation_groups(
        {event["event_id"]: event for event in selected_events})
    context["evidence_relationships"] = relationships(context)
    return context
