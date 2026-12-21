"""Shared correlation utilities extracted from tested modules."""

import json

import re

from collections import defaultdict

SSH_PID_PATTERN = re.compile(
    r"\bsshd(?:-session)?\[(\d+)\]:"
)
SOURCE_RUN_PREFIX = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_-]{0,63}):")


def event_source_run_id(event):
    """Return the normalized source-run namespace without reading Ground Truth."""
    event_id = event.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise ValueError("Correlation event requires a nonempty event_id")
    match = SOURCE_RUN_PREFIX.match(event_id)
    id_run = match.group(1) if match else None
    explicit_run = event.get("run_id")
    if explicit_run is not None:
        if not isinstance(explicit_run, str) or not explicit_run.strip():
            raise ValueError(f"Invalid run_id for event {event_id}")
        explicit_run = explicit_run.strip()
        if id_run is not None and explicit_run != id_run:
            raise ValueError(f"run_id and Event ID prefix disagree: {event_id}")
        return explicit_run
    return id_run


def partition_events_by_source_run(events):
    """Group normalized events by source run, failing closed on mixed scope."""
    if not isinstance(events, (list, tuple)):
        raise ValueError("Correlation events must be a list or tuple")
    partitions = defaultdict(list)
    unscoped = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Correlation event must be an object")
        run_id = event_source_run_id(event)
        if run_id is None:
            unscoped.append(event)
        else:
            partitions[run_id].append(event)
    if unscoped and partitions:
        raise ValueError("Cannot mix run-scoped and unscoped events")
    if unscoped:
        return [(None, unscoped)]
    if not partitions:
        return [(None, [])]
    return [(run_id, partitions[run_id]) for run_id in sorted(partitions)]


def require_single_source_run(events):
    """Reject helper calls that could correlate multiple source runs."""
    partitions = partition_events_by_source_run(events)
    if len(partitions) > 1:
        raise ValueError("Correlation helper accepts only one source run")
    return partitions[0][0]

def extract_context(event):
    """Extract correlation context without modifying the input event."""
    context = {
        "event_id": event["event_id"],
        "security_event_type": event.get("security_event_type"),
        "sshd_pid": None,
        "http_method": None,
        "http_file_size": None,
        "http_direction": None,
    }

    source = event.get("source")

    if source == "wazuh":
        raw_log = event.get("raw_log") or ""
        match = SSH_PID_PATTERN.search(raw_log)

        if match:
            context["sshd_pid"] = match.group(1)

    elif source == "suricata":
        raw = json.loads(event.get("raw_log") or "{}")
        http = raw.get("http") or {}
        fileinfo = raw.get("fileinfo") or {}

        context["http_method"] = http.get("http_method")
        context["http_file_size"] = fileinfo.get("size")

        # Direction is resolved later using the HTTP POST event
        # as the request anchor for the same flow_id.
        context["http_direction"] = None

    return context

def deduplicate_wazuh(events):
    """Return logical Wazuh evidence and preserve source references."""
    buckets = defaultdict(list)

    for event in events:
        if event.get("source") != "wazuh":
            continue

        key = (
            event.get("agent_ip"),
            event.get("timestamp"),
            event.get("raw_log"),
            event.get("security_event_type"),
        )

        buckets[key].append(event)

    results = []

    for members in buckets.values():
        members = sorted(
            members,
            key=lambda e: e["event_id"]
        )

        representative = members[0]

        results.append({
            "event_id": representative["event_id"],
            "source": representative["source"],
            "event_ids": [e["event_id"] for e in members],
            "timestamp": representative.get("timestamp"),
            "security_event_type": representative.get(
                "security_event_type"
            ),
            "agent_ip": representative.get("agent_ip"),
            "src_ip": representative.get("src_ip"),
            "user": representative.get("user"),
            "raw_log": representative.get("raw_log"),
            "duplicate_count": len(members) - 1,
        })

    return sorted(
        results,
        key=lambda e: (e["timestamp"], e["event_id"])
    )
