"""Build an evaluation view that hides scenario and run labels from the model.

The returned identifier map is a separate sidecar. Callers must send only the
context to the model and retain the map for offline output restoration.
"""

from copy import deepcopy
import re

from investigation.runtime.core.context_builder import build_investigation_context


_HIDDEN_KEYS = {
    "scenario", "incident_scenario", "run_id", "source_document",
    "source_sha256", "provenance", "original_event_id",
}
_GENERIC_LIMITATIONS = [
    "A temporal or content match does not by itself establish causation.",
    "Conclusions must remain limited to the cited source evidence.",
]


def _replace_identifiers(value, *, incident_ids, event_ids, document_ids,
                         source_runs):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key in _HIDDEN_KEYS:
                continue
            if key == "correlation_explanation":
                result[key] = (
                    "Events are grouped by explicit source identifiers and configured links."
                )
            elif key == "limitations":
                result[key] = list(_GENERIC_LIMITATIONS)
            else:
                result[key] = _replace_identifiers(
                    item,
                    incident_ids=incident_ids,
                    event_ids=event_ids,
                    document_ids=document_ids,
                    source_runs=source_runs,
                )
        return result
    if isinstance(value, list):
        return [
            _replace_identifiers(
                item,
                incident_ids=incident_ids,
                event_ids=event_ids,
                document_ids=document_ids,
                source_runs=source_runs,
            )
            for item in value
        ]
    if isinstance(value, str):
        if value in incident_ids:
            return incident_ids[value]
        if value in event_ids:
            return event_ids[value]
        if value in document_ids:
            return document_ids[value]
        for original_run_id, run_alias in source_runs.items():
            value = re.sub(
                rf"(?<![A-Za-z0-9_-]){re.escape(original_run_id)}(?![A-Za-z0-9_-])",
                run_alias,
                value,
            )
    return deepcopy(value)


def build_scenario_blind_context(incident, source_events, *, objective=None,
                                 top_k=2, case_number=1):
    """Return `(model_context, alias_map)` with labels kept outside model input.

    Scenario-specific raw events remain available because they are the evidence
    being investigated. Scenario, run, incident and knowledge-document IDs are
    replaced or removed so labels cannot be read directly from metadata.
    """
    if type(case_number) is not int or not 1 <= case_number <= 9999:
        raise ValueError("case_number must be an integer from 1 to 9999")

    context = build_investigation_context(
        incident,
        source_events,
        objective=objective,
        top_k=top_k,
        scenario_blind=True,
    )
    original_incident_id = context["incident_metadata"]["incident_id"]
    namespace = f"{case_number:04d}"
    incident_alias = f"INC-BLIND-{namespace}"
    original_event_ids = sorted(context["evidence_event_ids"])
    original_source_runs = sorted({
        event_id.split(":", 1)[0]
        for event_id in original_event_ids
        if ":" in event_id
    })
    source_run_aliases = {
        source_run: f"RUN-BLIND-{namespace}-{index:04d}"
        for index, source_run in enumerate(original_source_runs, 1)
    }
    event_aliases = {
        f"EVT-BLIND-{namespace}-{index:06d}": event_id
        for index, event_id in enumerate(original_event_ids, 1)
    }
    original_document_ids = sorted(
        document["document_id"]
        for document in context["knowledge_context"]["knowledge_documents"]
    )
    document_aliases = {
        f"KB-BLIND-{namespace}-{index:04d}": document_id
        for index, document_id in enumerate(original_document_ids, 1)
    }
    incident_aliases = {incident_alias: original_incident_id}
    reverse_events = {original: alias for alias, original in event_aliases.items()}
    reverse_documents = {original: alias for alias, original in document_aliases.items()}

    blinded = _replace_identifiers(
        context,
        incident_ids={original_incident_id: incident_alias},
        event_ids=reverse_events,
        document_ids=reverse_documents,
        source_runs=source_run_aliases,
    )
    alias_map = {
        "incident_ids": incident_aliases,
        "event_ids": event_aliases,
        "knowledge_document_ids": document_aliases,
        "source_run_ids": {
            alias: original for original, alias in source_run_aliases.items()
        },
    }
    return blinded, alias_map


def restore_scenario_blind_identifiers(value, alias_map):
    """Restore model-facing aliases in an output for offline scoring only."""
    aliases = {
        **alias_map.get("incident_ids", {}),
        **alias_map.get("event_ids", {}),
        **alias_map.get("knowledge_document_ids", {}),
        **alias_map.get("source_run_ids", {}),
    }

    def restore(item):
        if isinstance(item, dict):
            return {key: restore(child) for key, child in item.items()}
        if isinstance(item, list):
            return [restore(child) for child in item]
        if isinstance(item, str):
            return aliases.get(item, item)
        return deepcopy(item)

    return restore(value)
