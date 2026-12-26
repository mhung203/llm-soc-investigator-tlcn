"""Build evaluation condition contexts from a scenario-blind source context."""

from copy import deepcopy


CONDITIONS = ("PURE_LLM", "GROUNDED_RAW")


def build_condition_context(context, condition):
    """Keep all context fields equal except whether KB documents are present."""
    if condition not in CONDITIONS:
        raise ValueError(f"Unsupported evaluation condition: {condition}")
    if not isinstance(context, dict):
        raise ValueError("Model context must be an object")
    metadata = context.get("incident_metadata")
    knowledge = context.get("knowledge_context")
    if not isinstance(metadata, dict) or not isinstance(knowledge, dict):
        raise ValueError("Scenario-blind context is missing required sections")
    if (
        "scenario" in metadata
        or context.get("policy", {}).get("scenario_blind_evaluation") is not True
    ):
        raise ValueError("Model input is not scenario-blind")

    result = deepcopy(context)
    if condition == "PURE_LLM":
        result["knowledge_context"] = {
            "schema_version": knowledge.get("schema_version", "2.0"),
            "incident_id": metadata["incident_id"],
            "observed_event_types": deepcopy(
                knowledge.get("observed_event_types", [])
            ),
            "document_count": 0,
            "knowledge_documents": [],
            "retrieval_query": {
                "objective": (
                    "Review observed events, missing information, and contradictions."
                ),
                "event_types": deepcopy(
                    knowledge.get("observed_event_types", [])
                ),
                "top_k": knowledge.get("retrieval_query", {}).get("top_k", 2),
                "candidate_count": 0,
                "selected_ids": [],
                "semantic_relevance_independently_evaluated": False,
            },
            "policy": deepcopy(knowledge.get("policy", {})),
        }
    return result
