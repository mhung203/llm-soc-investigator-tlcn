"""Single-provider investigation calls; no network activity at import time.

Use the project .venv (jsonschema is already installed). A supplied transport
is a callable(payload, timeout_seconds) returning a Responses API JSON dict.
Live calls require allow_live=True and a key from the environment or private
user credential file. No retries,
files, logging, tools or evidence verdicts are produced by this module.
"""

import json
from hashlib import sha256
import math
from pathlib import Path

from jsonschema import Draft202012Validator
from investigation.runtime.core.errors import InvestigationLLMError
from investigation.runtime.shared.llm_transport import _api_schema, _post_openai, _strict_json


MODULE_ROOT = Path(__file__).resolve().parent

def investigate(context, *, transport=None, allow_live=False,
                timeout_seconds=120, max_output_tokens=25000):
    """Return schema-checked output plus run metadata, not validated evidence.

    timeout_seconds bounds the HTTP socket operations; max_output_tokens caps
    generated tokens including reasoning. Incomplete output fails without retry.
    An injected transport bypasses API-key access and is intended for offline tests.
    """
    if transport is None and allow_live is not True:
        raise InvestigationLLMError("live_api_not_authorized")
    if (isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds) or timeout_seconds <= 0):
        raise ValueError("timeout_seconds must be a positive finite number")
    if (isinstance(max_output_tokens, bool)
            or not isinstance(max_output_tokens, int) or max_output_tokens < 1):
        raise ValueError("max_output_tokens must be a positive integer")
    if not isinstance(context, dict):
        raise ValueError("Context must be a dictionary")
    metadata = context.get("incident_metadata")
    if not isinstance(metadata, dict):
        raise ValueError("Missing incident_metadata")
    incident_id = metadata.get("incident_id")
    if not isinstance(incident_id, str) or not incident_id.strip():
        raise ValueError("Missing incident_id")
    for field in ("timeline", "evidence_event_ids", "source_events"):
        if not isinstance(context.get(field), list) or not context[field]:
            raise ValueError(f"Missing or empty context {field}")
    if not isinstance(context.get("knowledge_context"), dict):
        raise ValueError("Missing knowledge_context")

    config = _strict_json((MODULE_ROOT / "llm_config.json").read_text())
    expected = {
        "provider": "openai", "model": "gpt-5.4-mini-2026-03-17",
        "api": "responses", "reasoning_effort": "medium",
        "tools": [], "api_key_env": "OPENAI_API_KEY",
    }
    if config != expected:
        raise ValueError("LLM configuration differs from the approved configuration")
    schema_path = MODULE_ROOT / "output_schema.json"
    schema = _strict_json(schema_path.read_text())
    Draft202012Validator.check_schema(schema)
    prompt = (MODULE_ROOT / "investigation_prompt.md").read_text(encoding="utf-8")
    payload = {
        "model": config["model"],
        "reasoning": {"effort": config["reasoning_effort"]},
        "input": [
            {"role": "system", "content": prompt},
            {"role": "user", "content": json.dumps(context, ensure_ascii=False, allow_nan=False)},
        ],
        "text": {"format": {
            "type": "json_schema", "name": "soc_investigation",
            "strict": True, "schema": _api_schema(schema),
        }},
        "tools": [],
        "store": False,
        "max_output_tokens": max_output_tokens,
    }
    try:
        response = (transport if transport is not None else _post_openai)(payload, timeout_seconds)
    except InvestigationLLMError:
        raise
    except Exception:
        raise InvestigationLLMError("transport_error") from None
    if not isinstance(response, dict):
        raise InvestigationLLMError("invalid_api_response")
    if response.get("status") != "completed":
        raise InvestigationLLMError("response_not_completed")
    output = response.get("output")
    if not isinstance(output, list):
        raise InvestigationLLMError("invalid_api_response")
    texts = []
    for item in output:
        if not isinstance(item, dict):
            raise InvestigationLLMError("invalid_api_response")
        if item.get("type") == "reasoning":
            continue
        if item.get("type") != "message" or item.get("role") != "assistant":
            raise InvestigationLLMError("unexpected_api_output")
        if item.get("status") != "completed" or not isinstance(item.get("content"), list):
            raise InvestigationLLMError("invalid_api_response")
        for part in item["content"]:
            if not isinstance(part, dict):
                raise InvestigationLLMError("invalid_api_response")
            if part.get("type") == "refusal":
                raise InvestigationLLMError("model_refusal")
            if part.get("type") != "output_text" or not isinstance(part.get("text"), str):
                raise InvestigationLLMError("unexpected_api_output")
            texts.append(part["text"])
    if len(texts) != 1 or not texts[0].strip():
        raise InvestigationLLMError("missing_or_multiple_output_text")
    try:
        result = _strict_json(texts[0])
    except ValueError:
        raise InvestigationLLMError("invalid_output_json") from None
    if not Draft202012Validator(schema).is_valid(result):
        raise InvestigationLLMError("invalid_output_schema")
    if result["incident_id"] != incident_id:
        raise InvestigationLLMError("incident_id_mismatch")
    return {
        "result": result,
        "run_metadata": {
            "prompt_sha256": sha256(prompt.encode()).hexdigest(),
            "context_sha256": sha256(json.dumps(context, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()).hexdigest(),
            "output_schema_sha256": sha256(schema_path.read_bytes()).hexdigest(),
            "provider": config["provider"], "requested_model": config["model"],
            "returned_model": response.get("model"), "response_id": response.get("id"),
            "usage": response.get("usage"), "schema_valid": True,
            "evidence_validation_status": "pending", "human_review_required": True,
        },
    }
