"""Low-level Responses API transport shared by grounded and baseline clients."""

import json
import math
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from investigation.runtime.shared.api_credentials import get_api_key
from investigation.runtime.core.errors import InvestigationLLMError


API_URL = "https://api.openai.com/v1/responses"


def _strict_json(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError("Non-finite JSON value")

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("Non-finite JSON value")
        return number

    return json.loads(text, object_pairs_hook=pairs,
                      parse_constant=invalid_constant, parse_float=finite_float)


def _api_schema(schema):
    """Project to conservative Structured Outputs keywords, without editing source."""
    if isinstance(schema, list):
        return [_api_schema(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    result = {
        key: _api_schema(value)
        for key, value in schema.items()
        if key not in {"$schema", "title", "uniqueItems", "minLength", "const"}
    }
    if "const" in schema:
        result["type"] = "string"
        result["enum"] = [schema["const"]]
    if isinstance(result.get("type"), list):
        result["anyOf"] = [{"type": kind} for kind in result.pop("type")]
    if "$ref" in result:
        result.pop("description", None)
    return result


def _safe_api_error(body):
    """Keep only known diagnostic identifiers, never message or raw body."""
    allowed = {
        "code": {
            "invalid_json_schema", "invalid_request_error", "unsupported_parameter",
            "unsupported_value", "invalid_value", "model_not_found",
            "invalid_api_key", "ip_not_authorized", "insufficient_permissions",
            "insufficient_quota", "rate_limit_exceeded", "context_length_exceeded",
        },
        "type": {
            "invalid_request_error", "authentication_error", "permission_error",
            "rate_limit_error", "insufficient_quota", "server_error",
        },
        "param": {
            "model", "reasoning", "reasoning.effort", "input", "tools", "store",
            "max_output_tokens", "text", "text.format", "text.format.type",
            "text.format.name", "text.format.strict", "text.format.schema",
        },
    }
    try:
        parsed = _strict_json(body)
        error = parsed.get("error") if isinstance(parsed, dict) else None
    except (ValueError, UnicodeError):
        error = None
    if not isinstance(error, dict):
        error = {}
    return {
        field: error.get(field) if isinstance(error.get(field), str)
        and error[field] in values else None
        for field, values in allowed.items()
    }


def _post_openai(payload, timeout_seconds):
    key = get_api_key()
    if not key:
        raise InvestigationLLMError("missing_api_key")
    request = Request(
        API_URL,
        data=json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8"),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            return _strict_json(response.read().decode("utf-8"))
    except HTTPError as exc:
        code = exc.code
        try:
            details = _safe_api_error(exc.read(65536))
        except (OSError, ValueError):
            details = _safe_api_error(b"")
        finally:
            exc.close()
        raise InvestigationLLMError(f"http_{code}", api_error=details) from None
    except (TimeoutError, URLError):
        raise InvestigationLLMError("connection_or_timeout") from None
    except (ValueError, UnicodeError):
        raise InvestigationLLMError("invalid_api_json") from None
