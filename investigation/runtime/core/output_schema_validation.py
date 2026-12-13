"""JSON serialization and output-schema checks for investigation results."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator


def _json_pointer(parts):
    tokens = [str(part).replace("~", "~0").replace("/", "~1") for part in parts]
    return "/" + "/".join(tokens) if tokens else ""


def output_schema_issues(output):
    """Return structural output issues, or an empty list when schema-valid."""
    try:
        json.dumps(output, allow_nan=False)
    except (TypeError, ValueError, OverflowError):
        return [{
            "code": "invalid_json_value",
            "path": "",
            "reason": "Output must contain finite JSON-compatible values.",
        }]

    schema_path = Path(__file__).resolve().parents[1] / "llm_grounded" / "output_schema.json"
    schema = json.loads(schema_path.read_text())
    validator = Draft202012Validator(schema)
    return [
        {
            "code": "schema_violation",
            "path": _json_pointer(error.absolute_path),
            "reason": f"Output violates schema keyword: {error.validator}.",
        }
        for error in validator.iter_errors(output)
    ]
