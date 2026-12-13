"""Effective date-time validation without optional jsonschema extras."""
import re
from datetime import datetime
from jsonschema import Draft202012Validator, FormatChecker


def format_checker():
    checker = FormatChecker()

    @checker.checks('date-time', raises=(ValueError, TypeError, OverflowError))
    def timestamp(value):
        if not isinstance(value, str):
            return True  # type is checked by the schema
        if not re.fullmatch(r'\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})', value):
            return False
        if value[-1] not in 'Zz' and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
            return False
        # Deliberately reject leap seconds, which Python cannot represent.
        datetime.fromisoformat(value.upper().replace('Z', '+00:00'))
        return True

    return checker


def validator(schema):
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=format_checker())
