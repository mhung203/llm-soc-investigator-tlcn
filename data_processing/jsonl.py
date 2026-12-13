"""Shared JSONL file handling for source-specific normalizers."""

import json


def normalize_jsonl_file(input_path, output_path, normalize_event):
    """Normalize JSON object lines while preserving physical line numbers."""
    normalized_count = 0
    skipped_count = 0
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with input_path.open(encoding="utf-8") as source, \
            output_path.open("w", encoding="utf-8") as destination:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                skipped_count += 1
                continue

            if not isinstance(event, dict):
                skipped_count += 1
                continue

            normalized = normalize_event(event, line_number)
            destination.write(
                json.dumps(normalized, ensure_ascii=False) + "\n")
            normalized_count += 1

    return normalized_count, skipped_count
