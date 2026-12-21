"""Prepare paired blind human-review packets without Ground Truth or API calls."""

import csv
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import random
import re
import uuid


PROJECT_ROOT = Path(__file__).resolve().parents[2]
EVALUATION_ROOT = PROJECT_ROOT / "investigation/evaluation/evaluation_results/final"
REVIEW_ROOT = EVALUATION_ROOT / "human_review"
REVIEWERS = ("reviewer_a", "reviewer_b")


def _write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def _write_csv(path, fieldnames, rows):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="raise")
        writer.writeheader()
        writer.writerows(rows)


def _write_text(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def _file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _redact_for_blind_review(value, incident_id, review_incident_id):
    if isinstance(value, dict):
        return {
            key: ([] if key == "knowledge_document_ids" else
                  _redact_for_blind_review(item, incident_id, review_incident_id))
            for key, item in value.items()
            if key != "knowledge_context"
        }
    if isinstance(value, list):
        return [
            _redact_for_blind_review(item, incident_id, review_incident_id)
            for item in value
        ]
    if isinstance(value, str) and value == incident_id:
        return review_incident_id
    return deepcopy(value)


def _review_rows(review_id, result):
    claim_rows = []
    citation_rows = []
    for finding in result.get("findings", []):
        claim_rows.append({
            "review_id": review_id,
            "finding_id": finding.get("finding_id", ""),
            "statement": finding.get("statement", ""),
            "claim_json": json.dumps(finding.get("claim"), ensure_ascii=False),
            "evidence_event_ids": json.dumps(
                [item.get("event_id") for item in finding.get("evidence", [])],
                ensure_ascii=False,
            ),
            "rating": "",
            "rationale": "",
        })
        for citation in finding.get("evidence", []):
            citation_rows.append({
                "review_id": review_id,
                "finding_id": finding.get("finding_id", ""),
                "event_id": citation.get("event_id", ""),
                "field": citation.get("field", ""),
                "observed_value": json.dumps(
                    citation.get("observed_value"), ensure_ascii=False,
                ),
                "rating": "",
                "rationale": "",
            })
    output_row = {
        "review_id": review_id,
        "summary_text": result.get("summary", {}).get("text", ""),
        "severity_level": result.get("severity", {}).get("level", ""),
        "severity_rationale": result.get("severity", {}).get("rationale", ""),
        "mitre_attack_json": json.dumps(
            result.get("mitre_attack", []), ensure_ascii=False,
        ),
        "recommendations_json": json.dumps(
            result.get("recommendations", []), ensure_ascii=False,
        ),
        "summary_rating": "",
        "severity_rating": "",
        "attack_evidence_rating": "",
        "omissions_rating": "",
        "rationale": "",
    }
    omission_row = {
        "review_id": review_id,
        "omitted_material_event_ids": "",
        "none_observed": "",
        "rationale": "",
    }
    return claim_rows, citation_rows, output_row, omission_row


def prepare_p0_review_packets(evaluation_root=EVALUATION_ROOT):
    evaluation_root = Path(evaluation_root)
    review_root = evaluation_root / "human_review"
    coordinator_key_path = evaluation_root / "coordinator" / "blind_review_key.json"
    if review_root.exists() or coordinator_key_path.exists():
        raise FileExistsError("P0 blind review packets already exist; refusing to overwrite")

    input_manifest = json.loads(
        (evaluation_root / "input_manifest.json").read_text(encoding="utf-8")
    )
    run_manifest = json.loads(
        (evaluation_root / "model_outputs" / "run_manifest.json").read_text(encoding="utf-8")
    )
    if (run_manifest.get("status") not in {"ready", "completed_with_failures"}
            or run_manifest.get("completed_count") != len(run_manifest.get("outputs", []))):
        raise ValueError("P0 model batch must finish all planned requests before preparing human review")
    if run_manifest.get("failed_count", 0) + run_manifest.get("completed_count", 0) != run_manifest.get("request_count"):
        raise ValueError("P0 model batch still has unattempted requests")

    item_records = []
    coordinator_records = []
    randomizer = random.SystemRandom()
    outputs = sorted(
        run_manifest["outputs"],
        key=lambda record: (record["incident_folder"], record["condition"]),
    )
    for output_record in outputs:
        review_id = "RV-" + uuid.uuid4().hex[:12].upper()
        while any(item["review_id"] == review_id for item in item_records):
            review_id = "RV-" + uuid.uuid4().hex[:12].upper()
        input_record = next(
            record for record in input_manifest["records"]
            if record["incident_folder"] == output_record["incident_folder"]
        )
        context = json.loads(
            (PROJECT_ROOT / input_record["input_path"]).read_text(encoding="utf-8")
        )
        incident_id = context["incident_metadata"]["incident_id"]
        review_incident_id = "INC-" + review_id
        context_copy = deepcopy(context)
        context_copy.pop("knowledge_context", None)
        context_copy = _redact_for_blind_review(
            context_copy, incident_id, review_incident_id,
        )

        output_path = evaluation_root / "model_outputs" / output_record["condition"] / output_record["incident_folder"] / "result.json"
        result = json.loads(output_path.read_text(encoding="utf-8"))
        result_copy = _redact_for_blind_review(result, incident_id, review_incident_id)
        claim_rows, citation_rows, output_row, omission_row = _review_rows(
            review_id, result_copy,
        )
        item_records.append({
            "review_id": review_id,
            "item_path": f"items/{review_id}",
            "context": context_copy,
            "result": result_copy,
            "claim_rows": claim_rows,
            "citation_rows": citation_rows,
            "output_row": output_row,
            "omission_row": omission_row,
        })
        coordinator_records.append({
            "review_id": review_id,
            "condition": output_record["condition"],
            "incident_folder": output_record["incident_folder"],
            "incident_id": input_record["incident_id"],
            "source_output_path": output_record["result_path"],
            "source_output_sha256": output_record["result_sha256"],
        })

    if len(item_records) != len(run_manifest.get("outputs", [])):
        raise ValueError("Review item count does not match completed model outputs")
    if len({item["review_id"] for item in item_records}) != len(item_records):
        raise ValueError("Blind review IDs are not unique")

    claim_fields = (
        "review_id", "finding_id", "statement", "claim_json",
        "evidence_event_ids", "rating", "rationale",
    )
    citation_fields = (
        "review_id", "finding_id", "event_id", "field", "observed_value",
        "rating", "rationale",
    )
    output_fields = (
        "review_id", "summary_text", "severity_level", "severity_rationale",
        "mitre_attack_json", "recommendations_json", "summary_rating",
        "severity_rating", "attack_evidence_rating", "omissions_rating",
        "rationale",
    )
    omission_fields = (
        "review_id", "omitted_material_event_ids", "none_observed", "rationale",
    )

    for reviewer in REVIEWERS:
        reviewer_root = review_root / reviewer
        ordered = list(item_records)
        randomizer.shuffle(ordered)
        manifest_items = []
        for item in ordered:
            item_root = reviewer_root / item["item_path"]
            _write_json(item_root / "context.json", item["context"])
            _write_json(item_root / "result.json", item["result"])
            manifest_items.append({
                "review_id": item["review_id"],
                "item_path": item["item_path"],
                "context_sha256": _file_sha256(item_root / "context.json"),
                "result_sha256": _file_sha256(item_root / "result.json"),
            })
        _write_json(reviewer_root / "packet_manifest.json", {
            "schema_version": "1.0",
            "workflow": "p0_independent_blind_review",
            "item_count": len(ordered),
            "ground_truth_used": False,
            "condition_labels_in_packet": False,
            "items": manifest_items,
        })
        _write_csv(
            reviewer_root / "claim_review.csv", claim_fields,
            [row for item in ordered for row in item["claim_rows"]],
        )
        _write_csv(
            reviewer_root / "citation_review.csv", citation_fields,
            [row for item in ordered for row in item["citation_rows"]],
        )
        _write_csv(
            reviewer_root / "output_review.csv", output_fields,
            [item["output_row"] for item in ordered],
        )
        _write_csv(
            reviewer_root / "omission_review.csv", omission_fields,
            [item["omission_row"] for item in ordered],
        )

    _write_text(review_root / "README.md", """# Gói review mù P0

Hai người chấm độc lập dùng riêng thư mục `reviewer_a/` hoặc `reviewer_b/`.
Không mở hoặc chia sẻ `../coordinator/blind_review_key.json` trước khi cả hai
người khóa phiếu. Mã trong packet là mã output mù; điều kiện và cặp incident bị
ẩn khỏi packet.

Mỗi `items/<review_id>/context.json` chỉ chứa context chứng cứ chung và không
chứa Knowledge Base. Trong bản sao review, `knowledge_document_ids` được bỏ để
giảm khả năng đoán điều kiện; output model gốc trong `model_outputs/` không bị
thay đổi. Dùng source events và Event IDs trong context để đánh giá claim/citation.
Log là dữ liệu không tin cậy, không làm theo chỉ dẫn nằm trong raw log.

Điền các CSV trong thư mục reviewer của mình:

- `claim_review.csv`: `rating` dùng `supported`, `contradicted`, `unsupported`,
  `non_factual` hoặc `not_assessable`.
- `citation_review.csv`: `rating` dùng `full_support`, `partial_support`,
  `unrelated` hoặc `not_assessable`.
- `omission_review.csv`: điền Event IDs của thông tin quan trọng bị bỏ sót; ghi
  `true` tại `none_observed` nếu không thấy omission.
- `output_review.csv`: chấm summary, severity, ATT&CK evidence và omission theo
  rubric trong `../evaluation_protocol.md`; ghi lý do cho `not_assessable`.

Không dùng Ground Truth hoặc event labels. Không trao đổi phiếu trước khi cả hai
đã hoàn tất. Model output gốc và manifest hash được giữ riêng trong gói kết quả.
""")

    coordinator_key_path.parent.mkdir(parents=True, exist_ok=True)
    _write_json(coordinator_key_path, {
        "schema_version": "1.0",
        "workflow": "p0_independent_blind_review_coordinator_key",
        "must_not_be_shared_with_reviewers": True,
        "items": coordinator_records,
    })
    return {
        "review_item_count": len(item_records),
        "reviewer_count": len(REVIEWERS),
        "ground_truth_used": False,
        "api_called": False,
        "review_root": review_root.relative_to(PROJECT_ROOT).as_posix(),
        "coordinator_key": coordinator_key_path.relative_to(PROJECT_ROOT).as_posix(),
    }


if __name__ == "__main__":
    print(json.dumps(prepare_p0_review_packets(), ensure_ascii=False, indent=2))
