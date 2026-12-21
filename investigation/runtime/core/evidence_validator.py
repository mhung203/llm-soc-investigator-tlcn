"""Structural, citation and bounded observation checks; no LLM or Ground Truth.

Inputs are not modified. Valid citations remain requires_review until support
for the natural-language finding is evaluated. supported_by_rule applies only
to structured claims, never to the entire finding or its free-text statement.
"""

import json
from hashlib import sha256

from .output_schema_validation import output_schema_issues
from .relationship_validator import validate_relationship_claims


OBSERVATION_RULES = {
    "ssh_auth_failure": "OBS-SSH-AUTH-FAILURE",
    "ssh_auth_success": "OBS-SSH-AUTH-SUCCESS",
    "ssh_session_opened": "OBS-SSH-SESSION-OPENED",
    "http_post": "OBS-HTTP-POST",
    "http_file_transfer": "OBS-HTTP-FILE-TRANSFER",
    "network_flow": "OBS-NETWORK-FLOW",
}


def fingerprint_output(llm_output):
    """Bind a validation report to the unchanged JSON output it checked."""
    encoded = json.dumps(llm_output, sort_keys=True, ensure_ascii=False,
                         allow_nan=False, separators=(",", ":"))
    return sha256(encoded.encode("utf-8")).hexdigest()


def _validate_observations(context, llm_output):
    """Return issues and per-finding/section results without deleting findings.

    llm_output is the result object, not the llm_client run-metadata envelope.
    Invalid schema or context stops further checks. Paths use JSON Pointer.
    """
    report = {
        "incident_id": None,
        "output_sha256": None,
        "schema_valid": False,
        "context_valid": None,
        "status": "invalid",
        "issues": [],
        "review_warnings": [],
        "findings": [],
        "sections": [],
        "semantic_validation_performed": False,
        "structured_claim_validation_performed": False,
        "human_review_required": True,
    }

    def issue(code, path, reason):
        report["issues"].append({"code": code, "path": path, "reason": reason})

    schema_issues = output_schema_issues(llm_output)
    if schema_issues:
        report["issues"].extend(schema_issues)
        return report
    report["schema_valid"] = True
    report["incident_id"] = llm_output["incident_id"]
    report["output_sha256"] = fingerprint_output(llm_output)

    # Reject ambiguous/malformed context instead of silently trusting an index
    # that overwrites duplicated source IDs or knowledge document IDs.
    report["context_valid"] = False
    if not isinstance(context, dict):
        issue("invalid_context", "", "Context must be a dictionary.")
        return report
    metadata = context.get("incident_metadata")
    if (not isinstance(metadata, dict)
            or not isinstance(metadata.get("incident_id"), str)
            or not metadata["incident_id"].strip()):
        issue("invalid_context", "/incident_metadata", "Context requires an incident ID.")
        return report
    ids = context.get("evidence_event_ids")
    source = context.get("source_events")
    knowledge = context.get("knowledge_context")
    if (not isinstance(ids, list) or not ids
            or not all(isinstance(x, str) and x.strip() for x in ids)
            or len(set(ids)) != len(ids)
            or not isinstance(source, list) or not source
            or not isinstance(knowledge, dict)
            or not isinstance(knowledge.get("knowledge_documents"), list)):
        issue("invalid_context", "", "Context evidence and knowledge collections are malformed.")
        return report
    events = {}
    for event in source:
        if (not isinstance(event, dict)
                or not isinstance(event.get("event_id"), str)
                or not event["event_id"].strip() or event["event_id"] in events):
            issue("invalid_context", "/source_events", "Source events require unique nonempty IDs.")
            return report
        events[event["event_id"]] = event
    documents = set()
    techniques = set()
    for document in knowledge["knowledge_documents"]:
        if (not isinstance(document, dict)
                or not isinstance(document.get("document_id"), str)
                or not document["document_id"].strip()
                or document["document_id"] in documents
                or not isinstance(document.get("technique"), list)
                or not all(isinstance(t, str) for t in document["technique"])):
            issue("invalid_context", "/knowledge_context/knowledge_documents",
                  "Knowledge requires unique document IDs and technique lists.")
            return report
        documents.add(document["document_id"])
        techniques.update(document["technique"])
    report["context_valid"] = True
    if llm_output["incident_id"] != metadata["incident_id"]:
        issue("incident_id_mismatch", "/incident_id", "Output refers to another incident.")
        return report
    allowed = set(ids)

    def check_id(event_id, path):
        valid = True
        if event_id not in allowed:
            issue("event_id_not_allowed", path, "Event ID is outside this incident's evidence IDs.")
            valid = False
        if event_id not in events:
            issue("source_event_missing", path, "Event ID has no source event in this context.")
            valid = False
        return valid

    def check_citation(citation, path, value_field="observed_value"):
        start = len(report["issues"])
        if check_id(citation["event_id"], path + "/event_id"):
            event = events[citation["event_id"]]
            field = citation["field"]
            observed = citation["observed_value"]
            if field not in event:
                issue("source_field_missing", path + "/field", "Exact top-level field does not exist.")
            elif field == "raw_log":
                if (not isinstance(observed, str) or not observed.strip()
                        or not isinstance(event[field], str) or observed not in event[field]):
                    issue("raw_log_excerpt_mismatch", path + "/" + value_field,
                          "Expected a nonempty verbatim raw_log excerpt.")
            elif type(observed) is not type(event[field]) or observed != event[field]:
                issue("observed_value_mismatch", path + "/" + value_field,
                      "Citation value or type differs from the source field.")
        return {
            "path": path,
            "event_id": citation["event_id"],
            "status": "valid" if len(report["issues"]) == start else "invalid",
        }

    def check_claim(finding, citations, path):
        claim = finding["claim"]
        result = {"status": "requires_review", "rule_id": None}
        if claim["type"] == "investigation_assessment":
            if any(claim[key] is not None for key in ("event_id", "field", "value")):
                issue("invalid_assessment_claim", path,
                      "Assessment claim event_id, field and value must all be null.")
                result["status"] = "invalid"
            return result
        if any(not isinstance(claim[key], str) or not claim[key].strip()
               for key in ("event_id", "field")):
            issue("invalid_observation_claim", path,
                  "Observation claim requires nonempty event_id and field.")
            result["status"] = "invalid"
            return result
        claim_citation = {
            "event_id": claim["event_id"], "field": claim["field"],
            "observed_value": claim["value"],
        }
        # Use exact-value comparison for observations, including raw_log: an
        # excerpt citation alone cannot assert the full source field value.
        checked = check_citation(claim_citation, path, value_field="value")
        if checked["status"] == "invalid":
            result["status"] = "invalid"
        elif (type(events[claim["event_id"]][claim["field"]]) is not type(claim["value"])
              or events[claim["event_id"]][claim["field"]] != claim["value"]):
            issue("claim_value_mismatch", path + "/value",
                  "Observation claim must equal the full source field value and type.")
            result["status"] = "invalid"
        matching = any(
            citation["status"] == "valid"
            and evidence["event_id"] == claim["event_id"]
            and evidence["field"] == claim["field"]
            and type(evidence["observed_value"]) is type(claim["value"])
            and evidence["observed_value"] == claim["value"]
            for evidence, citation in zip(finding["evidence"], citations)
        )
        if not matching:
            issue("claim_citation_missing", path,
                  "Observation claim requires an identical valid evidence citation.")
            result["status"] = "invalid"
        elif result["status"] != "invalid":
            # An event_observation is one exact source-field claim. Other
            # fields belong in separate observation findings or in an
            # investigation_assessment with its own semantic review.
            for index, (evidence, citation) in enumerate(zip(finding["evidence"], citations)):
                same_claim = (
                    evidence["event_id"] == claim["event_id"]
                    and evidence["field"] == claim["field"]
                    and type(evidence["observed_value"]) is type(claim["value"])
                    and evidence["observed_value"] == claim["value"]
                )
                if citation["status"] == "valid" and not same_claim:
                    issue("observation_evidence_outside_claim", f"{path}/evidence/{index}",
                          "An event_observation may cite only its exact claim field and value; "
                          "split other observations into separate findings or use an assessment.")
                    result["status"] = "invalid"
        if (result["status"] != "invalid" and claim["field"] == "security_event_type"
                and isinstance(claim["value"], str) and claim["value"] in OBSERVATION_RULES):
            result.update(status="supported_by_rule", rule_id=OBSERVATION_RULES[claim["value"]])
        return result

    report["structured_claim_validation_performed"] = True
    findings = llm_output["findings"]
    finding_counts = {}
    for finding in findings:
        fid = finding["finding_id"]
        finding_counts[fid] = finding_counts.get(fid, 0) + 1
    for index, finding in enumerate(findings):
        path = f"/findings/{index}"
        start = len(report["issues"])
        if finding_counts[finding["finding_id"]] > 1:
            issue("duplicate_finding_id", path + "/finding_id", "Finding ID is not unique.")
        if finding["status"] == "supported":
            if not finding["evidence"]:
                issue("missing_evidence", path + "/evidence", "Supported finding requires citations.")
            if finding["missing_evidence"]:
                issue("inconsistent_finding_status", path + "/missing_evidence",
                      "Supported finding must not list unresolved missing evidence.")
        elif not finding["missing_evidence"]:
            issue("missing_evidence_description", path + "/missing_evidence",
                  "Insufficient evidence requires a description of what is missing.")
        citations = [check_citation(c, f"{path}/evidence/{n}")
                     for n, c in enumerate(finding["evidence"])]
        claim_result = check_claim(finding, citations, path + "/claim")
        report["findings"].append({
            "finding_id": finding["finding_id"], "path": path,
            "status": "invalid" if len(report["issues"]) > start else "requires_review",
            "citations": citations,
            "claim": claim_result,
        })

    def section(path, value, requires_evidence=False):
        start = len(report["issues"])
        if requires_evidence and not value["evidence_event_ids"]:
            issue("missing_evidence", path + "/evidence_event_ids", "This section requires citations.")
        for index, event_id in enumerate(value["evidence_event_ids"]):
            check_id(event_id, f"{path}/evidence_event_ids/{index}")
        return start

    def finish_section(path, start):
        report["sections"].append({
            "path": path,
            "status": "invalid" if len(report["issues"]) > start else "requires_review",
        })

    start = section("/summary", llm_output["summary"])
    finish_section("/summary", start)
    severity = llm_output["severity"]
    start = section("/severity", severity, severity["level"] != "insufficient_evidence")
    finish_section("/severity", start)
    for index, mapping in enumerate(llm_output["mitre_attack"]):
        path = f"/mitre_attack/{index}"
        start = section(path, mapping, mapping["status"] == "supported")
        # PURE_LLM intentionally receives no KB documents, so the absence of a
        # technique from an empty KB is not evidence that the candidate is
        # invalid. Its support remains unverified and requires human review.
        # When documents are supplied, retain the grounded-condition check.
        if knowledge["knowledge_documents"] and mapping["technique_id"] not in techniques:
            issue("technique_not_in_knowledge", path + "/technique_id",
                  "Technique ID is absent from the supplied knowledge context.")
        finish_section(path, start)
    for index, recommendation in enumerate(llm_output["recommendations"]):
        path = f"/recommendations/{index}"
        start = len(report["issues"])
        for n, fid in enumerate(recommendation["related_finding_ids"]):
            if fid not in finding_counts:
                issue("unknown_finding_reference", f"{path}/related_finding_ids/{n}",
                      "Recommendation refers to an unknown finding.")
            elif finding_counts[fid] != 1:
                issue("ambiguous_finding_reference", f"{path}/related_finding_ids/{n}",
                      "Recommendation refers to a duplicated finding ID.")
        for n, doc_id in enumerate(recommendation["knowledge_document_ids"]):
            if doc_id not in documents:
                issue("unknown_knowledge_reference", f"{path}/knowledge_document_ids/{n}",
                      "Recommendation refers to an unknown knowledge document.")
        finish_section(path, start)

    # Surface one narrowly defined completeness cue from the adjudicated P0
    # review. This is advisory only: it does not establish semantic omission,
    # successful authentication, or incident impact, and it never changes the
    # structural validation status.
    referenced_ids = {
        evidence["event_id"]
        for finding in llm_output["findings"]
        for evidence in finding["evidence"]
    }
    referenced_ids.update(llm_output["summary"]["evidence_event_ids"])
    referenced_ids.update(llm_output["severity"]["evidence_event_ids"])
    for mapping in llm_output["mitre_attack"]:
        referenced_ids.update(mapping["evidence_event_ids"])
    for index, event in enumerate(source):
        raw_log = event.get("raw_log")
        if (event.get("security_event_type") == "ssh_disconnect"
                and isinstance(raw_log, str)
                and "[preauth]" in raw_log.casefold()
                and event["event_id"] not in referenced_ids):
            report["review_warnings"].append({
                "code": "candidate_unreferenced_ssh_preauth_disconnect",
                "path": f"/source_events/{index}",
                "event_id": event["event_id"],
                "reason": (
                    "Context contains an SSH disconnect marked [preauth] that "
                    "the report does not cite. Analyst should decide whether "
                    "it is material and state its limits; this cue does not "
                    "prove a missing fact or successful login."
                ),
            })
    report["status"] = "invalid" if report["issues"] else "requires_review"
    return report


def validate_investigation_output(context, output):
    report = _validate_observations(context, output)
    if not report['schema_valid']:
        report['relationship_validation_performed'] = False
        return report
    report['output_sha256'] = fingerprint_output(output)
    report['relationship_validation_performed'] = False
    report['semantic_validation_performed'] = False
    if report.get('context_valid') is not True or len(report['findings']) != len(output['findings']):
        return report
    report['relationship_validation_performed'] = True
    return validate_relationship_claims(context, output, report)
