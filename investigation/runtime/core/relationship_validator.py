"""Validate explicit and implied relationship claims against source context."""

import re
from copy import deepcopy

from correlation.evidence_relationships import normalized_sha256


def validate_relationship_claims(context, output, report):
    """Append relationship issues and per-finding status to a report."""
    events = {event['event_id']: event for event in context['source_events']}
    allowed = set(context['evidence_event_ids'])
    for index, finding in enumerate(output['findings']):
        path = f'/findings/{index}'
        issues = []
        claim = finding['relationship_claim']
        if claim:
            ids = claim['event_ids']
            citations = {e['event_id'] for e in finding['evidence']}
            if not set(ids) <= allowed or not set(ids) <= citations or not all(eid in events for eid in ids):
                issues.append(('relationship_membership', 'Relationship IDs must be cited and belong to context.'))
            elif finding['status'] == 'supported':
                kind = claim['kind']
                if kind == 'same_flow':
                    flows = [events[eid].get('flow_id') for eid in ids]
                    if None in flows or len(set(flows)) != 1:
                        issues.append(('flow_mismatch', 'Cited events do not establish one flow.'))
                else:
                    related = [r for r in context.get('evidence_relationships', []) if set(r['event_ids']) == set(ids)]
                    if kind == 'same_content':
                        hashes = []
                        for event_id in ids:
                            details = events[event_id].get('evidence_details', {})
                            value = details.get('file', {}).get('sha256_after')
                            body = details.get('http_body', {})
                            value = value or (body.get('body_sha256') if body.get('body_complete') else None)
                            hashes.append(normalized_sha256(value))
                        if None in hashes or len(set(hashes)) != 1:
                            issues.append(('content_not_equal_or_unverified', 'Complete source content hashes must match.'))
                    elif kind in ('file_transmitted', 'account_compromised'):
                        issues.append(('causal_claim_unverified', 'Available telemetry does not verify file-read causality or unauthorized compromise.'))
                    elif kind == 'transfer_completed':
                        issues.append(('receipt_unverified', 'POST/200 or matching bytes alone do not establish receiver persistence or authorization.'))
                    if any(relationship['status'] == 'content_mismatch' for relationship in related):
                        issues.append(('relationship_content_conflict', 'Linked FIM and POST have different full-content hashes.'))
        else:
            # Bounded heuristic catches the known FIM–POST counterexample even
            # when a caller omits a structured relationship claim. Never PASS
            # arbitrary prose based on keyword matching.
            text = finding['statement'].lower()
            hints = re.search(
                r'đã.{0,50}(gửi|truyền)|transmitt|exfiltrat|same (?:flow|content)|cùng.{0,15}(flow|nội dung)',
                text,
            )
            if hints and finding['status'] == 'supported':
                issues.append(('relationship_claim_required', 'Potential relationship assertion needs an explicit structured claim or insufficient_evidence.'))
        report['findings'][index]['relationship_claim'] = deepcopy(claim)
        for code, reason in issues:
            report['issues'].append(dict(code=code, path=path + '/relationship_claim', reason=reason))
            report['findings'][index]['status'] = 'invalid'
    report['status'] = 'invalid' if report['issues'] else 'requires_review'
    return report
