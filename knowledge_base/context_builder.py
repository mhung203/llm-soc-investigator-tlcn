"""Evidence-separated investigation guidance and query trace."""
from knowledge_base.retriever import retrieve_with_metadata, ALLOWED_SCENARIOS


def build_knowledge_context(incident, top_k=2, *, objective=None):
    if not isinstance(incident, dict) or not incident.get('incident_id'):
        raise ValueError('Missing incident ID')
    scenario = incident.get('scenario')
    if scenario not in ALLOWED_SCENARIOS:
        raise ValueError('Unsupported scenario')
    if not isinstance(incident.get('timeline'), list) or not incident['timeline']:
        raise ValueError('Missing timeline')
    types = sorted({t['security_event_type'] for t in incident['timeline']})
    objective = objective if objective is not None else (
        'Verify authentication attempts, account compromise and missing session evidence'
        if scenario == 'ssh_brute_force' else
        'Verify file content, transfer outcome, authorization and contradictory evidence')
    if not isinstance(objective, str) or not objective.strip():
        raise ValueError('Investigation objective cannot be empty')
    docs, candidates = retrieve_with_metadata(
        scenario, types, top_k=top_k, objective=objective)
    return dict(schema_version='2.0', incident_id=incident['incident_id'], incident_scenario=scenario,
                observed_event_types=types, document_count=len(docs), knowledge_documents=docs,
                retrieval_query=dict(objective=objective, event_types=types, top_k=top_k,
                    candidate_count=candidates, selected_ids=[d['document_id'] for d in docs],
                    formula='scenario(100/20)+10*event_overlap+3*objective_token_overlap',
                    semantic_relevance_independently_evaluated=False),
                policy=dict(knowledge_is_incident_evidence=False, ground_truth_used=False,
                    mitre_mapping_confirmed=False, retrieval_score_is_confidence=False,
                    factual_findings_require_event_ids=True, human_review_required=True))
