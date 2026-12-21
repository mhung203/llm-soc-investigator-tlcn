"""Evidence-separated investigation guidance and query trace."""
from knowledge_base.retriever import retrieve_with_metadata, ALLOWED_SCENARIOS


def build_knowledge_context(incident, top_k=2, *, objective=None,
                           scenario_blind=False):
    if not isinstance(incident, dict) or not incident.get('incident_id'):
        raise ValueError('Missing incident ID')
    if type(scenario_blind) is not bool:
        raise ValueError('scenario_blind must be a boolean')
    scenario = incident.get('scenario')
    if not scenario_blind and scenario not in ALLOWED_SCENARIOS:
        raise ValueError('Unsupported scenario')
    if not isinstance(incident.get('timeline'), list) or not incident['timeline']:
        raise ValueError('Missing timeline')
    types = sorted({t['security_event_type'] for t in incident['timeline']})
    if objective is None:
        if scenario_blind:
            objective = (
                'Review observed events, source evidence, missing information, '
                'and contradictory observations.'
            )
        else:
            objective = (
                'Verify authentication attempts, account compromise and missing session evidence'
                if scenario == 'ssh_brute_force' else
                'Verify file content, transfer outcome, authorization and contradictory evidence'
            )
    if not isinstance(objective, str) or not objective.strip():
        raise ValueError('Investigation objective cannot be empty')
    docs, candidates = retrieve_with_metadata(
        scenario, types, top_k=top_k, objective=objective,
        scenario_blind=scenario_blind)
    if scenario_blind:
        docs = [
            {key: value for key, value in doc.items() if key not in {
                'scenario', 'source_document', 'source_sha256',
            }}
            for doc in docs
        ]
    context = {
        'schema_version': '2.0',
        'incident_id': incident['incident_id'],
        'observed_event_types': types,
        'document_count': len(docs),
        'knowledge_documents': docs,
        'retrieval_query': {
            'objective': objective,
            'event_types': types,
            'top_k': top_k,
            'candidate_count': candidates,
            'selected_ids': [d['document_id'] for d in docs],
            'formula': (
                '10*event_overlap+3*objective_token_overlap'
                if scenario_blind else
                'scenario(100/20)+10*event_overlap+3*objective_token_overlap'
            ),
            'semantic_relevance_independently_evaluated': False,
        },
        'policy': {
            'knowledge_is_incident_evidence': False,
            'ground_truth_used': False,
            'mitre_mapping_confirmed': False,
            'retrieval_score_is_confidence': False,
            'factual_findings_require_event_ids': True,
            'human_review_required': True,
        },
    }
    if not scenario_blind:
        context['incident_scenario'] = scenario
    return context
