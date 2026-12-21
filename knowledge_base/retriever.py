"""Source-verified objective and event-type knowledge retrieval."""
import json
import hashlib
import re
from copy import deepcopy
from pathlib import Path
COLLECTION_PATH = Path(__file__).parent / 'normalized/documents.json'
ALLOWED_SCENARIOS = {'ssh_brute_force', 'http_data_exfiltration'}


def load_knowledge(collection_path=None):
    path = Path(collection_path) if collection_path else COLLECTION_PATH
    root = path.resolve().parent.parent
    data = json.loads(path.read_text())
    if data.get('ground_truth_used_for_retrieval') is not False or data.get('knowledge_is_incident_evidence') is not False:
        raise ValueError('Knowledge/evidence policy missing')
    docs = data['documents']
    if len({d['document_id'] for d in docs}) != len(docs):
        raise ValueError('Duplicate document IDs')
    aliases_path = root / 'source_paths.json'
    aliases = json.loads(aliases_path.read_text()) if aliases_path.exists() else {}
    for doc in docs:
        source = (root / aliases.get(doc['source_document'], doc['source_document'])).resolve()
        if not source.is_relative_to(root) or hashlib.sha256(source.read_bytes()).hexdigest() != doc['source_sha256']:
            raise ValueError('Knowledge source checksum mismatch')
        if doc['mapping_policy'] != 'candidate_requires_evidence_review':
            raise ValueError('Unsafe knowledge mapping policy')
    return deepcopy(docs)


def retrieve_with_metadata(incident_type, event_types=None, keywords=None, top_k=2,
                           collection_path=None, *, objective=None,
                           scenario_blind=False):
    """Retrieve guidance, optionally ranking without scenario metadata."""
    if type(scenario_blind) is not bool:
        raise ValueError('scenario_blind must be a boolean')
    if not scenario_blind and incident_type not in ALLOWED_SCENARIOS:
        raise ValueError('Unsupported incident type')
    if type(top_k) is not int or not 1 <= top_k <= 6:
        raise ValueError('top_k must be 1..6')
    if objective is None:
        objective = ' '.join([keywords] if isinstance(keywords, str) else (keywords or []))
    if not isinstance(objective, str) or len(objective) > 1000:
        raise ValueError('Invalid investigation objective')
    tokens = lambda text: set(re.findall(r'[a-z0-9_]+', text.lower()))
    query = tokens(objective)
    types = {event_types} if isinstance(event_types, str) else set(event_types or [])
    result = []
    candidates = 0
    for doc in load_knowledge(collection_path):
        if not scenario_blind and doc['scenario'] not in (incident_type, 'both'):
            continue
        candidates += 1
        matched = sorted(types & set(doc['evidence_to_check']))
        searchable = ' '.join([doc['title'], doc['behavior'], *doc['investigation_steps'],
                               *doc.get('additional_evidence_to_request', []), *doc['evidence_to_check']])
        words = sorted(query & tokens(searchable))
        scenario_score = (
            0 if scenario_blind else
            (100 if doc['scenario'] == incident_type else 20)
        )
        score = scenario_score + 10 * len(matched) + 3 * len(words)
        doc['relevance_score'] = score
        reasons = ['event_types_and_objective']
        if not scenario_blind:
            reasons.insert(0, 'scenario_filter')
        doc['retrieval'] = dict(relevance_score=score, reasons=reasons,
                                matched_event_types=matched, matched_keywords=words)
        result.append(doc)
    selected = sorted(result, key=lambda d: (-d['relevance_score'], d['document_id']))[:top_k]
    return selected, candidates


def retrieve(incident_type, event_types=None, keywords=None, top_k=2,
             collection_path=None, *, objective=None, scenario_blind=False):
    """Return ranked guidance documents, preserving the original API."""
    documents, _ = retrieve_with_metadata(
        incident_type, event_types, keywords, top_k, collection_path,
        objective=objective, scenario_blind=scenario_blind,
    )
    return documents
