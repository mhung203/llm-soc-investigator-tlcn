"""Classify evidence relationships, never infer file-read causality from time."""
import hashlib
import re
from datetime import datetime


def normalized_sha256(value):
    return value.lower() if isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{64}', value) else None


def relationships(context):
    posts = [e for e in context['source_events'] if e['security_event_type'] == 'http_post']
    files = [e for e in context['source_events'] if e['security_event_type'] in ('file_created', 'file_modified')]
    result = []
    for post in posts:
        for event in files:
            gap = (datetime.fromisoformat(post['timestamp']) - datetime.fromisoformat(event['timestamp'])).total_seconds()
            host_match = bool(event.get('agent_ip')) and event['agent_ip'] == post.get('src_ip')
            fim = event.get('evidence_details', {}).get('file', {})
            body = post.get('evidence_details', {}).get('http_body', {})
            left, right = normalized_sha256(fim.get('sha256_after')), normalized_sha256(body.get('body_sha256'))
            comparable = bool(left and right and body.get('body_complete'))
            status = ('content_match' if left == right else 'content_mismatch') if comparable else (
                'temporal_only' if host_match and 0 <= gap <= 60 else 'unverified')
            ids = [event['event_id'], post['event_id']]
            result.append(dict(relationship_id='REL-' + hashlib.sha256('|'.join(ids).encode()).hexdigest()[:20],
                               kind='fim_http_candidate', event_ids=ids, status=status,
                               host_match=host_match, gap_seconds=gap,
                               fim_sha256=left, post_body_sha256=right,
                               fim_path=fim.get('path'), x_filename=body.get('x_filename'),
                               supports_file_transmission=False,
                               limitations=['Content equality is not file-read/process causality or authorization.',
                                            'Mismatch concerns full observed bytes; transformations/partial transfer unresolved.',
                                            'Clock synchronization and sensor latency not verified.']))
    return result
