"""Add source-backed fields to copies; never read GT or modify source files."""
import hashlib
import json
import re
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from data_processing.pcap import requests_from_pcap


def enrich_events(events, locate):
    enriched = deepcopy(events)
    files, captures, quality = {}, {}, []
    for eid, event in enriched.items():
        path = Path(locate(event))
        if path.name not in ('alerts.json', 'archives.json', 'suricata_eve.json'):
            raise ValueError('Unsupported evidence source basename')
        if path not in files:
            content = path.read_bytes()
            files[path] = (content.decode('utf8').splitlines(), hashlib.sha256(content).hexdigest())
        lines, checksum = files[path]
        number = event['source_line']
        if not isinstance(number, int) or isinstance(number, bool) or not 1 <= number <= len(lines):
            raise ValueError('Invalid source position: ' + eid)
        raw = json.loads(lines[number - 1])
        if event['source'] == 'wazuh':
            if raw.get('full_log') != event['raw_log']:
                raise ValueError('Source content mismatch: ' + eid)
        elif json.loads(event['raw_log']) != raw:
            raise ValueError('EVE source content mismatch: ' + eid)
        event['provenance'] = dict(source_path=str(path), source_sha256=checksum,
                                   source_line=number, source_timestamp=raw.get('timestamp'),
                                   clock_synchronized='not_verified',
                                   timestamp_semantics='sensor record time; not causal ordering proof')
        details = {}
        if event['source'] == 'wazuh':
            agent, check = raw.get('agent') or {}, raw.get('syscheck') or {}
            details['agent_id'] = agent.get('id')
            match = re.match(r'^\w{3}\s+\d+\s+\d\d:\d\d:\d\d\s+\S+\s+(\S+?)\[(\d+)\]:', event.get('raw_log') or '')
            details['process_identity'] = dict(program=match[1] if match else None,
                                                pid=match[2] if match else None,
                                                boot_id=None, process_start=None,
                                                limitation='PID reuse/parent-child linkage unverified')
            if check:
                details['file'] = {k: check.get(k) for k in
                                   ('path', 'event', 'sha256_after', 'sha256_before', 'inode_after', 'size_after')}
            data = raw.get('data') or {}
            details['source_ports'] = {k: data.get(k) for k in ('srcport', 'dstport')}
        else:
            details['ssh_versions'] = deepcopy(raw.get('ssh') or {})
            details['http'] = deepcopy(raw.get('http') or {})
            if event.get('security_event_type') == 'http_post':
                folder = path.parent
                if folder not in captures:
                    paths = [p for name in ('traffic.pcap', 'ex001.pcap') if (p := folder / name).is_file()]
                    if len(paths) > 1:
                        captures[folder] = []
                        quality.append(dict(source=str(folder), status='ambiguous_capture', reason='Multiple captures; no arbitrary choice'))
                    elif paths:
                        try:
                            captures[folder] = requests_from_pcap(paths[0])
                            quality.append(dict(source=str(paths[0]), status='parsed', sha256=hashlib.sha256(paths[0].read_bytes()).hexdigest()))
                        except (ValueError, UnicodeError, IndexError, OSError) as error:
                            captures[folder] = []
                            quality.append(dict(source=str(paths[0]), status='not_verified', reason=str(error)))
                    else:
                        captures[folder] = []
                        quality.append(dict(source=str(folder), status='capture_missing'))
                endpoint = [event.get(k) for k in ('src_ip', 'src_port', 'dst_ip', 'dst_port')]
                matches = [m for m in captures[folder] if m['endpoint'] == endpoint]
                if len(matches) == 1:
                    details['http_body'] = deepcopy(matches[0])
                elif len(matches) > 1:
                    quality.append(dict(event_id=eid, status='ambiguous_request'))
        event['evidence_details'] = details
    return enriched, quality


def observation_groups(events):
    """Exact message equivalence across Wazuh channels, not activity deduplication."""
    buckets = {}
    for eid, event in sorted(events.items()):
        if event['source'] == 'wazuh':
            identity = [event.get('agent_ip'), event.get('host'),
                        event.get('evidence_details', {}).get('agent_id'),
                        datetime.fromisoformat(event['timestamp']).isoformat(), event.get('raw_log')]
        else:
            identity = ['record', eid]
        key = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
        buckets.setdefault(key, []).append(eid)
    return [dict(observation_id='OBS-' + key[:20], event_ids=ids,
                 independent_activity_verified=False) for key, ids in sorted(buckets.items())]
