"""Investigation services shared by the terminal and Analyst UI."""

import fcntl
import json
import os
import re
import shutil
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from investigation.runtime.core.context_builder import (
    DEFAULT_EVENTS_ROOT,
    DEFAULT_INCIDENTS_PATH,
    load_incidents,
    load_source_events,
)
from investigation.runtime.core.scenario_blind import build_scenario_blind_context
from investigation.runtime.core.evidence_validator import validate_investigation_output
from data_processing.validation import validator as schema_validator
from data_processing.enrichment import enrich_events, observation_groups
from investigation.runtime.llm_grounded.llm_client import investigate
from investigation.runtime.shared.llm_transport import _post_openai
from investigation.runtime.core.errors import InvestigationLLMError
from investigation.runtime.shared.api_credentials import get_api_key
from soc.reporting import render_report
from soc.naming import resolve_path, incident_names, incident_directory, new_run_directory
from soc.artifact_paths import grounded_llm_dir

PROJECT = Path(__file__).resolve().parents[1]
RUNS = PROJECT / 'system_runs'
SCENARIOS = ('ssh_brute_force', 'http_data_exfiltration')
CURRENT_IMPLEMENTATION_VERSION = 'integrated-4.3'


def now():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.tmp')
    with temporary.open('x', encoding='utf-8') as stream:
        stream.write(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n')
    temporary.replace(path)


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                             allow_nan=False, separators=(',', ':')).encode()).hexdigest()


@contextmanager
def _analysis_lock(incident_root):
    lock_path = incident_root / '.analysis.lock'
    stream = lock_path.open('a+', encoding='utf-8')
    try:
        try:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Một request phân tích LLM đang chạy cho incident này') from None
        stream.seek(0)
        stream.truncate()
        stream.write(now())
        stream.flush()
        yield
    finally:
        try:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        stream.close()


def analysis_request_active(incident_root):
    """Check whether a live OS file lock protects this incident's request."""
    lock_path = Path(incident_root) / '.analysis.lock'
    if not lock_path.exists():
        return False
    with lock_path.open('a+', encoding='utf-8') as stream:
        try:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        else:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
            return False


def _publish_analysis(stage, destination):
    """Replace the current analysis only after a complete new result is ready."""
    timing_path = destination / 'workflow_timing.json'
    staged_timing_path = stage / 'workflow_timing.json'
    if timing_path.is_file() and not staged_timing_path.exists():
        shutil.copy2(timing_path, staged_timing_path)
    backup = destination.parent / ('.llm-grounded-old-' + uuid.uuid4().hex)
    moved_old = False
    try:
        if destination.exists():
            destination.rename(backup)
            moved_old = True
        stage.rename(destination)
    except Exception:
        if moved_old and backup.exists() and not destination.exists():
            backup.rename(destination)
        raise
    if backup.exists():
        shutil.rmtree(backup, ignore_errors=True)


def _recover_analysis_transaction(incident_root):
    """Restore the last committed analysis after an interrupted directory swap."""
    destination = grounded_llm_dir(incident_root)
    backups = sorted(
        [*incident_root.glob('.llm-grounded-old-*'), *incident_root.glob('.analysis-old-*')],
                     key=lambda path: path.stat().st_mtime, reverse=True)
    if not destination.exists():
        for backup in backups:
            if backup.is_dir() and any((backup / name).is_file()
                                       for name in ('llm.json', 'error.json')):
                backup.rename(destination)
                break
    for backup in backups:
        if backup.exists():
            shutil.rmtree(backup, ignore_errors=True)
    stages = [*incident_root.glob('.llm-grounded-next-*'), *incident_root.glob('.analysis-next-*')]
    for stage in stages:
        if stage.is_dir():
            shutil.rmtree(stage, ignore_errors=True)
    for report_temp in incident_root.glob('.report-next-*'):
        report_temp.unlink(missing_ok=True)


def snapshot_files():
    paths = []
    for folder in ('soc', 'investigation', 'data_processing', 'correlation', 'knowledge_base'):
        paths.extend((PROJECT / folder).glob('*.py'))
    paths.extend((PROJECT / 'investigation' / 'runtime').rglob('*.py'))
    paths.extend([PROJECT / 'investigation/runtime/llm_grounded/investigation_prompt.md',
                  PROJECT / 'investigation/runtime/llm_grounded/llm_config.json',
                  PROJECT / 'investigation/runtime/llm_grounded/output_schema.json',
                  PROJECT / 'investigation/runtime/llm_grounded/severity_rubric.md',
                  PROJECT / 'data_processing/normalized_schema.json',
                  PROJECT / 'data_processing/correlation_key_config.json',
                  PROJECT / 'correlation/incident_schema.json',
                  PROJECT / 'knowledge_base/source_paths.json',
                  PROJECT / 'knowledge_base/normalized/documents.json'])
    paths.extend((PROJECT / 'knowledge_base/playbooks').glob('*.json'))
    paths.extend((PROJECT / 'knowledge_base/mitre').glob('*.json'))
    return {str(p.relative_to(PROJECT)): sha256(p.read_bytes()).hexdigest() for p in sorted(set(paths))}


def correlate_normalized_events(events):
    """Build versioned incident groups from existing classified events only."""
    from correlation.engine import correlate_events
    from correlation.incident_builder import build_ssh_incidents, build_http_incidents

    if not isinstance(events, dict):
        raise ValueError('Normalized events must be indexed by Event ID')
    builders = {
        'ssh_brute_force': build_ssh_incidents,
        'http_data_exfiltration': build_http_incidents,
    }
    results = {}
    incidents = []
    unresolved = []
    for scenario, builder in builders.items():
        result = correlate_events(list(events.values()), scenario)
        built = builder(result)
        results[scenario] = result
        incidents.extend(built['incidents'])
        unresolved.extend(
            {'scenario': scenario, **item}
            for item in built['unresolved_evidence']
        )
    if len({item['incident_id'] for item in incidents}) != len(incidents):
        raise ValueError('Duplicate incident IDs across scenarios')
    incidents.sort(key=lambda item: (item['start_time'], item['incident_id']))
    return {
        'schema_version': '1.0',
        'source': 'existing_classified_events',
        'ground_truth_used': False,
        'scenarios': results,
    }, incidents, unresolved


def assert_snapshot(manifest):
    for name, expected in manifest['files_sha256'].items():
        path = resolve_path(PROJECT / name)
        try:
            actual = sha256(path.read_bytes()).hexdigest()
        except OSError:
            actual = None
        if not path.is_relative_to(PROJECT) or actual != expected:
            raise ValueError('Mã/cấu hình đã thay đổi; hãy tạo lần chạy mới: ' + name)


def schema_check(value, filename):
    validator = schema_validator(read_json(PROJECT / filename))
    error = next(validator.iter_errors(value), None)
    if error:
        raise ValueError(f'Sai schema {filename}: trường ' + '/'.join(map(str, error.path)))


def _raw_incidents(folder, input_dir, scenario, run_id, manifest):
    from data_processing.normalize_wazuh import normalize_file as wazuh
    from data_processing.normalize_suricata import normalize_file as suricata
    from data_processing.merge_events import merge_events
    from data_processing.classify_events import process_file
    from correlation.engine import correlate_events
    from correlation.incident_builder import build_ssh_incidents, build_http_incidents
    from correlation.incident_audit import audit_incident_evidence

    source = Path(input_dir).resolve(strict=True)
    if not source.is_dir():
        raise ValueError('input-dir phải là thư mục chứa log')
    if scenario not in SCENARIOS or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', run_id or ''):
        raise ValueError('Log mới cần scenario và run-id hợp lệ')
    raw = folder / 'raw'
    raw.mkdir()
    paths = []
    for name in ('alerts.json', 'archives.json', 'suricata_eve.json', 'traffic.pcap', 'ex001.pcap'):
        path = source / name
        if path.is_file():
            data = path.read_bytes()
            (raw / name).write_bytes(data)
            
            if name.endswith('.json'):
                paths.append(name)
            manifest['inputs'].append({'path': str(path), 'sha256': sha256(data).hexdigest()})
    if not paths:
        raise ValueError('Không có alerts.json, archives.json hoặc suricata_eve.json')
    if scenario == 'ssh_brute_force' and not any(n in paths for n in ('alerts.json', 'archives.json')):
        raise ValueError('SSH cần log Wazuh')
    if scenario == 'http_data_exfiltration' and 'suricata_eve.json' not in paths:
        raise ValueError('HTTP cần suricata_eve.json')
    normalized = folder / 'normalized' / run_id
    normalized.mkdir(parents=True)
    quality = {}
    for name in paths:
        if name == 'suricata_eve.json':
            count, skipped = suricata(raw / name, normalized / 'suricata_eve.jsonl', run_id)
        else:
            kind = name.removesuffix('.json')
            count, skipped = wazuh(raw / name, normalized / f'wazuh_{kind}.jsonl', kind, run_id)
        quality[name] = {'normalized': count, 'skipped': skipped}
    write_json(folder / 'data_quality.json', quality)
    if any(item['skipped'] for item in quality.values()):
        raise ValueError('Có dòng log bị bỏ qua; xem data_quality.json trước khi tiếp tục')
    merge_events(normalized, normalized / 'merged_events.jsonl')
    process_file(normalized / 'merged_events.jsonl', normalized / 'classified_events.jsonl')
    events = load_source_events(folder / 'normalized')
    for event in events.values():
        schema_check(event, 'data_processing/normalized_schema.json')
    result = correlate_events(list(events.values()), scenario)
    built = (build_ssh_incidents if scenario == 'ssh_brute_force' else build_http_incidents)(result)
    write_json(folder / 'correlation.json', result)
    write_json(folder / 'unresolved_evidence.json', built['unresolved_evidence'])
    write_json(folder / 'evidence_audit.json', audit_incident_evidence(built['incidents'], events))
    return built['incidents'], events


def _write_scenario_blind_contexts(incidents, events, folder, manifest, *,
                                   objective=None, top_k=2):
    """Create the sole analyst-facing context set for this system run."""
    coordinator_root = folder / 'coordinator' / 'scenario_blind_aliases'
    coordinator_root.mkdir(parents=True, exist_ok=True)
    entries = {}
    for case_number, incident in enumerate(incidents, 1):
        schema_check(incident, 'correlation/incident_schema.json')
        context, alias_map = build_scenario_blind_context(
            incident, events, objective=objective, top_k=top_k,
            case_number=case_number,
        )
        incident_alias = context['incident_metadata']['incident_id']
        if alias_map.get('incident_ids', {}).get(incident_alias) != incident['incident_id']:
            raise ValueError(f'Coordinator incident alias mismatch: case-{case_number:04d}')
        context_event_ids = set(context.get('evidence_event_ids', []))
        if context_event_ids != set(alias_map.get('event_ids', {})):
            raise ValueError(f'Coordinator evidence aliases mismatch: case-{case_number:04d}')
        if set(alias_map.get('event_ids', {}).values()) != set(incident['evidence_event_ids']):
            raise ValueError(f'Coordinator source evidence mismatch: case-{case_number:04d}')
        case_folder = f'case-{case_number:04d}'
        serialized = json.dumps(context, ensure_ascii=False, sort_keys=True)
        if context['policy'].get('scenario_blind_evaluation') is not True:
            raise ValueError(f'Context is not scenario blind: {case_folder}')
        if 'scenario' in context['incident_metadata']:
            raise ValueError(f'Scenario field leaked into {case_folder}')
        if incident['scenario'] in serialized or incident['incident_id'] in serialized:
            raise ValueError(f'Incident label leaked into {case_folder}')
        for event_id in incident['evidence_event_ids']:
            source_run = event_id.split(':', 1)[0] if ':' in event_id else None
            if source_run and re.search(
                    rf'(?<![A-Za-z0-9_-]){re.escape(source_run)}(?![A-Za-z0-9_-])',
                    serialized):
                raise ValueError(f'Source-run label leaked into {case_folder}')

        destination = folder / case_folder
        destination.mkdir()
        write_json(destination / 'context.json', context)
        (destination / 'report.md').write_text(
            render_report(context), encoding='utf-8')
        write_json(coordinator_root / f'{case_folder}.json', alias_map)
        entries[incident_alias] = {
            'folder': case_folder,
            'status': 'context_ready',
            'context_sha256': digest(context),
        }

    if len(entries) != len(incidents):
        raise ValueError('Scenario-blind incident aliases are not unique')
    manifest['incidents'] = entries
    manifest['scenario_blind'] = True
    manifest['incident_count'] = len(entries)
    return entries


def prepare(*, incident_id=None, input_dir=None, scenario=None, run_id=None,
            objective=None, top_k=2, execution_id=None, retry_of=None,
            attempt_index=None):
    if attempt_index is not None and (type(attempt_index) is not int or attempt_index < 1):
        raise ValueError('attempt-index must be a positive integer')
    if input_dir is None:
        events = load_source_events()
        incidents = load_incidents()
        source_names = incident_names(incidents)
        if incident_id:
            incidents = [i for i in incidents if i['incident_id'] == incident_id or source_names[i['incident_id']] == incident_id]
            if not incidents:
                raise ValueError('Không tìm thấy incident trong baseline')
    category = 'investigations'
    if input_dir:
        if scenario not in SCENARIOS or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', run_id or ''):
            raise ValueError('Log mới cần scenario và run-id hợp lệ')
        category = ('ssh' if scenario == SCENARIOS[0] else 'http') + '-log-import-' + run_id.lower()
    folder = new_run_directory(RUNS, category)
    manifest = {'schema_version': '1.0', 'run_id': folder.name,
                'mode': 'raw_logs' if input_dir else 'frozen_baseline',
                'created_at': now(), 'updated_at': now(), 'status': 'preparing',
                'inputs': [], 'files_sha256': snapshot_files(), 'incidents': {},
                'ground_truth_used': False,
                'implementation_version': CURRENT_IMPLEMENTATION_VERSION}
    write_json(folder / 'manifest.json', manifest)
    try:
        if input_dir:
            incidents, events = _raw_incidents(folder, input_dir, scenario, run_id, manifest)
        else:
            paths = sorted(DEFAULT_EVENTS_ROOT.glob('*/classified_events.jsonl'))
            paths.insert(0, DEFAULT_INCIDENTS_PATH)
            manifest['inputs'] = [{'path': str(p), 'sha256': sha256(p.read_bytes()).hexdigest()} for p in paths]
        def locate(event):
            if input_dir:
                return folder / 'raw' / event['source_file']
            source_run = event['event_id'].split(':')[0]
            base = PROJECT / 'dataset/runs' / ('brute_force' if source_run.startswith('BF-') else 'data_exfiltration') / source_run
            if source_run == 'EX-001':
                base = base / 'retry-01'
            return base / event['source_file']
        events, enrichment_quality = enrich_events(events, locate)
        for event in events.values():
            schema_check(event, 'data_processing/normalized_schema.json')
        write_json(folder / 'enriched_events.json', list(events.values()))
        write_json(folder / 'observation_groups.json', observation_groups(events))
        write_json(folder / 'enrichment_quality.json', enrichment_quality)
        for item in enrichment_quality:
            if item.get('status') == 'parsed':
                manifest['inputs'].append({'path': item['source'], 'sha256': item['sha256']})
        # Source hashes include original raw evidence, never GT/labels.
        for path, checksum in sorted({(e['provenance']['source_path'], e['provenance']['source_sha256']) for e in events.values()}):
            manifest['inputs'].append({'path': path, 'sha256': checksum})
        source_states = []
        if input_dir:
            for name in ('alerts.json', 'archives.json', 'suricata_eve.json'):
                p = folder / 'raw' / name
                source_states.append({'name': name, 'state': 'missing' if not p.exists() else 'empty' if not p.stat().st_size else 'present'})
        write_json(folder / 'execution_manifest.json', {
            'processing_run_id': folder.name, 'recorded_at_utc': now(),
            'execution_id': execution_id, 'retry_of': retry_of, 'attempt_index': attempt_index,
            'execution_identity_verified': False, 'clock_synchronization': 'not_verified',
            'source_states': source_states,
            'execution_identity_note': 'Operator metadata only; one processing run need not equal one attack execution/POST.',
        })
        _write_scenario_blind_contexts(
            incidents, events, folder, manifest, objective=objective, top_k=top_k)
        manifest['status'] = 'ready' if incidents else 'no_incidents'
    except Exception as error:
        manifest['status'] = 'failed'
        manifest['error_type'] = type(error).__name__
        raise
    finally:
        manifest['updated_at'] = now()
        write_json(folder / 'manifest.json', manifest)
        print('Run directory:', folder)
    return folder


def load_run(run_dir, incident_id):
    folder = resolve_path(run_dir)
    if not folder.is_relative_to(RUNS.resolve()) or folder == RUNS.resolve():
        raise ValueError('Run phải nằm trong system_runs')
    manifest = read_json(folder / 'manifest.json')
    destination = incident_directory(folder, manifest, incident_id)
    context = read_json(destination / 'context.json')
    canonical_id = context['incident_metadata']['incident_id']
    if digest(context) != manifest['incidents'][canonical_id]['context_sha256']:
        raise ValueError('Context đã thay đổi so với manifest')
    return folder, manifest, context


def analyze(run_dir, incident_id, *, live=False, result_file=None,
            on_request_started=None):
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    incident_root = incident_directory(folder, manifest, incident_id)
    if not live and result_file is None:
        raise ValueError('Cần --live để gọi API hoặc --result-file để dùng kết quả thật đã lưu')
    if live:
        assert_snapshot(manifest)
        if not get_api_key():
            raise ValueError('Chưa cấu hình API key. Chạy scripts/configure_api_key.py hoặc đặt OPENAI_API_KEY.')
    else:
        source = resolve_path(result_file)
        saved = read_json(source)
        run = saved.get('run', saved)
        if not isinstance(run, dict) or not isinstance(run.get('result'), dict):
            raise ValueError('Tệp không có kết quả LLM')
        if saved.get('context_sha256') and saved['context_sha256'] != digest(context):
            raise ValueError('Kết quả đã lưu thuộc context khác')
        if run['result'].get('incident_id') != incident_id:
            raise ValueError('Kết quả thuộc incident khác')
        schema_check(run['result'], 'investigation/runtime/llm_grounded/output_schema.json')
    destination = grounded_llm_dir(incident_root)
    item = manifest['incidents'][incident_id]
    with _analysis_lock(incident_root):
        if (incident_root / 'final').exists() or (incident_root / 'final.pending').exists():
            raise ValueError('Báo cáo đã khóa; không thể thay kết quả LLM hiện tại')
        _recover_analysis_transaction(incident_root)
        previous_success = (destination / 'llm.json').is_file()
        if item.get('status') == 'analyzing':
            item['status'] = 'awaiting_analyst_review' if previous_success else 'failed'
        previous_status = item.get('status', 'context_ready')
        stage = Path(tempfile.mkdtemp(prefix='.llm-grounded-next-', dir=incident_root))
        report_temp = incident_root / ('.report-next-' + uuid.uuid4().hex)
        analysis_start = time.perf_counter()
        attempts = []
        succeeded = False
        item.update(status='analyzing', analysis_started_at=now())
        manifest['updated_at'] = now()
        try:
            write_json(folder / 'manifest.json', manifest)
            if live:
                def send(payload, timeout):
                    attempt = {'number': 1, 'started_at_utc': now(), 'status': 'started',
                               'request_sha256': digest(payload), 'model': payload['model']}
                    attempts.append(attempt)
                    write_json(stage / 'attempts.json', attempts)
                    if on_request_started is not None:
                        on_request_started()
                    started = time.perf_counter()
                    try:
                        response = _post_openai(payload, timeout)
                        attempt['status'] = response.get('status', 'unknown')
                    except Exception:
                        attempt['status'] = 'transport_failed'
                        raise
                    finally:
                        attempt['finished_at_utc'] = now()
                        attempt['latency_seconds'] = time.perf_counter() - started
                        write_json(stage / 'attempts.json', attempts)
                    write_json(stage / 'api_response.json', response)
                    return response

                run = investigate(context, transport=send, allow_live=True,
                                  timeout_seconds=120, max_output_tokens=25000)
                origin = {'kind': 'live_api', 'prompt_sha256': run['run_metadata'].get('prompt_sha256'),
                          'context_sha256': digest(context)}
            else:
                origin = {'kind': 'saved_llm_result', 'path': str(source),
                          'file_sha256': sha256(source.read_bytes()).hexdigest(),
                          'historical_prompt_sha256': saved.get('prompt_sha256'),
                          'context_fingerprint_verified': bool(saved.get('context_sha256'))}
            write_json(stage / 'llm.json', run)
            write_json(stage / 'origin.json', origin)
            validation = validate_investigation_output(context, run['result'])
            write_json(stage / 'validation.json', validation)
            report = {'incident_id': incident_id, 'context_sha256': digest(context),
                      'status': 'awaiting_analyst_review', 'origin': origin,
                      'llm': run, 'validation': validation,
                      'analyst_decision': None, 'human_review_required': True}
            write_json(stage / 'report.json', report)
            rendered_report = render_report(context, run, validation)
            report_temp.write_text(rendered_report, encoding='utf-8')
            api_latency = attempts[0].get('latency_seconds') if attempts else None
            write_json(stage / 'telemetry.json', {
                'kind': 'live_api' if live else 'saved_result_import',
                'attempt_count': len(attempts), 'retries': 0,
                'analysis_wall_seconds': time.perf_counter() - analysis_start,
                'api_latency_seconds': api_latency,
                'context_sha256': digest(context), 'finished_at_utc': now(),
            })
            _publish_analysis(stage, destination)
            succeeded = True
            try:
                os.replace(report_temp, incident_root / 'report.md')
            except OSError as error:
                item['report_mirror_warning'] = type(error).__name__
            item.update(status='awaiting_analyst_review', validator_status=validation['status'],
                        analysis_generation=int(item.get('analysis_generation', 0)) + 1)
            item.pop('last_analysis_error', None)
        except Exception as error:
            detail = {'error_type': type(error).__name__}
            if isinstance(error, InvestigationLLMError):
                detail.update(code=error.code, api_error=error.api_error)
            if destination.exists():
                error_path = 'last_error.json' if previous_success else 'error.json'
                write_json(destination / error_path, detail)
                if attempts:
                    attempt_path = 'last_attempts.json' if previous_success else 'attempts.json'
                    write_json(destination / attempt_path, attempts)
                response_path = stage / 'api_response.json'
                if previous_success and response_path.is_file():
                    write_json(destination / 'last_api_response.json', read_json(response_path))
            else:
                destination.mkdir()
                write_json(destination / 'error.json', detail)
                if attempts:
                    write_json(destination / 'attempts.json', attempts)
            item['status'] = (previous_status if previous_success and previous_status != 'analyzing'
                              else 'awaiting_analyst_review' if previous_success
                              else 'failed')
            item['last_analysis_error'] = detail
            raise
        finally:
            if stage.exists():
                shutil.rmtree(stage, ignore_errors=True)
            report_temp.unlink(missing_ok=True)
            elapsed = time.perf_counter() - analysis_start
            api_latency = attempts[0].get('latency_seconds') if attempts else None
            telemetry = {
                'kind': 'live_api' if live else 'saved_result_import',
                'attempt_count': len(attempts), 'retries': 0,
                'analysis_wall_seconds': elapsed,
                'api_latency_seconds': api_latency,
                'context_sha256': digest(context), 'finished_at_utc': now(),
                'status': 'completed' if succeeded else 'failed',
            }
            if not succeeded:
                telemetry_path = destination / ('last_telemetry.json' if previous_success else 'telemetry.json')
                write_json(telemetry_path, telemetry)
            try:
                from soc.llm_timing import record_llm_analysis_attempt
                record_llm_analysis_attempt(
                    folder, incident_id, analysis_wall_seconds=elapsed,
                    api_latency_seconds=api_latency, succeeded=succeeded)
            except (OSError, ValueError, KeyError):
                pass
            item['analysis_finished_at'] = now()
            manifest['updated_at'] = now()
            write_json(folder / 'manifest.json', manifest)
    return incident_root / 'report.md'


def require_current(manifest):
    """Historical outputs are viewable data, never an alternate implementation."""
    if manifest.get('implementation_version') != CURRENT_IMPLEMENTATION_VERSION:
        raise ValueError('Phiên lịch sử chỉ đọc; hãy tạo phiên mới để phân tích hoặc review bằng mã hiện tại.')
    assert_snapshot(manifest)
