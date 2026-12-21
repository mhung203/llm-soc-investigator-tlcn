"""Analyst decisions, immutable review revisions and finalized reports."""

from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path

from investigation.runtime.core.evidence_validator import fingerprint_output
from investigation.runtime.core.evidence_validator import validate_investigation_output
from soc.pipeline import load_run, read_json, write_json, digest, now, require_current
from soc.reporting import render_report
from soc.naming import incident_directory
from soc.llm_timing import finalize_llm_timing, llm_timing_status, set_llm_timing_paused
from soc.artifact_paths import grounded_llm_dir

SECTIONS = ('summary', 'severity', 'mitre_attack', 'recommendations', 'limitations')


@contextmanager
def _lock(folder):
    path = folder / '.review.lock'
    try:
        stream = path.open('x')
    except FileExistsError:
        raise ValueError('Một thao tác review đang chạy trên run này') from None
    try:
        with stream:
            stream.write(now())
        yield
    finally:
        path.unlink()


def _pending_state(run, context, *, revision=0, previous_sha256=None,
                   analysis_generation=0):
    incident_id = context['incident_metadata']['incident_id']
    ids = [f['finding_id'] for f in run['result']['findings']]
    if len(ids) != len(set(ids)):
        raise ValueError('Output có finding_id trùng; chưa thể tạo review theo ID')
    return {
        'schema_version': '1.0', 'incident_id': incident_id,
        'source_output_sha256': fingerprint_output(run['result']),
        'context_sha256': digest(context),
        'analysis_generation': analysis_generation,
        'output_schema_version': run['result']['schema_version'],
        'revision': revision, 'previous_sha256': previous_sha256, 'created_at': now(),
        'status': 'in_review', 'action': None,
        'findings': {f['finding_id']: {'value': deepcopy(f), 'decision': 'pending', 'origin': 'llm'}
                     for f in run['result']['findings']},
        'sections': {key: {'value': deepcopy(run['result'][key]), 'decision': 'pending'} for key in SECTIONS},
    }


def _load(folder, incident_id, context):
    manifest = read_json(folder / 'manifest.json')
    root = incident_directory(folder, manifest, incident_id)
    analysis_generation = int(manifest['incidents'][incident_id].get('analysis_generation', 0))
    run = read_json(grounded_llm_dir(root) / 'llm.json')
    source_hash = fingerprint_output(run['result'])
    history = root / 'review'
    versions = sorted(history.glob('revision-*.json')) if history.exists() else []
    if versions:
        previous_hash = None
        state = None
        for number, path in enumerate(versions, 1):
            item = read_json(path)
            if (path.name != f'revision-{number:06d}.json'
                    or item['revision'] != number or item['previous_sha256'] != previous_hash):
                raise ValueError('Lịch sử review không liên tục hoặc đã thay đổi')
            previous_hash = digest(item)
            state = item
        if state['context_sha256'] != digest(context):
            raise ValueError('Context đã thay đổi sau khi bắt đầu review')
        if (state['source_output_sha256'] != source_hash
                or state.get('analysis_generation', 0) != analysis_generation):
            # A newer successful LLM response replaces the active output. Start
            # a fresh pending review while retaining the Analyst revision chain.
            reset = _pending_state(run, context, revision=state['revision'],
                                   previous_sha256=previous_hash,
                                   analysis_generation=analysis_generation)
            return reset, previous_hash
        return state, previous_hash
    return _pending_state(run, context, analysis_generation=analysis_generation), None


def _compose(state):
    return {
        'schema_version': state['output_schema_version'], 'incident_id': state['incident_id'],
        'findings': [deepcopy(f['value']) for f in state['findings'].values() if f['decision'] != 'rejected'],
        **{key: deepcopy(item['value']) for key, item in state['sections'].items()},
    }


def _validation(context, state):
    report = validate_investigation_output(context, _compose(state))
    if not report['schema_valid']:
        raise ValueError('Bản chỉnh sửa sai output schema: ' + str(report['issues']))
    return report


def _save(root, state, previous_hash, actor, action, target, reason, *,
          change=None, persist=True):
    state['revision'] += 1
    state['previous_sha256'] = previous_hash
    state['action'] = {'analyst': actor, 'kind': action, 'target': target, 'reason': reason, 'at': now()}
    if change is not None:
        state['action']['change'] = deepcopy(change)
    history = root / 'review'
    history.mkdir(exist_ok=True)
    path = history / f"revision-{state['revision']:06d}.json"
    if path.exists():
        raise ValueError('Không ghi đè revision review')
    if persist:
        write_json(path, state)
    return path


def _review_change_record(*, before_exists, before_value, before_decision,
                          after_value, after_decision):
    """Summarize a review target's before/after content without duplicating it.

    Full target values remain available in the immutable adjacent revision
    snapshots. Hashes make content changes machine-readable for later review.
    """
    before_hash = digest(before_value) if before_exists else None
    after_hash = digest(after_value)
    return {
        'before_decision': before_decision,
        'after_decision': after_decision,
        'before_value_sha256': before_hash,
        'after_value_sha256': after_hash,
        'value_changed': before_hash != after_hash,
    }


def review_status(run_dir, incident_id):
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    state, _ = _load(folder, incident_id, context)
    return {'state': state, 'validation': _validation(context, state)}


def decide(run_dir, incident_id, *, action, analyst, reason, finding_id=None,
           section=None, value=None, expected_revision=None):
    if not isinstance(analyst, str) or not analyst.strip() or not isinstance(reason, str) or not reason.strip():
        raise ValueError('Cần analyst và reason không rỗng cho mọi quyết định')
    if action not in ('accept', 'edit', 'reject', 'add'):
        raise ValueError('Thao tác review không hợp lệ')
    if (finding_id is None) == (section is None):
        raise ValueError('Chọn đúng một finding hoặc section')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    root = incident_directory(folder, read_json(folder / 'manifest.json'), incident_id)
    with _lock(folder):
        state, previous_hash = _load(folder, incident_id, context)
        if expected_revision is not None and state['revision'] != expected_revision:
            raise ValueError('Review đã thay đổi ở phiên khác; làm mới trang trước khi quyết định')
        if state['status'] == 'finalized':
            raise ValueError('Báo cáo đã khóa; tạo run mới để điều tra tiếp')
        if section:
            if section not in SECTIONS or action == 'add':
                raise ValueError('Section hoặc thao tác không hợp lệ')
            item = state['sections'][section]
            target = '/' + section
            before_exists = True
            before_value = deepcopy(item['value'])
            before_decision = item['decision']
        else:
            target = finding_id
            before_exists = finding_id in state['findings']
            before_value = (
                deepcopy(state['findings'][finding_id]['value'])
                if before_exists else None
            )
            before_decision = (
                state['findings'][finding_id]['decision']
                if before_exists else None
            )
            if action == 'add':
                if finding_id in state['findings'] or not isinstance(value, dict):
                    raise ValueError('Finding bổ sung phải là object có ID mới')
                if value.get('finding_id') != finding_id:
                    raise ValueError('finding_id trong dữ liệu phải khớp ID đã chọn')
                state['findings'][finding_id] = {'value': deepcopy(value), 'decision': 'pending', 'origin': 'analyst'}
            if finding_id not in state['findings']:
                raise ValueError('Không tìm thấy finding')
            item = state['findings'][finding_id]
        previous_decision = item['decision']
        if action == 'edit':
            if value is None:
                raise ValueError('Sửa nội dung cần --file JSON')
            if finding_id and (not isinstance(value, dict) or value.get('finding_id') != finding_id):
                raise ValueError('Không đổi finding_id khi sửa')
            item.update(value=deepcopy(value), decision='pending')
        elif action == 'reject':
            if section and section not in ('mitre_attack', 'recommendations', 'limitations'):
                raise ValueError('Summary/severity là bắt buộc; dùng edit để diễn đạt thiếu bằng chứng')
            item['decision'] = 'rejected'
            if section:
                item['value'] = []
        elif action == 'accept':
            item['decision'] = 'accepted'
        # Changing findings invalidates section approvals derived from them.
        if finding_id and (action in ('edit', 'reject', 'add')
                           or (action == 'accept' and previous_decision == 'rejected')):
            for dependent in state['sections'].values():
                if dependent['decision'] == 'accepted':
                    dependent['decision'] = 'pending'
        report = _validation(context, state)
        if action == 'accept':
            if section:
                prefix = '/' + section
            else:
                included = [key for key, f in state['findings'].items() if f['decision'] != 'rejected']
                prefix = f'/findings/{included.index(finding_id)}'
            if any(i['path'] == prefix or i['path'].startswith(prefix + '/') for i in report['issues']):
                raise ValueError('Mục đang có lỗi validator; sửa evidence hoặc loại bỏ trước khi chấp nhận')
        after_value = deepcopy(item['value'])
        change = _review_change_record(
            before_exists=before_exists,
            before_value=before_value,
            before_decision=before_decision,
            after_value=after_value,
            after_decision=item['decision'],
        )
        path = _save(root, state, previous_hash, analyst, action, target, reason,
                     change=change)
        manifest = read_json(folder / 'manifest.json')
        manifest['incidents'][incident_id]['status'] = 'in_review'
        manifest['updated_at'] = now()
        write_json(folder / 'manifest.json', manifest)
        return path


def _mark_finalized(folder, incident_id):
    manifest = read_json(folder / 'manifest.json')
    manifest['incidents'][incident_id]['status'] = 'analyst_finalized'
    manifest['updated_at'] = now()
    write_json(folder / 'manifest.json', manifest)


def finalize(run_dir, incident_id, *, analyst, reason, expected_revision=None):
    if not isinstance(analyst, str) or not analyst.strip() or not isinstance(reason, str) or not reason.strip():
        raise ValueError('Cần analyst và reason để khóa báo cáo')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    root = incident_directory(folder, read_json(folder / 'manifest.json'), incident_id)
    timing = llm_timing_status(folder, incident_id)
    if timing and timing['status'] == 'in_progress' and timing.get('paused_at'):
        timing = set_llm_timing_paused(
            folder, incident_id, paused=False, analyst=analyst,
            reason='Tự tiếp tục phép đo nền khi khóa báo cáo',
            expected_revision=timing['revision'])
    with _lock(folder):
        state, previous_hash = _load(folder, incident_id, context)
        if expected_revision is not None and state['revision'] != expected_revision:
            raise ValueError('Review đã thay đổi ở phiên khác; làm mới trang trước khi khóa báo cáo')
        if state['status'] == 'finalized' and (root / 'final.pending/report.json').is_file() and not (root / 'final').exists():
            # Recover the last atomic publication step without changing decisions.
            saved = read_json(root / 'final.pending/report.json')
            if saved['review_sha256'] != digest(state):
                raise ValueError('Bản final chờ công bố không khớp revision đã khóa')
            if not (root / 'final.pending/report.md').is_file():
                raise ValueError('Bản final chờ công bố thiếu report.md')
            (root / 'final.pending').rename(root / 'final')
            _mark_finalized(folder, incident_id)
            finalize_llm_timing(
                folder, incident_id, analyst=saved['finalized_by'], reason=saved['reason'],
                finalized_at=saved['finalized_at'],
                expected_revision=timing['revision'] if timing else None)
            return root / 'final/report.md'
        if state['status'] == 'finalized' or (root / 'final').exists():
            raise ValueError('Báo cáo đã khóa hoặc đang có thư mục final; không ghi đè')
        pending = [key for key, f in state['findings'].items() if f['decision'] == 'pending']
        pending += [key for key, s in state['sections'].items() if s['decision'] == 'pending']
        if pending:
            raise ValueError('Còn mục chưa xử lý: ' + ', '.join(pending))
        result = _compose(state)
        validation = _validation(context, state)
        if validation['issues']:
            raise ValueError('Còn lỗi validator: ' + str(validation['issues']))
        cited = {e['event_id'] for f in result['findings'] for e in f['evidence']}
        if not set(result['summary']['evidence_event_ids']).issubset(cited):
            raise ValueError('Summary có Event ID ngoài evidence của findings còn giữ')
        state['status'] = 'finalized'
        revision = _save(root, state, previous_hash, analyst, 'finalize', '/', reason, persist=False)
        final = root / 'final.pending'
        final.mkdir()
        original = read_json(grounded_llm_dir(root) / 'llm.json')
        record = {'incident_id': incident_id, 'status': 'analyst_finalized', 'finalized_by': analyst,
                  'finalized_at': state['action']['at'], 'reason': reason,
                  'source_output_sha256': state['source_output_sha256'],
                  'context_sha256': state['context_sha256'], 'review_revision': revision.name,
                  'review_sha256': digest(state), 'result': result, 'validation': validation,
                  'interpretation': 'Analyst decision; not Ground Truth or automatic semantic verification.'}
        write_json(final / 'report.json', record)
        rendered = render_report(context, {'result': result}, validation,
                                 analyst_decision=record)
        (final / 'report.md').write_text(rendered, encoding='utf-8')
        # Keep original LLM output, validation and provisional report intact.
        assert fingerprint_output(original['result']) == state['source_output_sha256']
        write_json(revision, state)
        final.rename(root / 'final')
        _mark_finalized(folder, incident_id)
        finalize_llm_timing(
            folder, incident_id, analyst=analyst, reason=reason,
            finalized_at=record['finalized_at'],
            expected_revision=timing['revision'] if timing else None)
        return root / 'final/report.md'
