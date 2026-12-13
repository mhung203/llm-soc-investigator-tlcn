"""Manual-only investigation drafts and final reports.

This service reads the frozen incident context, never an LLM result or
Ground Truth. Manual artifacts are isolated under each incident's ``manual``
directory and use the same output schema and evidence validator as LLM runs.
"""

from copy import deepcopy
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from investigation.runtime.core.evidence_validator import validate_investigation_output
from soc.naming import incident_directory
from soc.pipeline import (
    digest,
    load_run,
    now,
    read_json,
    require_current,
    schema_check,
    write_json,
)
from soc.reporting import render_report


@contextmanager
def _manual_lock(folder):
    path = folder / '.manual.lock'
    try:
        stream = path.open('x')
    except FileExistsError:
        raise ValueError('Một thao tác Manual đang chạy trên run này') from None
    try:
        with stream:
            stream.write(now())
        yield
    finally:
        path.unlink()


def _paths(folder, manifest, incident_id):
    root = incident_directory(folder, manifest, incident_id)
    manual = root / 'manual'
    return root, manual, manual / 'state.json'


def _load_state(path, incident_id, context):
    if not path.is_file():
        return None
    state = read_json(path)
    if state.get('incident_id') != incident_id:
        raise ValueError('Manual state thuộc incident khác')
    if state.get('context_sha256') != digest(context):
        raise ValueError('Context đã thay đổi sau khi bắt đầu điều tra Manual')
    return state


def _elapsed(state, at=None):
    end = datetime.fromisoformat(at) if at else datetime.now(timezone.utc)
    start = datetime.fromisoformat(state['started_at'])
    paused = float(state.get('paused_seconds', 0.0))
    if state.get('paused_at'):
        paused_start = datetime.fromisoformat(state['paused_at'])
        paused += max(0.0, (end - paused_start).total_seconds())
    wall = max(0.0, (end - start).total_seconds())
    return {'wall_seconds': wall, 'paused_seconds': paused,
            'active_seconds': max(0.0, wall - paused)}


def _final_record(context, state):
    finalization = state['finalization']
    validation = validate_investigation_output(context, state['draft'])
    return {
        'incident_id': state['incident_id'], 'workflow_mode': 'manual',
        'status': 'manual_finalized', 'finalized_by': finalization['analyst'],
        'finalized_at': finalization['at'], 'reason': finalization['reason'],
        'context_sha256': state['context_sha256'], 'source_output_sha256': None,
        'manual_revision': state['revision'], 'result': deepcopy(state['draft']),
        'validation': validation, 'timing': deepcopy(finalization['timing']),
        'interpretation': 'Manual Analyst decision; not Ground Truth or automatic semantic verification.',
    }


def _complete_finalization(manual, state_path, state, context):
    """Publish a prepared final report or safely resume an interrupted publish."""
    final = manual / 'final'
    pending = manual / 'final.pending'
    record = _final_record(context, state)
    expected_markdown = render_report(
        context, {'result': state['draft']}, record['validation'], analyst_decision=record)

    if final.exists():
        report_json = final / 'report.json'
        report_md = final / 'report.md'
        if (not report_json.is_file() or not report_md.is_file()
                or read_json(report_json) != record
                or report_md.read_text(encoding='utf-8') != expected_markdown):
            raise ValueError('Thư mục final hiện có không khớp trạng thái Manual; không ghi đè')
    elif pending.exists():
        report_json = pending / 'report.json'
        report_md = pending / 'report.md'
        if report_json.exists():
            if not report_json.is_file() or read_json(report_json) != record:
                raise ValueError('report.json trong final.pending không khớp; không ghi đè')
        elif report_json.with_name(report_json.name + '.tmp').exists():
            raise ValueError('report.json.tmp còn sót; cần kiểm tra thủ công')
        else:
            write_json(report_json, record)
        if report_md.exists():
            if (not report_md.is_file()
                    or report_md.read_text(encoding='utf-8') != expected_markdown):
                raise ValueError('report.md trong final.pending không khớp; không ghi đè')
        else:
            report_md.write_text(expected_markdown, encoding='utf-8')
        if not report_json.is_file() or not report_md.is_file():
            raise ValueError('final.pending không khớp trạng thái Manual; cần kiểm tra thủ công')
        pending.rename(final)
    else:
        pending.mkdir()
        write_json(pending / 'report.json', record)
        (pending / 'report.md').write_text(expected_markdown, encoding='utf-8')
        pending.rename(final)

    state['status'] = 'finalized'
    state['finished_at'] = state['finalization']['at']
    state['timing'] = deepcopy(state['finalization']['timing'])
    state['updated_at'] = now()
    write_json(state_path, state)
    return final / 'report.md'


def start_manual(run_dir, incident_id, *, analyst):
    """Create or resume the current incident's Manual-only draft."""
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError('Cần nhập tên Analyst để bắt đầu điều tra Manual')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    _, manual, state_path = _paths(folder, manifest, incident_id)
    final = manual / 'final'
    if final.exists():
        raise ValueError('Báo cáo Manual đã khóa; không thể ghi đè')
    with _manual_lock(folder):
        state = _load_state(state_path, incident_id, context)
        if state:
            if state['status'] != 'in_progress':
                raise ValueError('Manual workflow không ở trạng thái tiếp tục được')
            return deepcopy(state)
        manual.mkdir(exist_ok=True)
        started = now()
        state = {
            'schema_version': '1.0', 'workflow_mode': 'manual',
            'incident_id': incident_id, 'context_sha256': digest(context),
            'status': 'in_progress', 'analyst': analyst.strip(),
            'revision': 0, 'started_at': started, 'updated_at': started,
            'finished_at': None, 'paused_at': None, 'paused_seconds': 0.0,
            'timing': None, 'draft': None, 'validation': None,
            'last_action': {'kind': 'start', 'at': started, 'reason': 'Bắt đầu điều tra thủ công'},
        }
        write_json(state_path, state)
        return deepcopy(state)


def manual_status(run_dir, incident_id):
    """Read Manual progress without creating files or consulting LLM output."""
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    _, _, state_path = _paths(folder, manifest, incident_id)
    with _manual_lock(folder):
        state = _load_state(state_path, incident_id, context)
        if state is None:
            return None
        result = deepcopy(state)
        result['timing'] = (deepcopy(state['timing']) if state.get('timing')
                            else _elapsed(state))
        return result


def save_manual_draft(run_dir, incident_id, *, analyst, reason, draft,
                      expected_revision=None):
    """Save a Manual-authored output draft and its current validation result."""
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError('Cần nhập tên Analyst')
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Cần nêu lý do lưu/chỉnh sửa')
    if not isinstance(draft, dict):
        raise ValueError('Manual draft phải là object')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    _, manual, state_path = _paths(folder, manifest, incident_id)
    with _manual_lock(folder):
        state = _load_state(state_path, incident_id, context)
        if state is None:
            raise ValueError('Chưa bắt đầu điều tra Manual')
        if state['status'] != 'in_progress':
            raise ValueError('Manual report đã khóa hoặc không thể sửa')
        if expected_revision is not None and state['revision'] != expected_revision:
            raise ValueError('Manual state đã thay đổi; làm mới trước khi lưu')
        if draft.get('incident_id') != incident_id:
            raise ValueError('Draft thuộc incident khác')
        validation = validate_investigation_output(context, draft)
        state['draft'] = deepcopy(draft)
        state['validation'] = validation
        state['analyst'] = analyst.strip()
        state['revision'] += 1
        state['updated_at'] = now()
        state['last_action'] = {'kind': 'save_draft', 'at': state['updated_at'],
                                'reason': reason.strip()}
        write_json(state_path, state)
        return {'state': deepcopy(state), 'validation': deepcopy(validation),
                'path': str(manual / 'state.json')}


def set_manual_paused(run_dir, incident_id, *, paused, analyst, reason,
                      expected_revision=None):
    """Pause or resume the Manual timer; elapsed wall time remains auditable."""
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError('Cần nhập tên Analyst')
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Cần nêu lý do tạm dừng/tiếp tục')
    if not isinstance(paused, bool):
        raise ValueError('paused phải là boolean')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    _, _, state_path = _paths(folder, manifest, incident_id)
    with _manual_lock(folder):
        state = _load_state(state_path, incident_id, context)
        if state is None or state['status'] != 'in_progress':
            raise ValueError('Không có Manual draft đang thực hiện')
        if expected_revision is not None and state['revision'] != expected_revision:
            raise ValueError('Manual state đã thay đổi; làm mới trước khi cập nhật timer')
        if paused and state.get('paused_at'):
            raise ValueError('Timer Manual đã tạm dừng')
        if not paused and not state.get('paused_at'):
            raise ValueError('Timer Manual chưa tạm dừng')
        at = now()
        if paused:
            state['paused_at'] = at
            kind = 'pause'
        else:
            pause_start = datetime.fromisoformat(state.pop('paused_at'))
            state['paused_seconds'] = float(state.get('paused_seconds', 0.0)) + max(
                0.0, (datetime.fromisoformat(at) - pause_start).total_seconds())
            kind = 'resume'
        state['analyst'] = analyst.strip()
        state['revision'] += 1
        state['updated_at'] = at
        state['last_action'] = {'kind': kind, 'at': at, 'reason': reason.strip()}
        write_json(state_path, state)
        result = deepcopy(state)
        result['timing'] = _elapsed(state)
        return result


def finalize_manual(run_dir, incident_id, *, analyst, reason, confirmed,
                    expected_revision=None):
    """Validate and lock the Manual report under ``manual/final``."""
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError('Cần nhập tên Analyst')
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Cần ghi kết luận của Analyst')
    if confirmed is not True:
        raise ValueError('Cần xác nhận đã rà soát chứng cứ trước khi khóa')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    _, manual, state_path = _paths(folder, manifest, incident_id)
    final = manual / 'final'
    pending = manual / 'final.pending'
    with _manual_lock(folder):
        state = _load_state(state_path, incident_id, context)
        if state is None or state['status'] not in ('in_progress', 'finalizing'):
            raise ValueError('Không có Manual draft đang chờ khóa')
        if expected_revision is not None and state['revision'] != expected_revision:
            raise ValueError('Manual state đã thay đổi; làm mới trước khi khóa')
        if state['status'] == 'finalizing':
            return _complete_finalization(manual, state_path, state, context)
        if final.exists() or pending.exists():
            raise ValueError('Đã có artifact final; cần kiểm tra trạng thái trước khi khóa lại')
        draft = state.get('draft')
        if not isinstance(draft, dict):
            raise ValueError('Chưa có báo cáo Manual để khóa')
        schema_check(draft, 'investigation/runtime/llm_grounded/output_schema.json')
        validation = validate_investigation_output(context, draft)
        if validation.get('schema_valid') is not True or validation.get('context_valid') is not True:
            raise ValueError('Manual report không hợp lệ theo schema/context: ' + str(validation['issues']))
        if validation.get('issues'):
            raise ValueError('Evidence Validator còn lỗi: ' + str(validation['issues']))
        cited = {e['event_id'] for finding in draft['findings'] for e in finding['evidence']}
        if not set(draft['summary']['evidence_event_ids']).issubset(cited):
            raise ValueError('Summary có Event ID ngoài evidence của findings')

        at = now()
        if state.get('paused_at'):
            pause_start = datetime.fromisoformat(state.pop('paused_at'))
            state['paused_seconds'] = float(state.get('paused_seconds', 0.0)) + max(
                0.0, (datetime.fromisoformat(at) - pause_start).total_seconds())
        state['status'] = 'finalizing'
        state['analyst'] = analyst.strip()
        state['revision'] += 1
        state['updated_at'] = at
        state['last_action'] = {'kind': 'finalize', 'at': at, 'reason': reason.strip()}
        state['finalization'] = {
            'analyst': analyst.strip(), 'at': at, 'reason': reason.strip(),
            'timing': _elapsed(state, at),
        }
        # Persist recoverable finalization metadata before publishing files.
        write_json(state_path, state)
        return _complete_finalization(manual, state_path, state, context)
