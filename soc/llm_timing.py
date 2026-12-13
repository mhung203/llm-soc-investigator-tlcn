"""End-to-end timing for future LLM-assisted Analyst investigations."""

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone

from soc.naming import incident_directory
from soc.pipeline import digest, load_run, now, read_json, require_current, write_json
from soc.artifact_paths import grounded_llm_dir, llm_workflow_timing_path


def _paths(folder, manifest, incident_id):
    root = incident_directory(folder, manifest, incident_id)
    timing_path = llm_workflow_timing_path(root)
    return root, timing_path.parent, timing_path


@contextmanager
def _lock(folder):
    path = folder / '.llm-timing.lock'
    try:
        stream = path.open('x')
    except FileExistsError:
        raise ValueError('Một thao tác đo thời gian LLM đang chạy trên run này') from None
    try:
        with stream:
            stream.write(now())
        yield
    finally:
        path.unlink()


def _load_state(path, incident_id, context):
    if not path.is_file():
        return None
    state = read_json(path)
    if state.get('incident_id') != incident_id:
        raise ValueError('Trạng thái timing thuộc incident khác')
    if state.get('context_sha256') != digest(context):
        raise ValueError('Context đã thay đổi sau khi bắt đầu đo thời gian')
    return state


def _elapsed(state, at=None):
    end = datetime.fromisoformat(at) if at else datetime.now(timezone.utc)
    start = datetime.fromisoformat(state['started_at'])
    paused = float(state.get('paused_seconds', 0.0))
    if state.get('paused_at'):
        paused_start = datetime.fromisoformat(state['paused_at'])
        paused += max(0.0, (end - paused_start).total_seconds())
    wall = max(0.0, (end - start).total_seconds())
    return {
        'wall_seconds': wall,
        'paused_seconds': paused,
        'active_seconds': max(0.0, wall - paused),
    }


def _previous_timing(state):
    sessions = state.get('previous_sessions', [])
    wall = sum(float(item.get('timing', {}).get('wall_seconds', 0.0)) for item in sessions)
    paused = sum(float(item.get('timing', {}).get('paused_seconds', 0.0)) for item in sessions)
    active = sum(float(item.get('timing', {}).get('active_seconds', 0.0)) for item in sessions)
    return {'wall_seconds': wall, 'paused_seconds': paused, 'active_seconds': active}


def _total_elapsed(state, at=None):
    current = _elapsed(state, at)
    previous = _previous_timing(state)
    return {key: current[key] + previous[key] for key in current}


def _analysis_totals(state):
    totals = {'analysis_call_count': 0, 'successful_call_count': 0,
              'analysis_wall_seconds_total': 0.0, 'api_latency_seconds_total': 0.0}
    sessions = [*state.get('previous_sessions', []), state]
    for session in sessions:
        metrics = session.get('analysis_metrics', {})
        for key in totals:
            totals[key] += metrics.get(key, 0) or 0
    return totals


def _with_analysis_metrics(root, timing, state=None):
    """Add model wait separately; do not confuse it with analyst effort."""
    telemetry_path = grounded_llm_dir(root) / 'telemetry.json'
    telemetry = read_json(telemetry_path) if telemetry_path.is_file() else {}
    totals = _analysis_totals(state or {})
    api_latency = (totals['api_latency_seconds_total'] if totals['analysis_call_count']
                   else telemetry.get('api_latency_seconds'))
    analysis_wall = (totals['analysis_wall_seconds_total'] if totals['analysis_call_count']
                     else telemetry.get('analysis_wall_seconds'))
    analyst_active = (max(0.0, timing['active_seconds'] - api_latency)
                      if isinstance(api_latency, (int, float)) and not isinstance(api_latency, bool)
                      else None)
    return {
        **timing,
        'analysis_wall_seconds': analysis_wall,
        'api_latency_seconds': api_latency,
        'analyst_active_seconds': analyst_active,
        'analysis_call_count': totals['analysis_call_count'] or telemetry.get('attempt_count', 0),
    }


def _new_state(incident_id, context, analyst, *, started_at, revision=0,
              previous_sessions=None):
    state = {
        'schema_version': '1.0', 'workflow_mode': 'llm_assisted',
        'incident_id': incident_id, 'context_sha256': digest(context),
        'status': 'in_progress', 'analyst': analyst.strip(), 'revision': revision,
        'started_at': started_at, 'updated_at': started_at, 'finished_at': None,
        'paused_at': None, 'paused_seconds': 0.0, 'timing': None,
        'analysis_metrics': {'analysis_call_count': 0, 'successful_call_count': 0,
                             'analysis_wall_seconds_total': 0.0,
                             'api_latency_seconds_total': 0.0},
        'last_action': {'kind': 'start', 'at': started_at,
                        'reason': 'Bắt đầu điều tra LLM + Analyst'},
    }
    if previous_sessions:
        state['previous_sessions'] = previous_sessions
    return state


def start_llm_timing(run_dir, incident_id, *, analyst):
    """Start before the first request or continue an active investigation timer."""
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError('Cần nhập tên Analyst để bắt đầu đo thời gian')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    root, timing_dir, timing_path = _paths(folder, manifest, incident_id)
    if (root / 'final').exists() or (root / 'final.pending').exists():
        raise ValueError('Báo cáo đã khóa; phép đo LLM không thể tiếp tục')
    with _lock(folder):
        state = _load_state(timing_path, incident_id, context)
        if state:
            if state['status'] == 'in_progress':
                return deepcopy(state)
            if state['status'] == 'failed':
                previous = deepcopy(state)
                previous.pop('previous_sessions', None)
                history = deepcopy(state.get('previous_sessions', []))
                history.append(previous)
                started = now()
                state = _new_state(
                    incident_id, context, analyst, started_at=started,
                    revision=int(previous.get('revision', 0)) + 1,
                    previous_sessions=history,
                )
                write_json(timing_path, state)
                return deepcopy(state)
            raise ValueError('Phép đo đã khóa hoặc request đã bắt đầu; dữ liệu hiện có được giữ nguyên')
        if grounded_llm_dir(root).exists():
            raise ValueError('Đã có phân tích trước khi bật đo thời gian; không thể đo hồi tố')
        timing_dir.mkdir(exist_ok=True)
        started = now()
        state = _new_state(incident_id, context, analyst, started_at=started)
        write_json(timing_path, state)
        return deepcopy(state)


def llm_timing_status(run_dir, incident_id):
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    _, _, timing_path = _paths(folder, manifest, incident_id)
    with _lock(folder):
        state = _load_state(timing_path, incident_id, context)
        if state is None:
            return None
        result = deepcopy(state)
        result['timing'] = (deepcopy(state['timing']) if state.get('timing')
                            else _total_elapsed(state))
        return result


def record_llm_analysis_attempt(run_dir, incident_id, *, analysis_wall_seconds,
                                api_latency_seconds=None, succeeded):
    """Accumulate timing metrics without retaining prior model outputs."""
    if (isinstance(analysis_wall_seconds, bool)
            or not isinstance(analysis_wall_seconds, (int, float))
            or analysis_wall_seconds < 0):
        raise ValueError('analysis_wall_seconds phải là số không âm')
    if (api_latency_seconds is not None
            and (isinstance(api_latency_seconds, bool)
                 or not isinstance(api_latency_seconds, (int, float))
                 or api_latency_seconds < 0)):
        raise ValueError('api_latency_seconds phải là số không âm hoặc null')
    if not isinstance(succeeded, bool):
        raise ValueError('succeeded phải là boolean')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    _, _, timing_path = _paths(folder, manifest, incident_id)
    with _lock(folder):
        state = _load_state(timing_path, incident_id, context)
        if state is None or state.get('status') != 'in_progress':
            return None
        metrics = state.setdefault('analysis_metrics', {})
        metrics['analysis_call_count'] = int(metrics.get('analysis_call_count', 0)) + 1
        metrics['successful_call_count'] = int(metrics.get('successful_call_count', 0)) + int(succeeded)
        metrics['analysis_wall_seconds_total'] = float(
            metrics.get('analysis_wall_seconds_total', 0.0)) + float(analysis_wall_seconds)
        if api_latency_seconds is not None:
            metrics['api_latency_seconds_total'] = float(
                metrics.get('api_latency_seconds_total', 0.0)) + float(api_latency_seconds)
        at = now()
        state['revision'] += 1
        state['updated_at'] = at
        state['last_action'] = {'kind': 'analysis_call_recorded', 'at': at}
        write_json(timing_path, state)
        return deepcopy(state)


def set_llm_timing_paused(run_dir, incident_id, *, paused, analyst, reason,
                          expected_revision=None):
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError('Cần nhập tên Analyst')
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Cần nêu lý do tạm dừng/tiếp tục')
    if not isinstance(paused, bool):
        raise ValueError('paused phải là boolean')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    _, _, timing_path = _paths(folder, manifest, incident_id)
    with _lock(folder):
        state = _load_state(timing_path, incident_id, context)
        if state is None or state['status'] != 'in_progress':
            raise ValueError('Không có phép đo LLM + Analyst đang thực hiện')
        if expected_revision is not None and state['revision'] != expected_revision:
            raise ValueError('Timing đã thay đổi; làm mới trước khi cập nhật')
        if paused and state.get('paused_at'):
            raise ValueError('Đồng hồ LLM đã tạm dừng')
        if not paused and not state.get('paused_at'):
            raise ValueError('Đồng hồ LLM chưa tạm dừng')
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
        write_json(timing_path, state)
        result = deepcopy(state)
        result['timing'] = _total_elapsed(state)
        return result


def finalize_llm_timing(run_dir, incident_id, *, analyst, reason, finalized_at,
                        expected_revision=None):
    """Stop timing at the Analyst report's recorded finalization timestamp."""
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError('Cần tên Analyst để hoàn tất phép đo')
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Cần lý do để hoàn tất phép đo')
    if not isinstance(finalized_at, str) or not finalized_at.strip():
        raise ValueError('Cần mốc khóa báo cáo để hoàn tất phép đo')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    root, _, timing_path = _paths(folder, manifest, incident_id)
    final_path = root / 'final/report.json'
    if not final_path.is_file():
        raise ValueError('Khóa báo cáo Analyst trước khi kết thúc phép đo')
    final = read_json(final_path)
    if final.get('finalized_at') != finalized_at or final.get('finalized_by') != analyst:
        raise ValueError('Mốc thời gian/người khóa không khớp báo cáo LLM cuối')
    with _lock(folder):
        state = _load_state(timing_path, incident_id, context)
        if state is None:
            return None
        if state['status'] == 'finalized':
            if state.get('finished_at') != finalized_at:
                raise ValueError('Timing đã khóa với mốc khác; không ghi đè')
            return deepcopy(state)
        if state['status'] != 'in_progress':
            raise ValueError('Trạng thái timing không cho phép khóa')
        if expected_revision is not None and state['revision'] != expected_revision:
            raise ValueError('Timing đã thay đổi; làm mới trước khi khóa')
        if state.get('paused_at'):
            raise ValueError('Tiếp tục đồng hồ trước khi khóa báo cáo LLM')
        ended = datetime.fromisoformat(finalized_at)
        started = datetime.fromisoformat(state['started_at'])
        if ended < started:
            raise ValueError('Thời điểm khóa báo cáo sớm hơn thời điểm bắt đầu đo')
        state['status'] = 'finalized'
        state['analyst'] = analyst.strip()
        state['finished_at'] = finalized_at
        state['timing'] = _with_analysis_metrics(root, _total_elapsed(state, finalized_at), state)
        state['revision'] += 1
        state['updated_at'] = now()
        state['last_action'] = {
            'kind': 'finalize', 'at': finalized_at, 'reason': reason.strip(),
        }
        write_json(timing_path, state)
        return deepcopy(state)


def fail_llm_timing(run_dir, incident_id, *, analyst, reason, expected_revision=None):
    """Close a measurement whose LLM analysis failed; it is not a completed case."""
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValueError('Cần tên Analyst để kết thúc phép đo')
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Cần ghi lý do phép đo kết thúc do lỗi')
    folder, manifest, context = load_run(run_dir, incident_id)
    require_current(manifest)
    incident_id = context['incident_metadata']['incident_id']
    root, _, timing_path = _paths(folder, manifest, incident_id)
    analysis = grounded_llm_dir(root)
    error_recorded = (analysis / 'error.json').is_file()
    has_llm_result = (analysis / 'llm.json').is_file()
    has_llm_telemetry = (analysis / 'telemetry.json').is_file()
    has_llm_error = error_recorded or (analysis / 'last_error.json').is_file()
    has_analysis_artifacts = (
        any(path.name != 'workflow_timing.json' for path in analysis.iterdir())
        if analysis.exists() else False
    )
    if has_llm_result:
        raise ValueError('Đã có output LLM; không thể đóng phép đo là lỗi')
    if has_analysis_artifacts and not (has_llm_telemetry or has_llm_error):
        raise ValueError('Analysis chưa có kết quả hoặc telemetry lỗi; kiểm tra trạng thái trước khi đóng')
    with _lock(folder):
        state = _load_state(timing_path, incident_id, context)
        if state is None or state['status'] != 'in_progress':
            raise ValueError('Không có phép đo đang chạy để kết thúc do lỗi')
        if expected_revision is not None and state['revision'] != expected_revision:
            raise ValueError('Timing đã thay đổi; làm mới trước khi kết thúc')
        at = now()
        state['status'] = 'failed'
        state['analyst'] = analyst.strip()
        state['finished_at'] = at
        state['timing'] = _with_analysis_metrics(root, _total_elapsed(state, at), state)
        state['revision'] += 1
        state['updated_at'] = at
        state['last_action'] = {'kind': 'failed', 'at': at, 'reason': reason.strip()}
        state['outcome'] = ('analysis_failed_excluded_from_completed_case_comparison'
                            if has_llm_error else
                            'analysis_precheck_failed_excluded_from_completed_case_comparison')
        write_json(timing_path, state)
        return deepcopy(state)
