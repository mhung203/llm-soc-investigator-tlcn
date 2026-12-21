"""Local Analyst workspace; all mutations use the same services as the CLI."""

import json
from copy import deepcopy
from datetime import date, datetime, timezone
from html import escape as html_escape
from pathlib import Path

import streamlit as st

from investigation.runtime.core.errors import InvestigationLLMError
from investigation.runtime.shared.api_credentials import api_key_status
from soc.naming import incident_directory
from soc.artifact_paths import grounded_llm_dir
from soc.pipeline import (CURRENT_IMPLEMENTATION_VERSION, RUNS, SCENARIOS,
                         read_json, prepare, analyze, load_run, assert_snapshot,
                         analysis_request_active)
from soc.review import review_status, decide, finalize, SECTIONS
from soc.reporting import finding_status_label, render_brief_report, render_report
from soc.manual import (
    finalize_manual,
    manual_status,
    save_manual_draft,
    set_manual_paused,
    start_manual,
)
from soc.llm_timing import (
    finalize_llm_timing,
    llm_timing_status,
    set_llm_timing_paused,
    start_llm_timing,
)

STATUS = {
    'context_ready': 'Sẵn sàng phân tích', 'analyzing': 'Đang phân tích',
    'awaiting_analyst_review': 'Chờ Analyst rà soát', 'in_review': 'Đang rà soát',
    'analyst_finalized': 'Đã khóa báo cáo', 'failed': 'Cần xử lý lỗi',
    'pending': 'Chưa xử lý', 'accepted': 'Đã chấp nhận', 'rejected': 'Đã loại bỏ',
}
SECTION_LABELS = {'summary': 'Tóm tắt', 'severity': 'Severity', 'mitre_attack': 'MITRE ATT&CK',
                  'recommendations': 'Khuyến nghị', 'limitations': 'Giới hạn bằng chứng'}
EVIDENCE_STATUS_LABELS = {
    'supported': 'Được chứng cứ hỗ trợ',
    'insufficient_evidence': 'Chưa đủ bằng chứng',
}
SEVERITY_LABELS = {
    'low': 'Thấp', 'medium': 'Trung bình', 'high': 'Cao', 'critical': 'Nghiêm trọng',
    'insufficient_evidence': 'Chưa đủ bằng chứng',
}
RELATIONSHIP_LABELS = {
    'none': 'Không khẳng định quan hệ', 'same_flow': 'Cùng flow',
    'same_content': 'Nội dung/hash tương ứng', 'file_transmitted': 'Có chứng cứ tệp được truyền',
    'transfer_completed': 'Truyền dữ liệu hoàn tất', 'account_compromised': 'Tài khoản bị chiếm quyền',
}
RELATIONSHIP_EVIDENCE_LABELS = {
    'content_match': 'Nội dung/hash quan sát được khớp',
    'content_mismatch': 'Nội dung/hash mâu thuẫn',
    'temporal_only': 'Chỉ gần nhau theo host/thời gian',
    'unverified': 'Chưa đủ dữ liệu đối chiếu',
}
QUEUE_STATUS_FILTERS = {
    'Tất cả': None,
    'Chưa phân tích': {'context_ready', 'pending'},
    'Đang phân tích': {'analyzing'},
    'Chờ Analyst': {'awaiting_analyst_review', 'in_review'},
    'Cần xử lý lỗi': {'failed'},
    'Đã khóa báo cáo': {'analyst_finalized'},
}
QUEUE_SEVERITY_FILTERS = {
    'Tất cả': None,
    'Nghiêm trọng': 'critical',
    'Cao': 'high',
    'Trung bình': 'medium',
    'Thấp': 'low',
    'Chưa đủ bằng chứng': 'insufficient_evidence',
    'Chưa có đánh giá': '__unrated__',
}
LLM_WORKSPACE_VIEWS = (
    'Tổng quan', 'Dòng thời gian', 'Chứng cứ', 'Rà soát của Analyst', 'Báo cáo',
)
QUEUE_PRIORITY = {
    'failed': 0, 'awaiting_analyst_review': 1, 'in_review': 1,
    'context_ready': 2, 'pending': 2, 'analyzing': 3, 'analyst_finalized': 4,
}


def _queue_incidents(entries, *, scenario='Tất cả', status_filter='Tất cả',
                     finding_filter='Tất cả', pending_finding_ids=None,
                     unknown_finding_state=None, severity_filter='Tất cả',
                     severity_by_incident=None, query='', sort_by='Ưu tiên xử lý',
                     scenario_blind=False):
    """Filter and order only the current run's manifest entries."""
    allowed_statuses = QUEUE_STATUS_FILTERS.get(status_filter)
    term = str(query).strip().casefold()
    visible = []
    for incident_id, item in entries.items():
        folder = str(item.get('folder', incident_id))
        status = item.get('status', 'pending')
        is_http = folder.casefold().startswith('http')
        if not scenario_blind and scenario == 'SSH' and is_http:
            continue
        if not scenario_blind and scenario == 'HTTP' and not is_http:
            continue
        if allowed_statuses is not None and status not in allowed_statuses:
            continue
        if severity_filter != 'Tất cả':
            severity = (severity_by_incident or {}).get(incident_id)
            expected_severity = QUEUE_SEVERITY_FILTERS.get(severity_filter)
            if expected_severity == '__unrated__':
                if severity is not None:
                    continue
            elif severity != expected_severity:
                continue
        if finding_filter == 'Có finding chờ xử lý':
            pending = set(pending_finding_ids or [])
            unknown = set(unknown_finding_state or [])
            if incident_id not in pending and incident_id not in unknown:
                continue
        searchable = ' '.join((incident_id, folder, status, STATUS.get(status, status))).casefold()
        if term and term not in searchable:
            continue
        visible.append((incident_id, item))
    if sort_by == 'Tên incident':
        visible.sort(key=lambda row: str(row[1].get('folder', row[0])).casefold())
    else:
        visible.sort(key=lambda row: (QUEUE_PRIORITY.get(row[1].get('status', 'pending'), 2),
                                      str(row[1].get('folder', row[0])).casefold()))
    return visible


def _queue_severity_values(run_dir, manifest, workflow_mode):
    """Read saved severity only; never trigger analysis or consult Ground Truth."""
    values = {}
    manual = workflow_mode == 'Manual'
    for incident_id in manifest.get('incidents', {}):
        try:
            root = incident_directory(Path(run_dir), manifest, incident_id)
            candidates = (
                (root / 'manual/final/report.json', root / 'manual/state.json')
                if manual else
                (root / 'final/report.json', grounded_llm_dir(root) / 'llm.json')
            )
            for path in candidates:
                if not path.is_file():
                    continue
                record = read_json(path)
                result = record.get('result')
                if not isinstance(result, dict):
                    result = record.get('draft')
                severity = result.get('severity') if isinstance(result, dict) else None
                level = severity.get('level') if isinstance(severity, dict) else None
                if level in SEVERITY_LABELS:
                    values[incident_id] = level
                    break
        except (ValueError, OSError, KeyError, TypeError):
            continue
    return values


def _reset_queue_filters(run_id):
    defaults = {
        f'queue-scenario-{run_id}': 'Tất cả',
        f'queue-severity-{run_id}': 'Tất cả',
        f'queue-status-{run_id}': 'Tất cả',
        f'queue-findings-{run_id}': 'Tất cả',
        f'queue-search-{run_id}': '',
        f'queue-sort-{run_id}': 'Ưu tiên xử lý',
    }
    st.session_state.update(defaults)


def _clear_queue_search(run_id):
    st.session_state[f'queue-search-{run_id}'] = ''


def _sidebar_incident_name(item, incident_id):
    folder = str(item.get('folder', incident_id))
    if folder.startswith('case-'):
        return 'Ca điều tra ' + folder.removeprefix('case-')
    scenario = 'HTTP' if folder.casefold().startswith('http') else 'SSH'
    suffix = folder.rsplit('incident-', 1)[-1]
    return f'{scenario} · Incident {suffix}' if suffix.isdigit() else folder


def _format_sidebar_timestamp(value):
    if not value:
        return None
    try:
        timestamp = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(timezone.utc).strftime('%d/%m/%Y · %H:%M UTC')
    except (TypeError, ValueError):
        return None


def _sidebar_status_chip(status):
    label = STATUS.get(status, 'Trạng thái khác')
    tone = {
        'analyst_finalized': 'complete', 'failed': 'error',
        'awaiting_analyst_review': 'pending', 'in_review': 'pending',
        'context_ready': 'ready', 'pending': 'ready', 'analyzing': 'active',
    }.get(status, 'neutral')
    return (f'<span class="sidebar-status-chip status-{tone}">'
            f'{html_escape(label)}</span>')


def _sidebar_footer():
    with st.sidebar.container(key='sidebar-footer'):
        if st.button('Làm mới', icon=':material/refresh:', use_container_width=True,
                     key='sidebar-refresh', help='Tải lại trạng thái phiên và hàng đợi incident.'):
            st.rerun()


def _pending_finding_state(run_dir, manifest):
    """Read the current run's review records for queue filtering; never read GT."""
    cache_key = 'queue-pending-findings-' + str(run_dir)
    cached = st.session_state.get(cache_key)
    version = manifest.get('updated_at')
    if cached and cached.get('updated_at') == version:
        return cached['pending'], cached['unknown']
    pending, unknown = set(), set()
    if manifest.get('implementation_version') == CURRENT_IMPLEMENTATION_VERSION:
        for incident_id in manifest.get('incidents', {}):
            try:
                root = incident_directory(Path(run_dir), manifest, incident_id)
                if not (grounded_llm_dir(root) / 'llm.json').is_file() or (root / 'final/report.json').is_file():
                    continue
                review = review_status(run_dir, incident_id)
                if any(item.get('decision') == 'pending'
                       for item in review['state'].get('findings', {}).values()):
                    pending.add(incident_id)
            except (ValueError, OSError, KeyError):
                unknown.add(incident_id)
    state = {'updated_at': version, 'pending': sorted(pending), 'unknown': sorted(unknown)}
    st.session_state[cache_key] = state
    return state['pending'], state['unknown']


def _event_search_text(event):
    """Search normalized fields and raw source text without consulting labels."""
    return json.dumps(event, ensure_ascii=False, default=str).casefold()


def _open_event_from_timeline(tab_key, evidence_key, event_id):
    st.session_state[tab_key] = 'Chứng cứ'
    st.session_state[evidence_key] = event_id


def _timeline_day(timestamp):
    try:
        return date.fromisoformat(str(timestamp)[:10])
    except (TypeError, ValueError):
        return None


def _validator_issue_rows(review):
    """Add a readable finding/section target to validator paths."""
    validation = review.get('validation', {})
    finding_paths = {item.get('path'): item.get('finding_id')
                     for item in validation.get('findings', []) if item.get('path')}
    rows = []
    for issue in validation.get('issues', []):
        path = issue.get('path', '')
        target = next((f'Finding {fid}' for prefix, fid in finding_paths.items()
                       if path == prefix or path.startswith(prefix + '/')), None)
        if target is None:
            section = next((name for name in SECTION_LABELS if path == f'/{name}'
                            or path.startswith(f'/{name}/')), None)
            target = SECTION_LABELS[section] if section else 'Toàn incident'
        rows.append({'Mục cần xử lý': target, 'Lỗi': issue.get('code', ''),
                     'Trường/đường dẫn': path, 'Giải thích': issue.get('reason', '')})
    return rows


def _validator_warning_rows(review):
    """Show non-blocking completeness cues separately from validator errors."""
    validation = review.get('validation', {})
    return [
        {'Gợi ý rà soát': warning.get('code', ''),
         'Event ID': warning.get('event_id', ''),
         'Lý do': warning.get('reason', '')}
        for warning in validation.get('review_warnings', [])
    ]


def _severity_chip(level):
    value = str(level or 'insufficient_evidence').casefold()
    css_class = value if value in SEVERITY_LABELS else 'insufficient'
    label = SEVERITY_LABELS.get(value, 'Không xác định')
    return f'<span class="severity-chip severity-{css_class}">{label}</span>'


def _choices(current, existing):
    """Keep invalid historical references visible so the Analyst can remove them."""
    return list(dict.fromkeys([*current, *existing]))


def _flash(message):
    st.session_state['notice'] = message
    st.rerun()


def _show_notice():
    error = st.session_state.pop('error_notice', None)
    if error:
        st.error(error)
    notice = st.session_state.pop('notice', None)
    if not notice:
        return
    obsolete_timer_terms = ('đồng hồ', 'tạm dừng', 'tiếp tục đo', 'thời gian đã lưu', 'phép đo')
    if not any(term in notice.casefold() for term in obsolete_timer_terms):
        st.success(notice)


def _record_finding_decision(folder, iid, analyst, finding_id, revision,
                             action, reason_key, changed=False):
    reason = str(st.session_state.get(reason_key, '')).strip()
    try:
        decide(folder, iid, action=action, analyst=analyst, reason=reason,
               finding_id=finding_id, expected_revision=revision)
        decision = 'chấp nhận' if action == 'accept' else 'loại bỏ'
        st.session_state['notice'] = (
            f'Đã cập nhật quyết định {finding_id}.' if changed else
            f'Đã ghi nhận {finding_id}: {decision}.')
    except (ValueError, OSError, KeyError) as error:
        st.session_state['error_notice'] = str(error)


def _save_finding_callback(folder, iid, analyst, revision, finding_id,
                           default_id, key, has_relationship, reason_key):
    values = st.session_state
    citations = deepcopy(values.get(key + '-citations', []))
    chosen_id = str(values.get(key + '-finding-id', default_id)).strip()
    statement = str(values.get(key + '-statement', '')).strip()
    evidence_status = values.get(key + '-evidence-status', 'supported')
    missing = [line.strip() for line in str(values.get(key + '-missing', '')).splitlines()
               if line.strip()]
    reason = str(values.get(reason_key, '')).strip()
    claim_type = values.get(key + '-kind', 'Nhận định điều tra')

    if not chosen_id or not statement or not reason:
        st.session_state['error_notice'] = 'Cần điền Finding ID, nhận định và lý do lưu.'
        return
    if evidence_status == 'supported' and (not citations or missing):
        st.session_state['error_notice'] = 'Nhận định được chứng cứ hỗ trợ cần citation và không còn mục chứng cứ thiếu.'
        return
    if evidence_status == 'insufficient_evidence' and not missing:
        st.session_state['error_notice'] = 'Khi chưa đủ bằng chứng, hãy mô tả chứng cứ còn thiếu.'
        return

    if claim_type == 'Quan sát trực tiếp':
        primary = values.get(key + '-primary')
        if not isinstance(primary, int) or primary < 0 or primary >= len(citations):
            st.session_state['error_notice'] = 'Quan sát trực tiếp cần một citation.'
            return
        citation = citations[primary]
        claim = {'type': 'event_observation', 'event_id': citation['event_id'],
                 'field': citation['field'], 'value': citation['observed_value']}
    else:
        claim = {'type': 'investigation_assessment', 'event_id': None,
                 'field': None, 'value': None}

    value = {
        'finding_id': chosen_id, 'statement': statement,
        'status': evidence_status, 'claim': claim, 'evidence': citations,
        'missing_evidence': missing,
    }
    if has_relationship:
        relationship = values.get(key + '-relationship', 'none')
        relation_ids = values.get(key + '-related-event-ids', [])
        value['relationship_claim'] = (None if relationship == 'none' else
                                       {'kind': relationship, 'event_ids': relation_ids})

    try:
        decide(folder, iid, action='edit' if finding_id else 'add', analyst=analyst,
               reason=reason, finding_id=finding_id or chosen_id, value=value,
               expected_revision=revision)
        st.session_state['notice'] = (
            f'Đã lưu thay đổi cho {chosen_id}; cần rà soát và chấp nhận riêng.'
            if finding_id else f'Đã thêm {chosen_id}; cần rà soát và chấp nhận riêng.')
    except (ValueError, OSError, KeyError) as error:
        st.session_state['error_notice'] = str(error)


def _select_tab(tab_key, label):
    st.session_state[tab_key] = label


def _llm_workspace_navigation(tab_key):
    return st.segmented_control(
        'Điều hướng incident', LLM_WORKSPACE_VIEWS,
        selection_mode='single', default=LLM_WORKSPACE_VIEWS[0], required=True,
        key=tab_key, label_visibility='collapsed', width='stretch', wrap=True,
    )


def _select_source_event(event_key, event_id):
    st.session_state[event_key] = event_id


def _return_to_overview(tab_key, button_key):
    st.button('← Quay lại Tổng quan', key=button_key,
              on_click=_select_tab, args=(tab_key, 'Tổng quan'))


def _decision_record(folder, iid, target):
    """Return the latest persisted accept/reject action for one review target."""
    manifest = read_json(folder / 'manifest.json')
    root = incident_directory(folder, manifest, iid)
    revisions = sorted((root / 'review').glob('revision-*.json'))
    for path in reversed(revisions):
        revision = read_json(path)
        action = revision.get('action') or {}
        if action.get('target') == target and action.get('kind') in ('accept', 'reject'):
            return {'revision': revision['revision'], **action}
    return None


def _error(error):
    if isinstance(error, InvestigationLLMError):
        st.error(f'API: {error.code}. Không tự thử lại.')
        with st.expander('Chi tiết lỗi API'):
            st.json(error.api_error)
    else:
        st.error(str(error))


def _analyze_with_timing(folder, iid, analyst, *, on_request_started=None):
    """Start the full-workflow timer immediately before the LLM analysis call."""
    timing = start_llm_timing(folder, iid, analyst=analyst)
    if timing and timing.get('paused_at'):
        set_llm_timing_paused(
            folder, iid, paused=False, analyst=analyst,
            reason='Tiếp tục đồng hồ khi Analyst gửi request phân tích',
            expected_revision=timing['revision'])
    return analyze(folder, iid, live=True, on_request_started=on_request_started)


def _run_options():
    runs = {}
    if RUNS.is_dir():
        for folder in sorted(RUNS.iterdir()):
            if folder.is_dir() and (folder / 'manifest.json').is_file():
                try:
                    runs[str(folder)] = read_json(folder / 'manifest.json')
                except (ValueError, OSError):
                    st.sidebar.warning(f'Không đọc được phiên {folder.name}')
    # Prefer current runs; historical evidence remains available read-only.
    ordered = sorted(runs.items(), key=lambda item: item[0], reverse=True)
    ordered.sort(key=lambda item: item[1].get('implementation_version') != CURRENT_IMPLEMENTATION_VERSION)
    return dict(ordered)


def _events(context, citations=None, key='events', *, show_relationships=True):
    events = {e['event_id']: e for e in context['source_events']}
    options = list(events) if citations is None else list(dict.fromkeys(e['event_id'] for e in citations if e['event_id'] in events))
    if not options:
        st.info('Chưa có citation để mở.')
        return
    if show_relationships and 'evidence_relationships' in context:
        _render_context_relationships(context, key)
    types = sorted({str(events[eid].get('security_event_type') or 'Không xác định') for eid in options})
    sources = sorted({str(events[eid].get('source') or 'Không xác định') for eid in options})
    filter_col, source_col = st.columns(2)
    chosen_types = filter_col.multiselect('Loại sự kiện', types, default=types, key=key + '-types')
    chosen_sources = source_col.multiselect('Nguồn', sources, default=sources, key=key + '-sources')
    query = st.text_input('Tìm Event ID, trường chuẩn hóa, thực thể hoặc raw log', key=key + '-query')
    options = [eid for eid in options if
               str(events[eid].get('security_event_type') or 'Không xác định') in chosen_types and
               str(events[eid].get('source') or 'Không xác định') in chosen_sources]
    if query.strip():
        term = query.strip().casefold()
        options = [eid for eid in options if term in eid.casefold() or term in _event_search_text(events[eid])]
    if not options:
        st.info('Không tìm thấy sự kiện phù hợp.')
        return
    if st.session_state.get(key) not in options:
        st.session_state.pop(key, None)
    if citations is not None:
        st.caption('Dải tham chiếu nguồn · chọn Event ID để mở sự kiện được trích dẫn.')
        citation_columns = st.columns(min(3, len(options)))
        for index, event_id in enumerate(options):
            citation_columns[index % len(citation_columns)].button(
                event_id,
                key=f'{key}-citation-source-{index}',
                help='Mở source event này',
                use_container_width=True,
                on_click=_select_source_event,
                args=(key, event_id),
            )
    eid = st.selectbox('Sự kiện nguồn', options, format_func=lambda value: value, key=key)
    event = events[eid]
    meta_cols = st.columns(4)
    meta_cols[0].markdown('**Event ID**')
    meta_cols[0].code(eid, language=None)
    meta_cols[1].markdown('**Thời gian UTC**')
    meta_cols[1].write(event.get('timestamp') or '—')
    meta_cols[2].markdown('**Nguồn**')
    meta_cols[2].write(event.get('source') or '—')
    meta_cols[3].markdown('**Loại sự kiện**')
    meta_cols[3].write(event.get('security_event_type') or '—')
    st.markdown('**Trường đã chuẩn hóa và provenance**')
    st.dataframe([{'Trường': k, 'Giá trị': str(v) if v is not None else '—'}
                  for k, v in event.items() if k != 'raw_log'], width='stretch', hide_index=True)
    if citations is not None:
        matching_citations = [citation for citation in citations if citation['event_id'] == eid]
        if matching_citations:
            st.markdown('**Citation của finding đang xem**')
            for citation in matching_citations:
                st.caption('Citation: ' + citation['field'])
                st.code(str(citation['observed_value']), language=None)
    with st.expander('Raw log gốc'):
        st.code(event.get('raw_log') or 'Không có raw log', language=None)


def _render_context_relationships(context, key):
    with st.expander('Quan hệ chứng cứ và quan sát nhiều kênh'):
        relations = context.get('evidence_relationships', [])
        if relations:
            st.markdown('**Ứng viên quan hệ FIM–HTTP**')
            st.dataframe([{
                'Trạng thái': RELATIONSHIP_EVIDENCE_LABELS.get(
                    item.get('status'), item.get('status', 'Không rõ')),
                'Event IDs': ' · '.join(item.get('event_ids', [])),
                'Cùng host': 'Có' if item.get('host_match') else 'Không/không rõ',
                'Khoảng cách (giây)': item.get('gap_seconds'),
                'Đường dẫn FIM': item.get('fim_path') or '—',
                'X-Filename': item.get('x_filename') or '—',
                'Hash FIM': (item.get('fim_sha256') or '—')[:16],
                'Hash body': (item.get('post_body_sha256') or '—')[:16],
                'Xác nhận truyền tệp': 'Chưa xác nhận',
            } for item in relations], hide_index=True, width='stretch')
        else:
            st.caption('Không có quan hệ FIM–HTTP trong context này.')
        groups = context.get('observation_groups', [])
        st.markdown('**Nhóm quan sát từ nhiều kênh**')
        if groups:
            st.dataframe([{
                'Nhóm quan sát': item.get('observation_id', '—'),
                'Event IDs': ' · '.join(item.get('event_ids', [])),
                'Độc lập hoạt động': 'Chưa xác minh' if not item.get('independent_activity_verified') else 'Đã xác minh',
            } for item in groups], hide_index=True, width='stretch')
        else:
            st.caption('Không có nhóm quan sát nhiều kênh.')
        st.caption('Hash trùng không chứng minh file-read hoặc truyền tệp; nhóm quan sát không mặc nhiên là hoạt động độc lập.')


def _timeline(context, key, tabs_key, evidence_key):
    events = {event['event_id']: event for event in context['source_events']}
    all_timeline = context['timeline']
    event_dates = [_timeline_day(item.get('timestamp')) for item in all_timeline]
    event_dates = [value for value in event_dates if value is not None]
    chosen_dates = None
    if event_dates:
        date_col, type_col = st.columns([1, 2])
        date_range = date_col.date_input(
            'Khoảng ngày UTC', value=(min(event_dates), max(event_dates)),
            min_value=min(event_dates), max_value=max(event_dates), key=key + '-date-range')
        if isinstance(date_range, (tuple, list)) and len(date_range) == 2:
            chosen_dates = (date_range[0], date_range[1])
        elif isinstance(date_range, date):
            chosen_dates = (date_range, date_range)
        types = sorted({item.get('security_event_type', 'unknown') for item in all_timeline})
        chosen_types = type_col.multiselect('Loại sự kiện', types, default=types, key=key + '-types')
    else:
        types = sorted({item.get('security_event_type', 'unknown') for item in all_timeline})
        chosen_types = st.multiselect('Loại sự kiện', types, default=types, key=key + '-types')
    query = st.text_input('Tìm Event ID, thực thể hoặc nội dung sự kiện', key=key + '-query')
    visible = []
    for item in all_timeline:
        if item.get('security_event_type', 'unknown') not in chosen_types:
            continue
        day = _timeline_day(item.get('timestamp'))
        if chosen_dates and (day is None or not chosen_dates[0] <= day <= chosen_dates[1]):
            continue
        event_ids = item.get('event_ids', [])
        searchable = ' '.join([
            str(item.get('timestamp', '')), str(item.get('security_event_type', '')),
            str(item.get('role', '')), ' '.join(map(str, event_ids)),
            ' '.join(_event_search_text(events[eid]) for eid in event_ids if eid in events),
        ]).casefold()
        if query.strip() and query.strip().casefold() not in searchable:
            continue
        visible.append(item)
    st.caption(f'{len(visible)} / {len(all_timeline)} mốc · thời gian UTC · chọn một dòng để mở source event')
    display_rows = [{
        'Thời gian UTC': item.get('timestamp', '—'),
        'Loại sự kiện': item.get('security_event_type', '—'),
        'Vai trò': item.get('role', '—'),
        'Event IDs': ' · '.join(item.get('event_ids', [])),
    } for item in visible]
    selected_table = st.dataframe(
        display_rows, hide_index=True, width='stretch', key=key + '-table',
        on_select='rerun', selection_mode='single-row')
    try:
        selected_indices = selected_table.selection.rows
    except (AttributeError, TypeError):
        selected_indices = []
    if selected_indices and selected_indices[0] < len(visible):
        selected_event_ids = [eid for eid in visible[selected_indices[0]].get('event_ids', []) if eid in events]
        if selected_event_ids:
            event_key = key + '-open-event'
            if st.session_state.get(event_key) not in selected_event_ids:
                st.session_state.pop(event_key, None)
            target = st.selectbox('Event ID trong mốc đang chọn', selected_event_ids, key=event_key)
            st.button('Mở source event', key=key + '-open-source', type='primary',
                      on_click=_open_event_from_timeline,
                      args=(tabs_key, evidence_key, target), use_container_width=False)


def _citation_editor(context, existing, key):
    labels = [f"{e['event_id']} · {e['field']}" for e in existing]
    keep = st.multiselect('Citation giữ lại', range(len(existing)), default=list(range(len(existing))),
                          format_func=lambda i: labels[i], key=key + '-keep')
    result = [deepcopy(existing[i]) for i in keep]
    with st.expander('Bổ sung citation từ source event'):
        add = st.checkbox('Thêm bằng chứng', key=key + '-add')
        if add:
            events = {e['event_id']: e for e in context['source_events']}
            eid = st.selectbox('Event ID', list(events), key=key + '-event')
            field = st.selectbox('Trường bằng chứng', list(events[eid]), key=key + '-field')
            value = events[eid][field]
            if field == 'raw_log':
                value = st.text_area('Đoạn trích nguyên văn', value=value or '', key=key + '-excerpt')
            else:
                st.code(json.dumps(value, ensure_ascii=False), language=None)
            citation = {'event_id': eid, 'field': field, 'observed_value': value}
            if citation not in result:
                result.append(citation)
    return result


def _finding_editor(folder, iid, context, state, analyst, finding_id=None):
    current = state['findings'].get(finding_id, {}).get('value') if finding_id else None
    key = f'{folder.name}-{iid}-{finding_id or "new"}-{state["revision"]}'
    citations = _citation_editor(context, current['evidence'] if current else [], key)
    st.session_state[key + '-citations'] = deepcopy(citations)
    observation = st.selectbox('Loại nhận định', ['Nhận định điều tra', 'Quan sát trực tiếp'],
                               index=int(bool(current and current['claim']['type'] == 'event_observation')), key=key + '-kind')
    if observation == 'Quan sát trực tiếp' and citations:
        st.selectbox('Citation cho claim quan sát', range(len(citations)),
                     format_func=lambda i: f"{citations[i]['event_id']} · {citations[i]['field']}", key=key + '-primary')
    reason_key = key + '-save-reason'
    st.text_input('Lý do sửa hoặc bổ sung', key=reason_key)
    with st.container(border=True):
        default_id = finding_id or f'A{len(state["findings"]) + 1:03d}'
        st.text_input('Finding ID', value=default_id, disabled=bool(finding_id), key=key + '-finding-id')
        st.text_area('Nội dung nhận định', value=current['statement'] if current else '', key=key + '-statement')
        st.selectbox('Mức hỗ trợ bằng chứng', ['supported', 'insufficient_evidence'],
                     index=int(bool(current and current['status'] == 'insufficient_evidence')),
                     format_func=lambda value: EVIDENCE_STATUS_LABELS[value],
                     key=key + '-evidence-status')
        st.text_area('Bằng chứng còn thiếu — mỗi dòng một mục',
                     value='\n'.join(current['missing_evidence']) if current else '',
                     key=key + '-missing')
        if 'evidence_relationships' in context:
            kinds = list(RELATIONSHIP_LABELS)
            previous = (current or {}).get('relationship_claim') or {}
            st.selectbox('Quan hệ được khẳng định', kinds,
                         index=kinds.index(previous.get('kind', 'none')),
                         format_func=lambda value: RELATIONSHIP_LABELS[value],
                         key=key + '-relationship')
            st.multiselect('Event IDs của quan hệ (phải có citation)',
                           context['evidence_event_ids'], default=previous.get('event_ids', []),
                           key=key + '-related-event-ids')
        st.button(
            'Lưu nhận định — chờ chấp nhận',
            disabled=(not analyst.strip() or state['status'] == 'finalized'
                      or not str(st.session_state.get(reason_key, '')).strip()),
            key=key + '-save',
            on_click=_save_finding_callback,
            args=(folder, iid, analyst, state['revision'], finding_id, default_id,
                  key, 'evidence_relationships' in context, reason_key))


def _findings(folder, iid, context, review, analyst):
    state = review['state']
    checked = {f['finding_id']: f for f in review['validation']['findings']}
    issues_by_finding = {}
    for validated in review['validation']['findings']:
        prefix = validated.get('path', '')
        if prefix:
            issues_by_finding[validated['finding_id']] = [
                issue for issue in review['validation']['issues']
                if issue.get('path') == prefix or issue.get('path', '').startswith(prefix + '/')]
    findings = state['findings']
    total = len(findings)
    pending_count = sum(item['decision'] == 'pending' for item in findings.values())
    accepted_count = sum(item['decision'] == 'accepted' for item in findings.values())
    rejected_count = sum(item['decision'] == 'rejected' for item in findings.values())
    first, second, third = st.columns(3)
    first.metric('Tổng nhận định', total)
    second.metric('Đã chấp nhận', accepted_count)
    third.metric('Đã loại bỏ', rejected_count)
    st.progress((total - pending_count) / total if total else 1.0,
                text=f'{total - pending_count}/{total} nhận định đã được Analyst xử lý')
    st.caption('Nguồn nhận định: Đề xuất LLM · quyết định chấp nhận, chỉnh sửa hoặc loại bỏ thuộc Analyst.')
    if not findings:
        st.info('LLM không đề xuất finding nào. Bạn có thể bổ sung finding thủ công nếu chứng cứ hỗ trợ.')

    filter_key = f'{folder.name}-{iid}-finding-filter'
    filter_options = ['Chưa xử lý', 'Đã chấp nhận', 'Đã loại bỏ', 'Tất cả']
    if filter_key not in st.session_state:
        st.session_state[filter_key] = 'Chưa xử lý' if pending_count else 'Tất cả'
    elif pending_count == 0 and st.session_state[filter_key] == 'Chưa xử lý':
        st.session_state[filter_key] = 'Tất cả'
    st.selectbox('Lọc findings', filter_options, key=filter_key)
    selected_filter = st.session_state[filter_key]
    if selected_filter == 'Chưa xử lý':
        visible = [(fid, item) for fid, item in findings.items() if item['decision'] == 'pending']
    elif selected_filter == 'Đã chấp nhận':
        visible = [(fid, item) for fid, item in findings.items() if item['decision'] == 'accepted']
    elif selected_filter == 'Đã loại bỏ':
        visible = [(fid, item) for fid, item in findings.items() if item['decision'] == 'rejected']
    else:
        visible = list(findings.items())
    visible.sort(key=lambda row: (
        0 if row[1]['decision'] == 'pending' else 1,
        0 if issues_by_finding.get(row[0]) else 1,
        row[0]))
    st.caption('Finding chờ xử lý hoặc có lỗi Validator được đưa lên trước. Sau quyết định, chọn trạng thái tương ứng để xem lại.')

    for fid, item in visible:
        value = item['value']
        status_label = STATUS.get(item['decision'], item['decision'])
        validation_status = checked.get(fid, {}).get('status', 'không nằm trong bản giữ lại')
        issue_rows = issues_by_finding.get(fid, [])
        title = f'{fid} · {status_label} · {value["statement"][:88]}'
        if issue_rows:
            title += f' · {len(issue_rows)} lỗi Validator'
        with st.expander(title, expanded=bool(issue_rows)):
            head, badge = st.columns([4, 2])
            head.markdown(f'### {fid}')
            if item['decision'] == 'accepted':
                record = _decision_record(folder, iid, fid)
                badge.success('✓ Đã chấp nhận')
                if record:
                    st.caption(f"Analyst: {record['analyst']} · {record['at']} UTC · revision {record['revision']}")
            elif item['decision'] == 'rejected':
                record = _decision_record(folder, iid, fid)
                badge.info('× Đã loại bỏ')
                if record:
                    st.caption(f"Analyst: {record['analyst']} · {record['at']} UTC · revision {record['revision']}")
            else:
                badge.info('Chờ Analyst quyết định')
            st.text(value['statement'])
            checked_status = finding_status_label(
                value['status'], validation_status,
                analyst_decision=item['decision'],
            )
            st.caption(f"Trạng thái quyết định: {status_label} · {checked_status}")
            if issue_rows:
                st.error(f'Validator đang báo {len(issue_rows)} vấn đề trong finding này:')
                st.dataframe([{'Lỗi': issue.get('code'), 'Trường cần sửa': issue.get('path'),
                               'Giải thích': issue.get('reason')} for issue in issue_rows],
                             hide_index=True, width='stretch')
            with st.expander(f"Bằng chứng ({len(value['evidence'])})", expanded=False):
                _events(context, value['evidence'], key=f'{folder.name}-{iid}-{fid}-evidence',
                        show_relationships=False)
                for line in value['missing_evidence']:
                    st.text('Cần bổ sung: ' + line)
            if state['status'] != 'finalized' and item['decision'] == 'pending':
                reason_key = f'{folder.name}-{iid}-{fid}-{state["revision"]}-decision-reason'
                st.text_input('Lý do quyết định', key=reason_key)
                accept_col, reject_col = st.columns(2)
                accept_col.button(
                    'Chấp nhận', type='primary',
                    disabled=(not analyst.strip() or not str(st.session_state.get(reason_key, '')).strip()),
                    key=f'{folder.name}-{iid}-{fid}-{state["revision"]}-accept',
                    on_click=_record_finding_decision,
                    args=(folder, iid, analyst, fid, state['revision'], 'accept', reason_key))
                reject_col.button(
                    'Loại bỏ',
                    disabled=(not analyst.strip() or not str(st.session_state.get(reason_key, '')).strip()),
                    key=f'{folder.name}-{iid}-{fid}-{state["revision"]}-reject',
                    on_click=_record_finding_decision,
                    args=(folder, iid, analyst, fid, state['revision'], 'reject', reason_key))
            elif state['status'] != 'finalized':
                with st.expander('Thay đổi quyết định hoặc sửa finding'):
                    reason_key = f'{folder.name}-{iid}-{fid}-{state["revision"]}-change-reason'
                    st.text_input('Lý do thay đổi quyết định', key=reason_key)
                    accept_col, reject_col = st.columns(2)
                    accept_col.button(
                        'Chấp nhận', type='primary',
                        disabled=(not analyst.strip() or not str(st.session_state.get(reason_key, '')).strip()),
                        key=f'{folder.name}-{iid}-{fid}-{state["revision"]}-change-accept',
                        on_click=_record_finding_decision,
                        args=(folder, iid, analyst, fid, state['revision'], 'accept', reason_key, True))
                    reject_col.button(
                        'Loại bỏ',
                        disabled=(not analyst.strip() or not str(st.session_state.get(reason_key, '')).strip()),
                        key=f'{folder.name}-{iid}-{fid}-{state["revision"]}-change-reject',
                        on_click=_record_finding_decision,
                        args=(folder, iid, analyst, fid, state['revision'], 'reject', reason_key, True))
            if state['status'] != 'finalized':
                with st.expander(
                        'Chỉnh sửa finding và citations',
                        expanded=checked.get(fid, {}).get('status') == 'invalid'):
                    st.caption('Bản sửa của Analyst sẽ cần được kiểm tra lại và chấp nhận riêng trước khi khóa báo cáo.')
                    _finding_editor(folder, iid, context, state, analyst, fid)
    if state['status'] != 'finalized':
        with st.expander('Bổ sung finding do Analyst phát hiện'):
            st.caption('Chỉ thêm nhận định có căn cứ từ source evidence của incident hiện tại.')
            _finding_editor(folder, iid, context, state, analyst)


def _section_value(section, value, context, state, key):
    ids = context['evidence_event_ids']
    if section == 'summary':
        return {'text': st.text_area('Tóm tắt', value=value['text'], key=key + '-text'),
                'evidence_event_ids': st.multiselect('Event IDs hỗ trợ', _choices(ids, value['evidence_event_ids']), default=value['evidence_event_ids'], key=key + '-ids')}
    if section == 'severity':
        levels = ['low', 'medium', 'high', 'critical', 'insufficient_evidence']
        return {'level': st.selectbox('Mức severity', levels, index=levels.index(value['level']),
                                      format_func=lambda level: SEVERITY_LABELS.get(level, level),
                                      key=key + '-level'),
                'rationale': st.text_area('Căn cứ', value=value['rationale'], key=key + '-reason'),
                'evidence_event_ids': st.multiselect('Event IDs hỗ trợ', _choices(ids, value['evidence_event_ids']), default=value['evidence_event_ids'], key=key + '-ids')}
    if section == 'limitations':
        lines = st.text_area('Giới hạn — mỗi dòng một mục', value='\n'.join(value), key=key + '-lines')
        return [line.strip() for line in lines.splitlines() if line.strip()]
    updated = []
    documents = [d['document_id'] for d in context['knowledge_context']['knowledge_documents']]
    findings = [fid for fid, item in state['findings'].items() if item['decision'] != 'rejected']
    template = ({'technique_id': '', 'status': 'insufficient_evidence', 'rationale': '', 'evidence_event_ids': []}
                if section == 'mitre_attack' else {'action': '', 'related_finding_ids': [], 'knowledge_document_ids': []})
    for index, entry in enumerate([*value, template]):
        new = index == len(value)
        st.caption('Mục bổ sung (tùy chọn)' if new else f'Mục {index + 1}')
        keep = st.checkbox('Thêm mục này' if new else 'Giữ mục này', value=not new, key=f'{key}-{index}-keep')
        if section == 'mitre_attack':
            item = {'technique_id': st.text_input('Technique ID', value=entry['technique_id'], key=f'{key}-{index}-technique'),
                    'status': st.selectbox('Trạng thái', ['supported', 'insufficient_evidence'],
                                          index=int(entry['status'] == 'insufficient_evidence'),
                                          format_func=lambda value: EVIDENCE_STATUS_LABELS[value],
                                          key=f'{key}-{index}-status'),
                    'rationale': st.text_area('Căn cứ mapping', value=entry['rationale'], key=f'{key}-{index}-reason'),
                    'evidence_event_ids': st.multiselect('Source Event IDs', _choices(ids, entry['evidence_event_ids']), default=entry['evidence_event_ids'], key=f'{key}-{index}-ids')}
        else:
            item = {'action': st.text_area('Hành động đề xuất', value=entry['action'], key=f'{key}-{index}-action'),
                    'related_finding_ids': st.multiselect('Findings liên quan (bỏ chọn finding đã loại bỏ)', _choices(findings, entry['related_finding_ids']), default=entry['related_finding_ids'], key=f'{key}-{index}-findings'),
                    'knowledge_document_ids': st.multiselect('Knowledge hướng dẫn', _choices(documents, entry['knowledge_document_ids']), default=entry['knowledge_document_ids'], key=f'{key}-{index}-docs')}
        if keep:
            updated.append(item)
    if not value:
        st.caption('Danh sách hiện rỗng.')
    return updated


def _section_value_from_state(section, previous, key):
    values = st.session_state
    if section == 'summary':
        return {'text': values.get(key + '-text', previous['text']),
                'evidence_event_ids': values.get(key + '-ids', previous['evidence_event_ids'])}
    if section == 'severity':
        return {'level': values.get(key + '-level', previous['level']),
                'rationale': values.get(key + '-reason', previous['rationale']),
                'evidence_event_ids': values.get(key + '-ids', previous['evidence_event_ids'])}
    if section == 'limitations':
        lines = values.get(key + '-lines', '\n'.join(previous))
        return [line.strip() for line in lines.splitlines() if line.strip()]

    is_mitre = section == 'mitre_attack'
    template = ({'technique_id': '', 'status': 'insufficient_evidence', 'rationale': '', 'evidence_event_ids': []}
                if is_mitre else {'action': '', 'related_finding_ids': [], 'knowledge_document_ids': []})
    rows = []
    for index, entry in enumerate([*previous, template]):
        keep = values.get(f'{key}-{index}-keep', index < len(previous))
        if not keep:
            continue
        if is_mitre:
            rows.append({
                'technique_id': values.get(f'{key}-{index}-technique', entry['technique_id']),
                'status': values.get(f'{key}-{index}-status', entry['status']),
                'rationale': values.get(f'{key}-{index}-reason', entry['rationale']),
                'evidence_event_ids': values.get(f'{key}-{index}-ids', entry['evidence_event_ids']),
            })
        else:
            rows.append({
                'action': values.get(f'{key}-{index}-action', entry['action']),
                'related_finding_ids': values.get(f'{key}-{index}-findings', entry['related_finding_ids']),
                'knowledge_document_ids': values.get(f'{key}-{index}-docs', entry['knowledge_document_ids']),
            })
    return rows


def _submit_section_decision(folder, iid, analyst, revision, section,
                             previous, key, action, reason_key):
    reason = str(st.session_state.get(reason_key, '')).strip()
    try:
        edited = _section_value_from_state(section, previous, key)
        if action == 'accept' and edited != previous:
            raise ValueError('Bạn đã sửa nội dung trên form. Chọn “Lưu chỉnh sửa” trước, rồi chấp nhận ở lượt sau.')
        decide(folder, iid, action=action, analyst=analyst, reason=reason,
               section=section, value=edited if action == 'edit' else None,
               expected_revision=revision)
        label = SECTION_LABELS[section]
        st.session_state['notice'] = (
            f'Đã lưu chỉnh sửa {label}.' if action == 'edit' else
            f'Đã ghi nhận quyết định cho {label}.')
    except (ValueError, OSError, KeyError) as error:
        st.session_state['error_notice'] = str(error)


def _finalize_review_callback(folder, iid, analyst, revision, reason_key, confirm_key):
    try:
        if not st.session_state.get(confirm_key, False):
            raise ValueError('Cần xác nhận đã xem xét trước khi khóa báo cáo.')
        finalize(folder, iid, analyst=analyst,
                 reason=str(st.session_state.get(reason_key, '')).strip(),
                 expected_revision=revision)
        st.session_state['notice'] = 'Đã khóa báo cáo cuối.'
    except (ValueError, OSError, KeyError) as error:
        st.session_state['error_notice'] = str(error)


def _start_manual_callback(folder, iid, analyst):
    try:
        start_manual(folder, iid, analyst=analyst)
        st.session_state['notice'] = 'Đã bắt đầu quy trình điều tra Manual.'
    except (ValueError, OSError, KeyError) as error:
        st.session_state['error_notice'] = str(error)


def _finalize_manual_callback(folder, iid, analyst, revision, reason_key, confirm_key):
    try:
        finalize_manual(
            folder, iid, analyst=analyst,
            reason=str(st.session_state.get(reason_key, '')).strip(),
            confirmed=bool(st.session_state.get(confirm_key, False)),
            expected_revision=revision)
        st.session_state['notice'] = 'Đã khóa và xuất báo cáo Manual.'
    except (ValueError, OSError, KeyError) as error:
        st.session_state['error_notice'] = str(error)


def _recover_manual_callback(folder, iid, analyst, revision, reason):
    try:
        finalize_manual(folder, iid, analyst=analyst, reason=reason,
                        confirmed=True, expected_revision=revision)
        st.session_state['notice'] = 'Đã hoàn tất báo cáo Manual.'
    except (ValueError, OSError, KeyError) as error:
        st.session_state['error_notice'] = str(error)


def _review_output(review):
    state = review['state']
    result = {key: deepcopy(item['value']) for key, item in state['sections'].items()}
    result['findings'] = [deepcopy(item['value']) for item in state['findings'].values()
                          if item['decision'] != 'rejected']
    result['incident_id'] = state['incident_id']
    result['schema_version'] = state.get('output_schema_version')
    return result


def _sections(folder, iid, context, review, analyst):
    state = review['state']
    pending_sections = sum(item['decision'] == 'pending' for item in state['sections'].values())
    st.progress((len(state['sections']) - pending_sections) / len(state['sections']),
                text=f'{len(state["sections"]) - pending_sections}/{len(state["sections"])} phần báo cáo đã được xử lý')
    if review['validation']['issues']:
        unknown_refs = [issue for issue in review['validation']['issues'] if issue['code'] == 'unknown_finding_reference']
        if unknown_refs:
            st.warning('Một số khuyến nghị còn trỏ tới finding đã loại bỏ. Mở mục “Khuyến nghị”, bỏ các finding đó hoặc loại bỏ khuyến nghị không còn phù hợp, rồi lưu và chấp nhận lại mục.')
        st.dataframe(_validator_issue_rows(review), hide_index=True, width='stretch')
    for section in SECTIONS:
        entry = state['sections'][section]
        marker = {'pending': '…', 'accepted': '✓', 'rejected': '×'}[entry['decision']]
        section_issues = [issue for issue in review['validation']['issues']
                          if issue.get('path') == f'/{section}'
                          or issue.get('path', '').startswith(f'/{section}/')]
        with st.expander(f"{marker} {SECTION_LABELS[section]} · {STATUS[entry['decision']]}",
                         expanded=bool(section_issues)):
            if section_issues:
                st.error(f'Validator có {len(section_issues)} lỗi trong mục {SECTION_LABELS[section]}.')
                st.dataframe([{'Lỗi': issue.get('code'), 'Trường cần sửa': issue.get('path'),
                               'Giải thích': issue.get('reason')} for issue in section_issues],
                             hide_index=True, width='stretch')
            if state['status'] == 'finalized':
                if section == 'summary':
                    st.text(entry['value']['text'])
                elif section == 'severity':
                    level = SEVERITY_LABELS.get(entry['value']['level'], entry['value']['level'])
                    st.text(level + ': ' + entry['value']['rationale'])
                elif section == 'limitations':
                    for line in entry['value']:
                        st.text(line)
                elif section == 'mitre_attack':
                    for item in entry['value']:
                        status_label = EVIDENCE_STATUS_LABELS.get(item['status'], item['status'])
                        st.text(item['technique_id'] + ' (' + status_label + '): ' + item['rationale'])
                else:
                    for item in entry['value']:
                        st.text(item['action'])
                continue
            if entry['decision'] == 'accepted':
                record = _decision_record(folder, iid, '/' + section)
                st.success('Đã ghi nhận Analyst chấp nhận mục này.')
                if record:
                    st.caption(f"Analyst: {record['analyst']} · {record['at']} UTC · revision {record['revision']}")
            elif entry['decision'] == 'rejected':
                record = _decision_record(folder, iid, '/' + section)
                st.warning('Đã ghi nhận Analyst loại bỏ mục này.')
                if record:
                    st.caption(f"Analyst: {record['analyst']} · {record['at']} UTC · revision {record['revision']}")
            key = f'{folder.name}-{iid}-{section}-{state["revision"]}'
            reason_key = key + '-decision-reason'
            st.text_input('Lý do quyết định', key=reason_key)
            with st.container(border=True):
                _section_value(section, entry['value'], context, state, key)
                st.caption('Nếu chỉnh sửa nội dung, hãy lưu thay đổi trước; mục sẽ cần được Analyst rà soát lại.')
                actions = [('Chấp nhận nội dung đã lưu', 'accept'), ('Lưu chỉnh sửa', 'edit')]
                if section not in ('summary', 'severity'):
                    actions.append(('Loại bỏ mục này', 'reject'))
                for label, action in actions:
                    st.button(
                        label, disabled=(not analyst.strip()
                                         or not str(st.session_state.get(reason_key, '')).strip()),
                        type='primary' if action == 'accept' else 'secondary',
                        key=f'{key}-{action}',
                        on_click=_submit_section_decision,
                        args=(folder, iid, analyst, state['revision'], section,
                              entry['value'], key, action, reason_key))


def _reports(folder, iid, root, context, review, analyst):
    final = root / 'final/report.json'
    if final.is_file():
        record = read_json(final)
        st.success('Báo cáo đã được Analyst khóa.')
        st.caption('Hồ sơ cuối được lưu tại: ' + str(final.parent))
        st.info('Incident này đã hoàn tất. Hệ thống giữ màn hình để bạn xem hoặc tải báo cáo; chọn incident tiếp theo ở thanh bên khi cần.')
        st.text(record['result']['summary']['text'])
        preview_path = root / 'final/report.md'
        fallback_validation = (record.get('validation') or
                               (review['validation'] if review else {'findings': [], 'issues': [], 'status': 'unknown'}))
        preview = (preview_path.read_text(encoding='utf-8') if preview_path.is_file() else
                   render_report(context, {'result': record['result']}, fallback_validation,
                                 analyst_decision=record))
        for name in ('report.md', 'report.json'):
            path = root / 'final' / name
            if path.is_file():
                st.download_button('Tải báo cáo cuối ' + name.rsplit('.', 1)[1].upper(),
                                   data=path.read_bytes(), file_name=f'{root.name}-{name}',
                                   mime='application/json' if name.endswith('json') else 'text/markdown')
    else:
        st.info('Quy trình một incident hoàn tất khi mọi finding và phần báo cáo đã có quyết định, Validator không còn lỗi, rồi Analyst khóa báo cáo.')
        result = _review_output(review) if review else None
        preview = (render_report(context, {'result': result}, review['validation'])
                   if result is not None else render_report(context))
        if review:
            state = review['state']
            pending_findings = [key for key, item in state['findings'].items() if item['decision'] == 'pending']
            pending_sections = [SECTION_LABELS[key] for key, item in state['sections'].items() if item['decision'] == 'pending']
            issues = review['validation']['issues']
            done = len(state['findings']) - len(pending_findings) + len(state['sections']) - len(pending_sections)
            total = len(state['findings']) + len(state['sections'])
            st.progress(done / total if total else 1.0, text=f'{done}/{total} mục đã được Analyst xử lý')
            checklist = [
                {'Bước': 'Findings', 'Trạng thái': f"{len(state['findings']) - len(pending_findings)}/{len(state['findings'])} đã quyết định"},
                {'Bước': 'Các phần báo cáo', 'Trạng thái': f"{len(state['sections']) - len(pending_sections)}/{len(state['sections'])} đã quyết định"},
                {'Bước': 'Evidence Validator', 'Trạng thái': 'Còn lỗi' if issues else 'Không có lỗi cấu trúc/tham chiếu'},
                {'Bước': 'Người rà soát', 'Trạng thái': analyst.strip() or 'Chưa nhập tên'},
            ]
            st.dataframe(checklist, hide_index=True, width='stretch')
            if pending_findings:
                st.warning('Findings chờ quyết định: ' + ', '.join(pending_findings))
            if pending_sections:
                st.warning('Phần báo cáo chờ quyết định: ' + ', '.join(pending_sections))
            if issues:
                st.error('Sửa lỗi Validator trước khi khóa báo cáo. Mở tab “Rà soát của Analyst” để xử lý.')
                st.dataframe(_validator_issue_rows(review), hide_index=True, width='stretch')
                if any(item['code'] == 'unknown_finding_reference' for item in issues):
                    st.caption('Khuyến nghị còn tham chiếu finding đã loại bỏ: vào “Rà soát của Analyst” → “Khuyến nghị”, bỏ tham chiếu không còn hợp lệ, lưu chỉnh sửa, rồi ghi nhận quyết định cho mục này.')
            reason_key = f'{iid}-finalize-reason-{state["revision"]}'
            confirm_key = f'{iid}-finalize-confirm-{state["revision"]}'
            st.text_input('Ghi chú kết luận của Analyst', key=reason_key)
            st.checkbox('Tôi đã kiểm tra nhận định, bằng chứng và các giới hạn kết luận.', key=confirm_key)
            blocked = bool(pending_findings or pending_sections or issues or not analyst.strip()
                           or not str(st.session_state.get(reason_key, '')).strip()
                           or not st.session_state.get(confirm_key, False))
            st.button(
                'Khóa và xuất báo cáo vào final/', disabled=blocked, type='primary',
                key=f'{iid}-finalize-submit-{state["revision"]}',
                on_click=_finalize_review_callback,
                args=(folder, iid, analyst, state['revision'], reason_key, confirm_key))
    st.markdown('### Xem trước toàn văn')
    st.caption('Bản xem trước được phân biệt rõ với báo cáo cuối; chỉ bản trong final/ sau khi khóa mới là báo cáo chính thức.')
    with st.container(border=True):
        st.markdown(preview, unsafe_allow_html=False)
    st.download_button('Tải Markdown đang xem', data=preview,
                       file_name=root.name + '-report-preview.md', mime='text/markdown')
    st.download_button('Tải hồ sơ chi tiết Markdown', data=(root / 'report.md').read_bytes(),
                       file_name=root.name + '-investigation.md', mime='text/markdown')
    final_record = read_json(final) if final.is_file() else None
    result = final_record['result'] if final_record else (
        read_json(grounded_llm_dir(root) / 'llm.json')['result'] if (grounded_llm_dir(root) / 'llm.json').is_file() else None)
    validation = (final_record.get('validation') if final_record else
                  review['validation'] if review else None)
    brief = render_brief_report(
        context, result, validation=validation, analyst_decision=final_record)
    st.download_button('Tải báo cáo ngắn', data=brief, file_name=root.name + '-brief.md', mime='text/markdown')
    if review:
        with st.expander('Lịch sử quyết định Analyst'):
            history = []
            for path in sorted((root / 'review').glob('revision-*.json')):
                item = read_json(path)
                history.append({'Phiên bản': item['revision'], **item['action']})
            if history:
                st.dataframe(history, hide_index=True, width='stretch')
            else:
                st.caption('Chưa có quyết định được ghi.')


def _manual_empty_draft(incident_id):
    """Start with a blank analyst-authored result; never seed from LLM output."""
    return {
        'schema_version': '1.2', 'incident_id': incident_id,
        'summary': {'text': '', 'evidence_event_ids': []}, 'findings': [],
        'severity': {'level': 'insufficient_evidence', 'rationale': '', 'evidence_event_ids': []},
        'mitre_attack': [], 'recommendations': [], 'limitations': [],
    }


def _persist_manual_draft(folder, iid, analyst, revision, draft, reason):
    try:
        saved = save_manual_draft(
            folder, iid, analyst=analyst, reason=reason, draft=draft,
            expected_revision=revision)
        validation = saved['validation']
        if (not validation.get('schema_valid') or not validation.get('context_valid')
                or validation['issues']):
            st.session_state['notice'] = 'Bản nháp đã lưu; hãy xử lý lỗi Validator trước khi khóa.'
        else:
            st.session_state['notice'] = 'Đã lưu bản nháp Manual.'
        return True
    except (ValueError, OSError, KeyError) as error:
        st.session_state['error_notice'] = str(error)
        return False


def _append_manual_citation(pending, citation):
    result = deepcopy(pending)
    if citation not in result:
        result.append(deepcopy(citation))
    return result


def _merge_manual_citations(selected, pending):
    result = deepcopy(selected)
    for citation in pending:
        if citation not in result:
            result.append(deepcopy(citation))
    return result


def _save_manual_core_callback(folder, iid, analyst, revision, draft, key, reason_key):
    values = st.session_state
    updated = deepcopy(draft)
    summary = values.get(key + '-summary-text', draft['summary']['text']).strip()
    severity_reason = values.get(key + '-severity-reason', draft['severity']['rationale']).strip()
    reason = str(values.get(reason_key, '')).strip()
    severity_level = values.get(key + '-severity-level', draft['severity']['level'])
    severity_ids = values.get(key + '-severity-ids', draft['severity']['evidence_event_ids'])
    if not summary or not severity_reason or not reason:
        st.session_state['error_notice'] = 'Cần điền tóm tắt, căn cứ đánh giá và lý do lưu.'
        return
    if severity_level != 'insufficient_evidence' and not severity_ids:
        st.session_state['error_notice'] = 'Mức đánh giá phải có Event ID hỗ trợ; nếu chưa đủ bằng chứng, hãy chọn mức tương ứng.'
        return

    updated['summary'] = {
        'text': summary,
        'evidence_event_ids': values.get(key + '-summary-ids', draft['summary']['evidence_event_ids']),
    }
    updated['severity'] = {
        'level': severity_level, 'rationale': severity_reason,
        'evidence_event_ids': severity_ids,
    }
    limits = values.get(key + '-limitations', '\n'.join(draft['limitations']))
    updated['limitations'] = [line.strip() for line in limits.splitlines() if line.strip()]

    mitre_rows = [*draft['mitre_attack'], {
        'technique_id': '', 'status': 'insufficient_evidence',
        'rationale': '', 'evidence_event_ids': [],
    }]
    updated_mitre = []
    for index, entry in enumerate(mitre_rows):
        if values.get(f'{key}-mitre-{index}-keep', index < len(draft['mitre_attack'])):
            updated_mitre.append({
                'technique_id': values.get(f'{key}-mitre-{index}-id', entry['technique_id']),
                'status': values.get(f'{key}-mitre-{index}-status', entry['status']),
                'rationale': values.get(f'{key}-mitre-{index}-why', entry['rationale']),
                'evidence_event_ids': values.get(f'{key}-mitre-{index}-evidence', entry['evidence_event_ids']),
            })
    updated['mitre_attack'] = updated_mitre

    recommendation_rows = [*draft['recommendations'], {
        'action': '', 'related_finding_ids': [], 'knowledge_document_ids': [],
    }]
    updated_recommendations = []
    for index, entry in enumerate(recommendation_rows):
        action = str(values.get(f'{key}-recommendation-{index}-action', entry['action'])).strip()
        if (values.get(f'{key}-recommendation-{index}-keep', index < len(draft['recommendations']))
                and action):
            updated_recommendations.append({
                'action': action,
                'related_finding_ids': values.get(f'{key}-recommendation-{index}-findings', entry['related_finding_ids']),
                'knowledge_document_ids': values.get(f'{key}-recommendation-{index}-knowledge', entry['knowledge_document_ids']),
            })
    updated['recommendations'] = updated_recommendations
    _persist_manual_draft(folder, iid, analyst, revision, updated, reason)


def _save_manual_finding_callback(folder, iid, analyst, revision, draft,
                                  existing_id, default_id, key, has_relationship,
                                  citation_sources, reason_key):
    values = st.session_state
    citations = deepcopy(values.get(key + '-citations', []))
    finding_id = str(values.get(key + '-finding-id', default_id)).strip()
    statement = str(values.get(key + '-statement', '')).strip()
    evidence_status = values.get(key + '-evidence-status', 'supported')
    missing = [line.strip() for line in str(values.get(key + '-missing', '')).splitlines() if line.strip()]
    reason = str(values.get(reason_key, '')).strip()
    claim_type = values.get(key + '-claim-type', 'Nhận định điều tra')

    if not finding_id or not statement or not reason:
        st.session_state['error_notice'] = 'Cần điền Finding ID, nhận định và lý do lưu.'
        return
    if evidence_status == 'supported' and (not citations or missing):
        st.session_state['error_notice'] = 'Nhận định được chứng cứ hỗ trợ cần citation và không còn mục chứng cứ thiếu.'
        return
    if evidence_status == 'insufficient_evidence' and not missing:
        st.session_state['error_notice'] = 'Khi chưa đủ bằng chứng, hãy mô tả chứng cứ còn thiếu.'
        return

    relationship = values.get(key + '-relationship', 'none') if has_relationship else 'none'
    relation_ids = values.get(key + '-related-event-ids', []) if has_relationship else []
    cited_ids = {citation['event_id'] for citation in citations}
    if relationship != 'none':
        if len(set(relation_ids)) < 2:
            st.session_state['error_notice'] = 'Quan hệ giữa sự kiện cần chọn ít nhất hai Event ID.'
            return
        if not set(relation_ids).issubset(cited_ids):
            st.session_state['error_notice'] = 'Mỗi Event ID trong quan hệ phải có citation trong finding.'
            return
        if relationship == 'same_flow':
            flows = [citation_sources.get(event_id, {}).get('flow_id') for event_id in relation_ids]
            if None in flows or len(set(flows)) != 1:
                st.session_state['error_notice'] = 'Quan hệ “Cùng flow” yêu cầu các Event ID có cùng flow_id trong source event.'
                return

    if claim_type == 'Quan sát trực tiếp':
        primary = values.get(key + '-primary')
        if not isinstance(primary, int) or primary < 0 or primary >= len(citations):
            st.session_state['error_notice'] = 'Chọn citation có giá trị nguyên bản đầy đủ cho quan sát trực tiếp.'
            return
        citation = citations[primary]
        source = citation_sources.get(citation['event_id'], {})
        if (citation['field'] not in source
                or type(citation['observed_value']) is not type(source[citation['field']])
                or citation['observed_value'] != source[citation['field']]):
            st.session_state['error_notice'] = 'Quan sát trực tiếp cần citation khớp chính xác giá trị trong source event.'
            return
        claim = {'type': 'event_observation', 'event_id': citation['event_id'],
                 'field': citation['field'], 'value': citation['observed_value']}
    else:
        claim = {'type': 'investigation_assessment', 'event_id': None,
                 'field': None, 'value': None}

    value = {
        'finding_id': finding_id, 'statement': statement,
        'status': evidence_status, 'claim': claim, 'evidence': citations,
        'missing_evidence': missing,
    }
    if has_relationship:
        value['relationship_claim'] = (None if relationship == 'none' else
                                       {'kind': relationship, 'event_ids': relation_ids})

    findings = deepcopy(draft['findings'])
    if existing_id:
        findings = [value if item['finding_id'] == existing_id else item for item in findings]
    else:
        if any(item['finding_id'] == finding_id for item in findings):
            st.session_state['error_notice'] = 'Finding ID đã tồn tại trong bản nháp.'
            return
        findings.append(value)
    updated = deepcopy(draft)
    updated['findings'] = findings
    if _persist_manual_draft(folder, iid, analyst, revision, updated, reason):
        st.session_state.pop(key + '-pending-citations', None)


def _manual_citation_editor(context, existing, key):
    allowed = set(context['evidence_event_ids'])
    events = {event['event_id']: event for event in context['source_events']
              if event['event_id'] in allowed}
    usable = [citation for citation in existing
              if citation.get('event_id') in events
              and citation.get('field') in events[citation['event_id']]
              and (citation['field'] == 'raw_log'
                   or type(events[citation['event_id']][citation['field']]) in (str, int, float, bool)
                   or events[citation['event_id']][citation['field']] is None)]
    labels = [f"{citation['event_id']} · {citation['field']}" for citation in usable]
    selected = st.multiselect('Evidence citations', range(len(usable)), default=list(range(len(usable))),
                              format_func=lambda index: labels[index], key=key + '-keep')
    citations = [deepcopy(usable[index]) for index in selected]
    pending_key = key + '-pending-citations'
    pending = deepcopy(st.session_state.get(pending_key, []))
    citations = _merge_manual_citations(citations, pending)
    with st.expander('Thêm citation từ source event'):
        if st.checkbox('Thêm bằng chứng', key=key + '-add'):
            event_id = st.selectbox('Event ID nguồn', list(events), key=key + '-event')
            event = events[event_id]
            scalar_fields = [name for name, value in event.items()
                             if name == 'raw_log' and isinstance(value, str)
                             or name != 'raw_log' and (type(value) in (str, int, float, bool) or value is None)]
            if not scalar_fields:
                st.info('Bản ghi này không có trường phù hợp để trích dẫn theo schema hiện tại.')
            else:
                field = st.selectbox('Trường nguồn', scalar_fields,
                                     key=f'{key}-field-{event_id}')
                value = event[field]
                if field == 'raw_log':
                    value = st.text_area('Đoạn raw log nguyên văn', value=value,
                                         key=f'{key}-excerpt-{event_id}')
                else:
                    st.code(json.dumps(value, ensure_ascii=False), language=None)
                citation = {'event_id': event_id, 'field': field, 'observed_value': value}
                if st.button('Thêm citation đã chọn', key=key + '-add-citation'):
                    pending = _append_manual_citation(pending, citation)
                    st.session_state[pending_key] = pending
                    citations = _merge_manual_citations(citations, [citation])
        if pending:
            st.caption('Citation mới đang chờ lưu:')
            for citation in pending:
                st.caption(f"{citation['event_id']} · {citation['field']}")
            if st.button('Xóa citation mới đang chờ', key=key + '-clear-pending'):
                citations = [citation for citation in citations if citation not in pending]
                pending = []
                st.session_state[pending_key] = []
    return citations


def _manual_core_editor(folder, iid, context, state, analyst):
    draft = deepcopy(state.get('draft') or _manual_empty_draft(iid))
    key = f'{folder.name}-{iid}-manual-core-{state["revision"]}'
    event_ids = context['evidence_event_ids']
    available_findings = [item['finding_id'] for item in draft['findings']]
    documents = [item['document_id'] for item in context['knowledge_context']['knowledge_documents']]
    techniques = sorted({technique for item in context['knowledge_context']['knowledge_documents']
                         for technique in item['technique']})

    reason_key = key + '-save-reason'
    st.caption(f'Bản nháp Manual · revision {state["revision"]}')
    st.text_input('Lý do lưu bản nháp', key=reason_key)
    with st.container(border=True):
        with st.expander('1 · Tóm tắt, mức độ và giới hạn', expanded=True):
            st.text_area('Tóm tắt của Analyst', value=draft['summary']['text'], height=110,
                         key=key + '-summary-text')
            st.multiselect(
                'Event IDs được trích dẫn trong tóm tắt',
                _choices(event_ids, draft['summary']['evidence_event_ids']),
                default=draft['summary']['evidence_event_ids'], key=key + '-summary-ids')
            severity_levels = ['low', 'medium', 'high', 'critical', 'insufficient_evidence']
            st.selectbox(
                'Mức độ đánh giá', severity_levels,
                index=severity_levels.index(draft['severity']['level']),
                format_func=lambda level: SEVERITY_LABELS.get(level, level),
                key=key + '-severity-level')
            st.text_area('Căn cứ đánh giá mức độ', value=draft['severity']['rationale'],
                         key=key + '-severity-reason')
            st.multiselect(
                'Event IDs hỗ trợ đánh giá mức độ',
                _choices(event_ids, draft['severity']['evidence_event_ids']),
                default=draft['severity']['evidence_event_ids'], key=key + '-severity-ids')
            st.text_area(
                'Giới hạn dữ liệu/kết luận — mỗi dòng một mục',
                value='\n'.join(draft['limitations']), key=key + '-limitations')

        with st.expander('2 · MITRE ATT&CK (tùy chọn)'):
            mitre_rows = [*draft['mitre_attack'], {'technique_id': '', 'status': 'insufficient_evidence',
                                                   'rationale': '', 'evidence_event_ids': []}]
            for index, item in enumerate(mitre_rows):
                is_new = index == len(draft['mitre_attack'])
                st.checkbox(
                    'Thêm mapping' if is_new else f"Giữ mapping {item['technique_id']}",
                    value=not is_new, key=f'{key}-mitre-{index}-keep')
                choice_list = _choices(techniques, [item['technique_id']] if item['technique_id'] else [])
                if choice_list:
                    st.selectbox(
                        'Technique ID', choice_list,
                        index=choice_list.index(item['technique_id']) if item['technique_id'] in choice_list else 0,
                        key=f'{key}-mitre-{index}-id')
                else:
                    st.text_input('Technique ID', value=item['technique_id'],
                                  key=f'{key}-mitre-{index}-id')
                st.selectbox(
                    'Trạng thái mapping', ['supported', 'insufficient_evidence'],
                    index=int(item['status'] == 'insufficient_evidence'),
                    format_func=lambda value: EVIDENCE_STATUS_LABELS[value],
                    key=f'{key}-mitre-{index}-status')
                st.text_area('Căn cứ mapping', value=item['rationale'], key=f'{key}-mitre-{index}-why')
                st.multiselect(
                    'Event IDs cho mapping', _choices(event_ids, item['evidence_event_ids']),
                    default=item['evidence_event_ids'], key=f'{key}-mitre-{index}-evidence')

        with st.expander('3 · Khuyến nghị (tùy chọn)'):
            recommendation_rows = [*draft['recommendations'], {
                'action': '', 'related_finding_ids': [], 'knowledge_document_ids': [],
            }]
            for index, item in enumerate(recommendation_rows):
                is_new = index == len(draft['recommendations'])
                st.checkbox(
                    'Thêm khuyến nghị' if is_new else f'Giữ khuyến nghị {index + 1}',
                    value=not is_new, key=f'{key}-recommendation-{index}-keep')
                st.text_area('Hành động', value=item['action'], key=f'{key}-recommendation-{index}-action')
                st.multiselect(
                    'Finding liên quan', _choices(available_findings, item['related_finding_ids']),
                    default=item['related_finding_ids'], key=f'{key}-recommendation-{index}-findings')
                st.multiselect(
                    'Tài liệu hướng dẫn liên quan', _choices(documents, item['knowledge_document_ids']),
                    default=item['knowledge_document_ids'], key=f'{key}-recommendation-{index}-knowledge')
        st.button(
            'Lưu các phần Manual', type='primary',
            disabled=(not analyst.strip() or not str(st.session_state.get(reason_key, '')).strip()),
            key=key + '-save',
            on_click=_save_manual_core_callback,
            args=(folder, iid, analyst, state['revision'], draft, key, reason_key))


def _manual_finding_editor(folder, iid, context, state, analyst, current=None):
    draft = deepcopy(state.get('draft') or _manual_empty_draft(iid))
    existing_id = current['finding_id'] if current else None
    key = f'{folder.name}-{iid}-manual-finding-{existing_id or "new"}-{state["revision"]}'
    citations = _manual_citation_editor(context, current['evidence'] if current else [], key)
    st.session_state[key + '-citations'] = deepcopy(citations)
    events = {event['event_id']: event for event in context['source_events']}
    exact_citation_indexes = [
        index for index, citation in enumerate(citations)
        if citation['event_id'] in events and citation['field'] in events[citation['event_id']]
        and type(citation['observed_value']) is type(events[citation['event_id']][citation['field']])
        and citation['observed_value'] == events[citation['event_id']][citation['field']]
    ]
    default_id = existing_id
    if not current:
        used = {item['finding_id'] for item in draft['findings']}
        number = 1
        while f'F{number:03d}' in used:
            number += 1
        default_id = f'F{number:03d}'
    claim_type = st.selectbox(
        'Loại claim', ['Nhận định điều tra', 'Quan sát trực tiếp'],
        index=int(bool(current and current['claim']['type'] == 'event_observation')),
        key=key + '-claim-type')
    primary_index = None
    if claim_type == 'Quan sát trực tiếp' and exact_citation_indexes:
        previous_claim = (current or {}).get('claim') or {}
        previous_index = next((index for index in exact_citation_indexes
                               if citations[index]['event_id'] == previous_claim.get('event_id')
                               and citations[index]['field'] == previous_claim.get('field')), None)
        primary_index = st.selectbox(
            'Citation khớp nguyên giá trị nguồn', exact_citation_indexes,
            index=exact_citation_indexes.index(previous_index) if previous_index in exact_citation_indexes else 0,
            format_func=lambda index: f"{citations[index]['event_id']} · {citations[index]['field']}",
            key=key + '-primary')
    elif claim_type == 'Quan sát trực tiếp':
        st.caption('Để khai báo quan sát trực tiếp, hãy chọn citation có giá trị nguyên bản đầy đủ; đoạn trích raw log chỉ phù hợp làm evidence.')
    reason_key = key + '-save-reason'
    st.text_input('Lý do lưu nhận định', key=reason_key)
    with st.container(border=True):
        st.text_input('Finding ID', value=default_id, disabled=bool(current), key=key + '-finding-id')
        st.text_area('Nhận định', value=current['statement'] if current else '', key=key + '-statement')
        status_options = ['supported', 'insufficient_evidence']
        st.selectbox(
            'Trạng thái chứng cứ', status_options,
            index=int(bool(current and current['status'] == 'insufficient_evidence')),
            format_func=lambda value: EVIDENCE_STATUS_LABELS[value],
            key=key + '-evidence-status')
        st.text_area(
            'Chứng cứ còn thiếu — mỗi dòng một mục',
            value='\n'.join(current['missing_evidence']) if current else '', key=key + '-missing')
        relationship_options = ['none', 'same_flow', 'same_content', 'file_transmitted',
                                'transfer_completed', 'account_compromised']
        previous_relationship = (current or {}).get('relationship_claim') or {}
        st.selectbox(
            'Quan hệ giữa sự kiện (tùy chọn)', relationship_options,
            index=relationship_options.index(previous_relationship.get('kind', 'none')),
            format_func=lambda value: RELATIONSHIP_LABELS[value],
            key=key + '-relationship')
        cited_ids = list(dict.fromkeys(item['event_id'] for item in citations))
        st.multiselect(
            'Event IDs tham gia quan hệ — phải nằm trong citations',
            _choices(cited_ids, previous_relationship.get('event_ids', [])),
            default=[event_id for event_id in previous_relationship.get('event_ids', [])
                     if event_id in _choices(cited_ids, previous_relationship.get('event_ids', []))],
            key=key + '-related-event-ids')
        st.button(
            'Lưu nhận định', type='primary',
            disabled=(not analyst.strip() or not str(st.session_state.get(reason_key, '')).strip()),
            key=key + '-save',
            on_click=_save_manual_finding_callback,
            args=(folder, iid, analyst, state['revision'], draft, existing_id,
                  default_id, key, True, events, reason_key))


def _manual_review(folder, iid, context, state, analyst):
    if not analyst.strip():
        st.info('Nhập tên Analyst ở thanh bên để ghi nhận thao tác.')
    if state['status'] != 'in_progress':
        if state['status'] == 'finalizing':
            st.warning('Báo cáo đang ở bước công bố cuối. Mở tab Báo cáo để tiếp tục hoàn tất.')
        else:
            st.info('Quy trình Manual đã khóa; bản nháp chỉ còn để xem.')
        if state.get('draft'):
            st.info('Mở tab Báo cáo để xem toàn văn bản đã khóa.')
        return
    current = state.get('draft') or _manual_empty_draft(iid)
    validation = state.get('validation') or {}
    summary_ready = bool(current.get('summary', {}).get('text', '').strip())
    severity_ready = bool(current.get('severity', {}).get('rationale', '').strip())
    issues = validation.get('issues', [])
    checks = [
        {'Bước': 'Tóm tắt và mức độ', 'Trạng thái': 'Đã nhập' if summary_ready and severity_ready else 'Còn thiếu'},
        {'Bước': 'Findings', 'Trạng thái': f"{len(current['findings'])} bản nháp"},
        {'Bước': 'Evidence Validator', 'Trạng thái': ('Còn lỗi' if issues else
                                                      'Đã kiểm tra' if validation else 'Chưa kiểm tra')},
        {'Bước': 'Bản nháp', 'Trạng thái': f"Đã lưu · revision {state['revision']}"},
    ]
    completed = sum((summary_ready, severity_ready,
                     bool(validation) and not issues, bool(state.get('draft'))))
    st.progress(completed / 4, text=f'{completed}/4 phần đã có nội dung hoặc kiểm tra')
    st.dataframe(checks, hide_index=True, width='stretch')
    with st.expander('Bước 1 · Tóm tắt, mức độ và nội dung báo cáo', expanded=True):
        _manual_core_editor(folder, iid, context, state, analyst)
    with st.expander(f"Bước 2 · Findings ({len(current['findings'])})", expanded=bool(issues)):
        for item in current['findings']:
            status_label = EVIDENCE_STATUS_LABELS.get(item['status'], item['status'])
            with st.expander(f"{item['finding_id']} · {status_label} · {item['statement'][:90]}"):
                _manual_finding_editor(folder, iid, context, state, analyst, item)
        with st.expander('Thêm finding'):
            _manual_finding_editor(folder, iid, context, state, analyst)
    with st.expander('Bước 3 · Kiểm tra schema và evidence', expanded=bool(issues)):
        if validation:
            st.caption(f"Schema: {validation['schema_valid']} · Context: {validation['context_valid']} · "
                       f"Semantic validation: {validation.get('semantic_validation_performed', False)}")
            if issues:
                st.error('Còn lỗi cấu trúc/tham chiếu cần xử lý trước khi khóa.')
                st.dataframe(_validator_issue_rows({'validation': validation}),
                             hide_index=True, width='stretch')
            else:
                st.success('Không còn lỗi schema/context/citation mà Validator này kiểm tra. Điều đó không chứng minh nhận định đúng về mặt ngữ nghĩa.')
        else:
            st.info('Lưu bản nháp để chạy kiểm tra schema/context/citation.')


def _manual_report_preview(context, result, validation=None, *, final_record=None):
    """Render the current Manual-authored draft without touching report artifacts."""
    meta = context['incident_metadata']
    st.markdown('### Báo cáo điều tra Manual')
    if final_record:
        st.success('Báo cáo Manual đã khóa bởi Analyst.')
        st.caption(f"Người khóa: {final_record.get('finalized_by', '—')} · {final_record.get('finalized_at', '—')} UTC")
    else:
        st.info('Bản xem trước Manual chưa khóa. Nội dung này lấy từ bản nháp do Analyst ghi nhận.')
    scenario_text = f" · Kịch bản: {meta['scenario']}" if meta.get('scenario') else ''
    st.write(f"Incident: {meta['incident_id']}{scenario_text}")
    st.write(f"Khoảng thời gian UTC: {meta['start_time']} → {meta['end_time']}")
    st.write(f"Sự kiện nguồn: {len(context['source_events'])}")
    st.markdown('#### Tóm tắt Analyst')
    st.text(result.get('summary', {}).get('text') or 'Chưa có tóm tắt.')
    st.caption('Event IDs: ' + ', '.join(result.get('summary', {}).get('evidence_event_ids', [])))
    st.markdown('#### Timeline')
    st.dataframe([{'Thời gian UTC': item.get('timestamp'),
                   'Loại sự kiện': item.get('security_event_type'),
                   'Vai trò': item.get('role'),
                   'Event IDs': ' · '.join(item.get('event_ids', []))}
                  for item in context['timeline']], hide_index=True, width='stretch')
    if context.get('evidence_relationships'):
        st.markdown('#### Quan hệ chứng cứ có giới hạn')
        st.dataframe([{'Trạng thái': RELATIONSHIP_EVIDENCE_LABELS.get(
                           item.get('status'), item.get('status')),
                       'Event IDs': ' · '.join(item.get('event_ids', [])),
                       'Khoảng cách (giây)': item.get('gap_seconds'),
                       'Truyền tệp được xác nhận': 'Không'}
                      for item in context['evidence_relationships']], hide_index=True, width='stretch')
        st.caption('Hash hoặc khoảng cách thời gian không tự chứng minh file-read, truyền tệp hay quan hệ nhân quả.')
    st.markdown('#### Findings')
    if result.get('findings'):
        for finding in result['findings']:
            finding_status = EVIDENCE_STATUS_LABELS.get(
                finding.get('status'), finding.get('status', '—'))
            with st.expander(
                    f"{finding.get('finding_id', 'Finding')} · {finding_status} · "
                    f"{finding.get('statement', '')[:90]}"):
                st.text(finding.get('statement', ''))
                for evidence in finding.get('evidence', []):
                    st.caption(f"{evidence.get('event_id')} · {evidence.get('field')}")
                    st.code(json.dumps(evidence.get('observed_value'), ensure_ascii=False, default=str), language=None)
                for missing in finding.get('missing_evidence', []):
                    st.warning('Chứng cứ còn thiếu: ' + str(missing))
    else:
        st.caption('Chưa có finding trong bản nháp.')
    severity = result.get('severity', {})
    st.markdown('#### Đánh giá severity')
    severity_level = severity.get('level', 'insufficient_evidence')
    st.write(SEVERITY_LABELS.get(severity_level, severity_level))
    st.text(severity.get('rationale') or 'Chưa có căn cứ được ghi nhận.')
    st.caption('Event IDs: ' + ', '.join(severity.get('evidence_event_ids', [])))
    st.markdown('#### MITRE ATT&CK')
    if result.get('mitre_attack'):
        for item in result['mitre_attack']:
            status_label = EVIDENCE_STATUS_LABELS.get(item.get('status'), item.get('status', '—'))
            st.write(f"{item.get('technique_id')} · {status_label}")
            st.text(item.get('rationale', ''))
            st.caption('Event IDs: ' + ', '.join(item.get('evidence_event_ids', [])))
    else:
        st.caption('Không có mapping trong bản nháp.')
    st.markdown('#### Khuyến nghị')
    if result.get('recommendations'):
        for item in result['recommendations']:
            st.text(item.get('action', ''))
            st.caption('Finding liên quan: ' + ', '.join(item.get('related_finding_ids', [])) +
                       ' · Tài liệu hướng dẫn: ' + ', '.join(item.get('knowledge_document_ids', [])))
    else:
        st.caption('Không có khuyến nghị trong bản nháp.')
    st.markdown('#### Giới hạn')
    for item in result.get('limitations', []):
        st.write('• ' + str(item))
    if validation is not None:
        st.markdown('#### Kiểm tra cấu trúc và evidence')
        st.write('Schema hợp lệ' if validation.get('schema_valid') else 'Schema còn lỗi')
        st.write('Context hợp lệ' if validation.get('context_valid') else 'Context còn lỗi')
        if validation.get('issues'):
            st.dataframe(_validator_issue_rows({'validation': validation}),
                         hide_index=True, width='stretch')
        else:
            st.caption('Validator không báo lỗi cấu trúc/tham chiếu; đây không phải xác minh ngữ nghĩa độc lập.')


def _manual_workspace(folder, iid, root, context, analyst):
    try:
        state = manual_status(folder, iid)
        if state and state['status'] == 'in_progress' and state.get('paused_at'):
            set_manual_paused(
                folder, iid, paused=False,
                analyst=analyst.strip() or state.get('analyst', ''),
                reason='Tự tiếp tục phép đo nền khi mở quy trình Manual',
                expected_revision=state['revision'])
            state = manual_status(folder, iid)
    except (ValueError, OSError, KeyError) as error:
        _error(error)
        return
    _show_notice()
    meta = context['incident_metadata']
    scenario_label = (
        'Điều tra sự cố' if meta.get('scenario') is None else
        'HTTP · Điều tra truyền dữ liệu' if root.name.startswith('http') else
        'SSH · Điều tra xác thực'
    )
    st.markdown('<div class="brand-mark">LLM-SOC · Quy trình Manual</div>', unsafe_allow_html=True)
    title, status_col = st.columns([4, 1])
    title.title(scenario_label)
    title.caption(root.name)
    title.markdown('<span class="mode-chip mode-manual">Quy trình Manual</span>', unsafe_allow_html=True)
    title.caption(f"Phiên {folder.name} · Analyst: {analyst.strip() or 'Chưa nhập'} · {meta['start_time']} → {meta['end_time']} UTC")
    manual_label = 'Chưa bắt đầu' if state is None else {
        'in_progress': 'Đang điều tra thủ công', 'finalizing': 'Đang hoàn tất báo cáo',
        'finalized': 'Báo cáo Manual đã khóa',
    }.get(state['status'], state['status'])
    status_col.markdown('**Trạng thái**')
    status_col.write(manual_label)
    labels = ['1 · Context và chứng cứ', '2 · Analyst điều tra', '3 · Kiểm tra evidence', '4 · Khóa báo cáo']
    phase = 0 if state is None else (3 if state['status'] == 'finalized' else 1)
    st.markdown('<div class="workflow">' + ''.join(
        f'<span class="{"active" if index == phase else ""}">{label}</span>'
        for index, label in enumerate(labels)
    ) + '</div>', unsafe_allow_html=True)
    metrics = st.columns(3)
    metrics[0].metric('Sự kiện nguồn', len(context['source_events']))
    metrics[1].metric('Mốc dòng thời gian', len(context['timeline']))
    metrics[2].metric('Findings Manual', len(state['draft']['findings']) if state and state.get('draft') else 0)

    manual_tabs_key = f'{folder.name}-{iid}-manual-tabs'
    tabs = st.tabs(['Tổng quan', 'Dòng thời gian', 'Chứng cứ', 'Điều tra Manual', 'Báo cáo'],
                   key=manual_tabs_key, on_change='rerun')
    with tabs[0]:
        st.subheader('Thông tin incident')
        st.caption(f"{meta['start_time']} → {meta['end_time']} (UTC)")
        st.dataframe([{'Thực thể': key, 'Giá trị': str(value)}
                      for key, value in meta['entities'].items() if value not in (None, [])],
                     hide_index=True, width='stretch')
        if state is None:
            st.button('Bắt đầu điều tra Manual', type='primary', disabled=not analyst.strip(),
                      key=f'{folder.name}-{iid}-manual-start',
                      on_click=_start_manual_callback, args=(folder, iid, analyst))
        with st.expander('Giới hạn dữ liệu và knowledge hướng dẫn'):
            for line in meta['limitations']:
                st.text(line)
            for doc in context['knowledge_context']['knowledge_documents']:
                st.text(doc['document_id'] + ' — ' + doc['title'])
            st.caption('Knowledge chỉ là hướng dẫn; bằng chứng incident phải trỏ về source Event ID.')
    with tabs[1]:
        _return_to_overview(manual_tabs_key, f'{folder.name}-{iid}-manual-return-timeline')
        _timeline(context, f'{folder.name}-{iid}-manual-timeline', manual_tabs_key,
                  f'{folder.name}-{iid}-manual-all-evidence')
    with tabs[2]:
        _return_to_overview(manual_tabs_key, f'{folder.name}-{iid}-manual-return-evidence')
        _events(context, key=f'{folder.name}-{iid}-manual-all-evidence')
    with tabs[3]:
        _return_to_overview(manual_tabs_key, f'{folder.name}-{iid}-manual-return-investigation')
        if state is None:
            st.info('Bắt đầu điều tra ở tab Tổng quan để mở biểu mẫu ghi nhận.')
        else:
            _manual_review(folder, iid, context, state, analyst)
    with tabs[4]:
        _return_to_overview(manual_tabs_key, f'{folder.name}-{iid}-manual-return-report')
        final_dir = root / 'manual/final'
        report_json = final_dir / 'report.json'
        manual_final_record = None
        if state and state['status'] == 'finalized' and report_json.is_file():
            manual_final_record = read_json(report_json)
            st.success('Báo cáo Manual đã khóa.')
            st.caption('Hồ sơ lưu tại: ' + str(final_dir))
            for name, mime in (('report.md', 'text/markdown'), ('report.json', 'application/json')):
                path = final_dir / name
                if path.is_file():
                    st.download_button('Tải báo cáo cuối ' + name.rsplit('.', 1)[1].upper(),
                                       path.read_bytes(), file_name=f'{root.name}-manual-{name}', mime=mime)
        elif state and state['status'] == 'finalizing':
            st.warning('Có finalization đang dở. Tiếp tục sẽ chỉ công bố đúng bản nháp đã được xác nhận trước đó.')
            st.button(
                'Tiếp tục hoàn tất báo cáo', type='primary',
                key=f'{folder.name}-{iid}-manual-recover-{state["revision"]}',
                on_click=_recover_manual_callback,
                args=(folder, iid, analyst or state['analyst'], state['revision'],
                      state['finalization']['reason']))
        elif state:
            draft = state.get('draft')
            validation = state.get('validation') or {}
            if draft is None:
                st.info('Chưa có bản nháp. Hoàn tất tóm tắt và findings ở tab Điều tra Manual trước.')
            else:
                st.subheader('Điều kiện hoàn tất')
                issues = validation.get('issues', [])
                summary_ready = bool(draft.get('summary', {}).get('text', '').strip())
                rationale_ready = bool(draft.get('severity', {}).get('rationale', '').strip())
                cited_ids = {citation['event_id'] for finding in draft.get('findings', [])
                             for citation in finding.get('evidence', [])}
                summary_refs_valid = set(draft.get('summary', {}).get('evidence_event_ids', [])).issubset(cited_ids)
                checks = [
                    {'Điều kiện': 'Tóm tắt Analyst', 'Trạng thái': 'Đã nhập' if summary_ready else 'Còn thiếu'},
                    {'Điều kiện': 'Căn cứ đánh giá', 'Trạng thái': 'Đã nhập' if rationale_ready else 'Còn thiếu'},
                    {'Điều kiện': 'Citation trong tóm tắt', 'Trạng thái': 'Khớp findings' if summary_refs_valid else 'Có Event ID chưa được trích dẫn trong finding'},
                    {'Điều kiện': 'Schema và evidence validator', 'Trạng thái': 'Không có lỗi' if validation.get('schema_valid') and validation.get('context_valid') and not issues else 'Còn lỗi'},
                    {'Điều kiện': 'Analyst', 'Trạng thái': analyst.strip() or 'Chưa nhập'},
                ]
                st.dataframe(checks, hide_index=True, width='stretch')
                if issues:
                    st.dataframe(_validator_issue_rows({'validation': validation}),
                                 hide_index=True, width='stretch')
                review_warnings = validation.get('review_warnings', [])
                if review_warnings:
                    st.warning('Có sự kiện cần Analyst cân nhắc về tính đầy đủ; đây không phải lỗi cấu trúc hay kết luận ngữ nghĩa.')
                    st.dataframe(_validator_warning_rows({'validation': validation}),
                                 hide_index=True, width='stretch')
                blocked = (not summary_ready or not rationale_ready or not summary_refs_valid
                           or not validation.get('schema_valid')
                           or not validation.get('context_valid') or bool(issues) or not analyst.strip())
                reason_key = f'{folder.name}-{iid}-manual-finalize-reason-{state["revision"]}'
                confirm_key = f'{folder.name}-{iid}-manual-finalize-confirm-{state["revision"]}'
                st.text_input('Ghi chú hoàn tất của Analyst', key=reason_key)
                st.checkbox('Tôi đã rà soát nội dung, citations và giới hạn của kết luận.', key=confirm_key)
                blocked = (blocked or not str(st.session_state.get(reason_key, '')).strip()
                           or not st.session_state.get(confirm_key, False))
                st.button(
                    'Khóa báo cáo Manual', type='primary', disabled=blocked,
                    key=f'{folder.name}-{iid}-manual-finalize-submit-{state["revision"]}',
                    on_click=_finalize_manual_callback,
                    args=(folder, iid, analyst, state['revision'], reason_key, confirm_key))
        else:
            st.info('Bắt đầu điều tra ở tab Tổng quan trước khi tạo báo cáo.')
        if state and state.get('draft'):
            result = (manual_final_record['result'] if manual_final_record
                      else state['draft'])
            with st.expander('Xem trước toàn văn báo cáo Manual', expanded=True):
                _manual_report_preview(
                    context, result, state.get('validation'), final_record=manual_final_record)


def _setup():
    with st.sidebar.container(border=True, key='sidebar-create-session'):
        st.markdown('#### Tạo phiên điều tra')
        st.caption('Tạo context từ baseline hoặc log mới. Chưa gọi LLM.')
        st.markdown(
            '<div class="sidebar-hint"><svg viewBox="0 0 24 24" aria-hidden="true">'
            '<path d="M9 18h6m-5 3h4m-6.5-8.5a6 6 0 1 1 9 0c-.8.8-1.2 1.5-1.4 2.5h-5.2c-.2-1-.6-1.7-1.4-2.5Z"/>'
            '<path d="M12 3v2m8 7h-2M6 12H4m13.7-5.7-1.4 1.4M7.7 7.7 6.3 6.3"/>'
            '</svg><span>Hàng đợi được sắp theo trạng thái điều tra. '
            'Bạn có thể lọc riêng incident còn finding chờ Analyst.</span></div>',
            unsafe_allow_html=True)
        if st.button(
                'Tạo phiên từ baseline', type='primary', use_container_width=True,
                icon=':material/add_task:',
                help='Tạo phiên mới từ baseline hiện có; thao tác này chưa gửi request LLM.'):
            try:
                with st.spinner('Đang chuẩn bị context...'):
                    folder = prepare()
                st.session_state['next_run'] = str(folder)
                _flash('Đã tạo phiên mới. Chưa gọi LLM.')
            except (ValueError, OSError, KeyError) as error:
                _error(error)
        with st.expander('Nhập log mới'):
            st.caption('Log được xử lý trong phiên riêng; baseline gốc không bị ghi đè.')
            source = st.text_input('Đường dẫn thư mục log', key='import-log-source')
            scenario = st.selectbox('Kịch bản log', SCENARIOS, key='import-log-scenario')
            run_id = st.text_input('Mã run nguồn', placeholder='NEW-EX-001', key='import-log-run-id')
            confirm = st.checkbox('Tôi xác nhận xử lý log thành phiên mới.', key='import-log-confirm')
            submit = st.button(
                'Nhập log và chuẩn bị context', use_container_width=True,
                disabled=(not source.strip() or not confirm), key='import-log-submit',
                icon=':material/upload_file:',
                help='Xử lý log thành phiên riêng; không ghi đè baseline.')
            if submit:
                try:
                    if not source.strip() or not confirm:
                        raise ValueError('Cần chọn nguồn log và xác nhận xử lý.')
                    with st.spinner('Đang xử lý log...'):
                        folder = prepare(input_dir=source, scenario=scenario, run_id=run_id)
                    st.session_state['next_run'] = str(folder)
                    _flash('Đã xử lý log và tạo context. Chưa gọi LLM.')
                except (ValueError, OSError, KeyError) as error:
                    _error(error)


def main():
    st.set_page_config(page_title='LLM-SOC | Investigation Workspace', page_icon='🔎', layout='wide')
    st.markdown('''<style>
      :root {
        --ink:#172B3A;--muted:#607286;--line:#D8E1EA;--teal:#0F766E;
        --teal-hover:#115E59;--teal-bright:#14B8A6;--paper:#F3F6FA;
        --card:#FFFFFF;--subtle:#E9EFF5;
        --sidebar-bg:#EAF2F8;--sidebar-card:#F8FBFD;--sidebar-control:#FFFFFF;
        --sidebar-active:#D7F1EF;--sidebar-text:#162B3C;--sidebar-muted:#536A7E;
        --sidebar-border:#CCD9E5;--sidebar-control-border:#B6C7D7;
        --sidebar-accent:#0F766E;--sidebar-focus:#0E7490;
        --ui-font:"IBM Plex Sans","DejaVu Sans",system-ui,sans-serif;
      }
      .stApp {background:var(--paper);color:var(--ink);font-family:var(--ui-font);}
      [data-testid="stAppViewContainer"],[data-testid="stMain"] {font-family:var(--ui-font);}
      .block-container {
        box-sizing:border-box;width:100%;max-width:1500px;margin-inline:auto;
        padding:1.35rem 1.5rem 3rem;
      }
      [data-testid="stSidebar"] {
        width:380px !important;min-width:360px !important;max-width:400px !important;
        background:var(--sidebar-bg);border-right:1px solid var(--sidebar-border);
      }
      [data-testid="stSidebar"][aria-expanded="false"] {
        width:0 !important;min-width:0 !important;max-width:0 !important;
      }
      @media (max-width:1100px) {
        [data-testid="stSidebar"] {width:340px !important;min-width:320px !important;max-width:360px !important;}
      }
      @media (max-width:650px) {
        [data-testid="stSidebar"] {width:90vw !important;min-width:290px !important;max-width:380px !important;}
      }
      [data-testid="stSidebar"] h1,[data-testid="stSidebar"] h2,
      [data-testid="stSidebar"] h3,[data-testid="stSidebar"] label,
      [data-testid="stSidebar"] p,
      [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] {color:var(--sidebar-text);}
      [data-testid="stSidebar"] [data-testid="stCaptionContainer"] {color:var(--sidebar-muted);}
      [data-testid="stSidebar"] hr {border-color:var(--sidebar-border);}
      [data-testid="stSidebar"] [data-baseweb="select"] > div,
      [data-testid="stSidebar"] input,
      [data-testid="stSidebar"] textarea {
        min-height:42px;background:var(--sidebar-control) !important;color:var(--sidebar-text);
        border-color:var(--sidebar-control-border);
      }
      [data-testid="stSidebar"] [data-testid="stTextInputRootElement"],
      [data-testid="stSidebar"] [data-testid="stTextAreaRootElement"] {
        background:var(--sidebar-control) !important;
        border:1px solid var(--sidebar-control-border) !important;
      }
      [data-testid="stSidebar"] [data-testid="stTextInputRootElement"] input,
      [data-testid="stSidebar"] [data-testid="stTextAreaRootElement"] textarea {
        background:transparent !important;border:0 !important;color:var(--sidebar-text) !important;
      }
      [data-testid="stSidebar"] [data-baseweb="select"] svg {
        color:var(--sidebar-muted);fill:var(--sidebar-muted);
      }
      [data-testid="stSidebar"] [data-testid="stExpander"] {
        background:var(--sidebar-card);border:1px solid var(--sidebar-border);
        border-radius:11px;color:var(--sidebar-text);box-shadow:0 2px 7px rgba(22,43,60,.035);
      }
      [data-testid="stSidebar"] [data-testid="stExpander"] summary,
      [data-testid="stSidebar"] [data-testid="stExpander"] [data-testid="stMarkdownContainer"],
      [data-testid="stSidebar"] [data-testid="stExpander"] [data-testid="stCaptionContainer"],
      [data-testid="stSidebar"] [data-testid="stExpander"] p {
        color:var(--sidebar-text);
      }
      [data-testid="stSidebar"] [data-testid="stVerticalBlockBorderWrapper"] {
        background:var(--sidebar-card);border-color:var(--sidebar-border);
        box-shadow:0 2px 7px rgba(22,43,60,.035);
      }
      [data-testid="stSidebar"] [data-testid="stMetric"] {
        min-height:74px;padding:10px 12px;background:var(--sidebar-control);
        border:1px solid var(--sidebar-border);border-radius:11px;box-shadow:0 2px 6px rgba(22,43,60,.04);
        transition:transform .15s ease,border-color .15s ease,background-color .15s ease;
      }
      [data-testid="stSidebar"] [data-testid="stMetric"]:hover {
        transform:translateY(-1px);border-color:#8BCBC5;background:#FFFFFF;
      }
      [data-testid="stSidebar"] [data-testid="stMetricLabel"] {color:var(--sidebar-muted);font-size:.78rem;}
      [data-testid="stSidebar"] [data-testid="stMetricValue"] {color:var(--sidebar-text);font-size:1.35rem;}
      .soc-mini-stat {
        display:flex;align-items:center;gap:9px;min-height:74px;box-sizing:border-box;
        padding:10px;background:var(--sidebar-control);
        border:1px solid var(--sidebar-border);border-radius:11px;
        box-shadow:0 2px 6px rgba(22,43,60,.04);
        transition:transform .15s ease,border-color .15s ease,background-color .15s ease;
      }
      .soc-mini-stat:hover {
        transform:translateY(-1px);border-color:#8BCBC5;background:#FFFFFF;
      }
      .soc-mini-stat-icon {
        display:grid;place-items:center;flex:0 0 30px;width:30px;height:30px;
        border-radius:9px;background:var(--sidebar-active);color:var(--sidebar-accent);
      }
      .soc-mini-stat-icon svg {width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.7;}
      .soc-mini-stat-label {display:block;color:var(--sidebar-muted);font-size:.69rem;line-height:1.2;}
      .soc-mini-stat strong {display:block;margin-top:3px;color:var(--sidebar-text);font-size:1.28rem;line-height:1.05;}
      [data-testid="stSidebar"] [data-testid="stAlert"] {
        background:#E7F0F7;border:1px solid var(--sidebar-border);color:var(--sidebar-text);
      }
      [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] {gap:6px;}
      [data-testid="stSidebar"] [data-testid="stRadio"] label[data-baseweb="radio"] {
        min-height:38px;padding:6px 9px;border:1px solid transparent;border-radius:9px;
        background:transparent;color:var(--sidebar-muted);
      }
      [data-testid="stSidebar"] [data-testid="stRadio"] label[data-baseweb="radio"]:has(input:checked) {
        background:var(--sidebar-active);border-color:#A8DCD6;color:#125B56;
      }
      [data-testid="stSidebar"] [data-testid="stRadio"] label {color:var(--sidebar-text);}
      [data-testid="stSidebar"] [data-testid="stButton"] button {
        min-height:40px;background:var(--sidebar-control);color:var(--sidebar-text);
        border-color:var(--sidebar-control-border);
        border-radius:9px;
      }
      [data-testid="stSidebar"] [data-testid="stButton"] button:hover {
        background:#E4F3F3;border-color:#8BCBC5;box-shadow:0 1px 4px rgba(15,118,110,.08);
      }
      [data-testid="stSidebar"] [data-testid="stButton"] button:focus-visible,
      [data-testid="stSidebar"] input:focus-visible,
      [data-testid="stSidebar"] textarea:focus-visible,
      [data-testid="stSidebar"] [data-baseweb="select"] [role="combobox"]:focus-visible {
        outline:2px solid var(--sidebar-focus);outline-offset:2px;
      }
      .soc-brand {display:flex;align-items:center;gap:12px;padding:4px 2px 14px;}
      .soc-brand-mark {
        width:38px;height:38px;display:grid;place-items:center;border-radius:12px;
        color:var(--sidebar-accent);background:var(--sidebar-active);
        box-shadow:0 2px 8px rgba(15,118,110,.08);
      }
      .soc-brand-mark svg {width:23px;height:23px;stroke:currentColor;fill:none;stroke-width:1.7;}
      .soc-brand-title {font-size:1.06rem;line-height:1.1;font-weight:750;color:var(--sidebar-text);}
      .soc-brand-subtitle {margin-top:4px;font-size:.76rem;color:var(--sidebar-muted);}
      .soc-avatar {
        display:grid;place-items:center;width:40px;height:40px;border-radius:50%;
        color:#125B56;background:var(--sidebar-active);border:1px solid #A8DCD6;
        font-size:1rem;font-weight:700;
      }
      .sidebar-section-title {font-size:.94rem;font-weight:700;color:var(--sidebar-text);padding-top:5px;}
      .sidebar-hint {
        display:flex;align-items:flex-start;gap:8px;padding:10px 11px;border-radius:10px;
        background:#E3F2F4;color:#285C63;font-size:.8rem;line-height:1.4;
      }
      .sidebar-hint svg {flex:0 0 18px;width:18px;height:18px;stroke:var(--sidebar-accent);fill:none;stroke-width:1.6;margin-top:1px;}
      .sidebar-status-chip {
        display:inline-flex;align-items:center;padding:5px 9px;border-radius:999px;
        font-size:.75rem;font-weight:650;border:1px solid transparent;
      }
      .status-complete {color:#176B4A;background:#E5F5EC;border-color:#B8E2C8;}
      .status-error {color:#A52B24;background:#FDEBE9;border-color:#F4C3BE;}
      .status-pending {color:#805600;background:#FFF4D8;border-color:#F0D58E;}
      .status-ready {color:#28568B;background:#EAF2FD;border-color:#C5D7F1;}
      .status-active {color:#0F655E;background:#E1F5F2;border-color:#B5DFD9;}
      .status-neutral {color:#4B6074;background:#EDF2F7;border-color:#D4DEE8;}
      [data-testid="stSidebar"] .severity-chip {
        border-radius:8px;font-size:.75rem;padding:4px 8px;
      }
      [data-testid="stSidebar"] .severity-critical {color:#8F1D14;background:#FEE4E2;border-color:#FDA29B;}
      [data-testid="stSidebar"] .severity-high {color:#9A3412;background:#FFEDD5;border-color:#FDBA74;}
      [data-testid="stSidebar"] .severity-medium {color:#805600;background:#FEF3C7;border-color:#FCD34D;}
      [data-testid="stSidebar"] .severity-low {color:#1D4ED8;background:#EFF6FF;border-color:#93C5FD;}
      [data-testid="stSidebar"] .severity-insufficient_evidence,
      [data-testid="stSidebar"] .severity-insufficient {color:#475569;background:#F1F5F9;border-color:#CBD5E1;}
      .sidebar-filter-chips {display:flex;flex-wrap:wrap;gap:5px;margin-top:2px;}
      .sidebar-filter-chip {
        padding:3px 7px;border-radius:999px;background:#DFF2EF;
        border:1px solid #B9DFDA;color:#155B55;font-size:.7rem;
      }
      .st-key-sidebar-footer {
        position:sticky;bottom:0;z-index:20;padding:12px 0 4px;
        background:linear-gradient(180deg,rgba(234,242,248,0),#EAF2F8 22%);
      }
      .st-key-sidebar-footer [data-testid="stCaptionContainer"] {text-align:center;font-size:.72rem;}
      .st-key-sidebar-create-session {padding:12px;border-radius:12px;background:var(--sidebar-card);}
      .st-key-sidebar-profile {padding:2px 0 8px;}
      .st-key-sidebar-current-incident {padding:10px;border-radius:12px;background:var(--sidebar-card);}
      .sidebar-detail-value {
        overflow-wrap:anywhere;padding:7px 9px;border-radius:8px;
        background:#EAF2F8;color:var(--sidebar-text);font-size:.76rem;
        font-family:ui-monospace,"DejaVu Sans Mono",monospace;
      }
      h1,h2,h3,h4 {color:var(--ink);letter-spacing:-.018em;}
      h1 {font-weight:700;line-height:1.18;}
      h2,h3 {font-weight:660;line-height:1.25;}
      p,[data-testid="stMarkdownContainer"] {line-height:1.5;}
      label,[data-testid="stWidgetLabel"] {color:var(--ink);font-weight:560;}
      [data-testid="stCaptionContainer"] {color:var(--muted);font-size:.86rem;line-height:1.45;}
      [data-testid="stTabs"] [role="tablist"] {
        gap:8px;border-bottom:1px solid var(--line);overflow-x:auto;flex-wrap:nowrap;
      }
      [data-testid="stTabs"] [role="tab"] {
        padding:11px 12px;font-weight:600;color:var(--muted);white-space:nowrap;
      }
      [data-testid="stTabs"] [aria-selected="true"] {
        color:var(--teal);border-bottom-color:var(--teal);
      }
      [data-testid="stMetric"] {
        min-height:82px;background:var(--card);border:1px solid var(--line);
        border-radius:8px;padding:12px 14px;box-shadow:none;
      }
      [data-testid="stMetricLabel"] {color:var(--muted);font-size:.84rem;}
      [data-testid="stMetricValue"] {color:var(--ink);font-weight:700;}
      .severity-metric {
        min-height:82px;box-sizing:border-box;background:var(--card);
        border:1px solid var(--line);border-radius:8px;padding:11px 14px;
      }
      .severity-metric-label {display:block;color:var(--muted);font-size:.84rem;margin-bottom:8px;}
      .severity-metric-note {margin-top:5px;color:var(--muted);font-size:.78rem;}
      [data-testid="stExpander"] {border-color:var(--line);border-radius:8px;background:var(--card);}
      [data-testid="stDataFrame"] {border:1px solid var(--line);border-radius:7px;overflow:hidden;}
      [data-testid="stVerticalBlockBorderWrapper"] {
        border-radius:8px;background:var(--card);border-color:var(--line);box-shadow:none;
      }
      [data-testid="stAlert"] {border-radius:8px;}
      [data-testid="stButton"] button,.stDownloadButton>button,
      [data-testid="stFormSubmitButton"] button {
        min-height:40px;border-radius:6px;font-weight:600;
        transition:background-color .12s ease,border-color .12s ease,box-shadow .12s ease;
      }
      [data-testid="stButton"] button[kind="primary"],
      [data-testid="stFormSubmitButton"] button[kind="primary"] {
        background:var(--teal);border-color:var(--teal);color:#FFFFFF;
      }
      [data-testid="stButton"] button[kind="primary"]:hover,
      [data-testid="stFormSubmitButton"] button[kind="primary"]:hover {
        background:var(--teal-hover);border-color:var(--teal-hover);
      }
      [data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"],
      [data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"] * {
        color:#FFFFFF !important;
      }
      [data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"] {
        background:#0F766E !important;border-color:#0F766E !important;
      }
      [data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"]:hover {
        background:#115E59 !important;border-color:#115E59 !important;
      }
      [data-testid="stButton"] button:focus-visible,
      [data-testid="stFormSubmitButton"] button:focus-visible,
      .stDownloadButton>button:focus-visible,
      input:focus-visible,textarea:focus-visible {
        outline:3px solid var(--teal-bright);outline-offset:2px;
      }
      [data-testid="stTextInputRootElement"],
      [data-testid="stTextAreaRootElement"] {border-radius:6px;}
      [data-testid="stCodeBlock"] {border:1px solid var(--line);border-radius:7px;}
      [data-testid="stCodeBlock"] code {font-family:ui-monospace,"DejaVu Sans Mono",monospace;}
      .brand-mark {font-size:.78rem;font-weight:700;letter-spacing:.035em;color:var(--teal);}
      .page-lead {color:var(--muted);font-size:.98rem;margin-top:-.25rem;}
      .mode-chip {
        display:inline-block;padding:5px 9px;border:1px solid #B8DAD6;
        border-radius:999px;background:#E8F5F3;color:#075B55;
        font-size:.8rem;font-weight:650;
      }
      .mode-manual {border-color:#C9D5E2;background:#EDF2F7;color:#334155;}
      .severity-chip {display:inline-block;padding:5px 10px;border-radius:6px;border:1px solid;font-size:.85rem;font-weight:700;}
      .severity-critical {color:#8F1D14;background:#FEE4E2;border-color:#FDA29B;}
      .severity-high {color:#9A3412;background:#FFEDD5;border-color:#FDBA74;}
      .severity-medium {color:#92400E;background:#FEF3C7;border-color:#FCD34D;}
      .severity-low {color:#1D4ED8;background:#EFF6FF;border-color:#93C5FD;}
      .severity-insufficient_evidence,.severity-insufficient {color:#475569;background:#F1F5F9;border-color:#CBD5E1;}
      .workflow {display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:15px 0 20px;}
      .workflow span {padding:9px 11px;background:var(--subtle);border:1px solid var(--line);border-radius:7px;color:var(--muted);font-size:.86rem;}
      .workflow .active {background:#E6F4F2;border-color:#9DCFC8;color:#075B55;font-weight:650;}
      @media (min-width:1600px) {.block-container {padding-inline:1.75rem;}}
      @media (max-width:900px) {
        .block-container {padding:1rem 1rem 2rem;}
        .workflow {grid-template-columns:repeat(2,minmax(0,1fr));}
      }
      @media (max-width:620px) {
        .block-container {padding:.8rem .7rem 1.5rem;}
        [data-testid="stHorizontalBlock"] {flex-wrap:wrap;gap:.55rem;}
        [data-testid="stHorizontalBlock"] > [data-testid="column"] {
          flex:1 1 100% !important;min-width:100% !important;
        }
        [data-testid="stTabs"] [role="tablist"] {gap:2px;}
        [data-testid="stTabs"] [role="tab"] {padding:9px 8px;font-size:.82rem;}
        .workflow {gap:6px;}
        .workflow span {padding:8px;font-size:.82rem;}
      }
    </style>''', unsafe_allow_html=True)
    st.sidebar.markdown('''
      <div class="soc-brand">
        <span class="soc-brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24"><path d="M12 2.8 20 6v5.3c0 4.5-3 8.1-8 10-5-1.9-8-5.5-8-10V6z"/>
          <path d="m8.2 12.1 2.4 2.4 5.3-5.4"/></svg>
        </span>
        <span><span class="soc-brand-title">LLM-SOC</span>
          <span class="soc-brand-subtitle">Investigation Workspace</span></span>
      </div>
    ''', unsafe_allow_html=True)
    with st.sidebar.container(key='sidebar-profile'):
        profile_icon, profile_input = st.columns([.55, 3.45], vertical_alignment='center')
        analyst_value = str(st.session_state.get('analyst_name', '')).strip()
        initial = next((char.upper() for char in analyst_value if char.isalnum()), 'A')
        profile_icon.markdown(
            f'<div class="soc-avatar">{html_escape(initial)}</div>', unsafe_allow_html=True)
        analyst = profile_input.text_input(
            'Analyst', key='analyst_name',
            help='Tên Analyst này được lưu cùng quyết định và báo cáo cuối.')
    runs = _run_options()
    next_run = st.session_state.pop('next_run', None)
    if next_run in runs:
        st.session_state['selected_run'] = next_run
    elif st.session_state.get('selected_run') not in runs:
        st.session_state.pop('selected_run', None)
    if not runs:
        _setup()
        _sidebar_footer()
        st.markdown('<div class="brand-mark">LLM-SOC · Điều tra SOC</div>', unsafe_allow_html=True)
        st.title('Không gian điều tra sự cố')
        st.markdown('<div class="page-lead">Chuẩn bị chứng cứ, phân tích theo từng incident và để Analyst quyết định kết luận.</div>', unsafe_allow_html=True)
        st.markdown('<div class="workflow"><span class="active">1 · Chuẩn bị context</span><span>2 · Phân tích LLM</span><span>3 · Analyst rà soát</span><span>4 · Xuất báo cáo</span></div>', unsafe_allow_html=True)
        st.info('Chưa có phiên điều tra. Mở mục “Tạo phiên điều tra” ở thanh bên. Chuẩn bị baseline chỉ tạo context và không gọi model.')
        return
    selected = st.sidebar.selectbox('Phiên điều tra', list(runs), format_func=lambda p: p.rsplit('/', 1)[-1], key='selected_run')
    manifest = runs[selected]
    entries = manifest['incidents']
    status_counts = {}
    for item in entries.values():
        status_counts[item.get('status', 'pending')] = status_counts.get(item.get('status', 'pending'), 0) + 1
    workflow_key = f'workflow-mode-{selected}'
    workflow_for_queue = st.session_state.get(workflow_key, 'LLM + Analyst')
    severity_by_incident = _queue_severity_values(selected, manifest, workflow_for_queue)
    not_finalized = sum(item.get('status', 'pending') != 'analyst_finalized'
                        for item in entries.values())

    st.sidebar.markdown('<div class="sidebar-section-title">Tổng quan incident</div>', unsafe_allow_html=True)
    total_metric, open_metric = st.sidebar.columns(2)
    total_metric.markdown(
        '<div class="soc-mini-stat" role="group" aria-label="Tổng incident: '
        + str(len(entries)) + '"><span class="soc-mini-stat-icon" aria-hidden="true">'
        '<svg viewBox="0 0 24 24"><path d="M8 5h11M8 12h11M8 19h11M4 5h.01M4 12h.01M4 19h.01"/></svg>'
        '</span><span><span class="soc-mini-stat-label">Tổng incident</span><strong>'
        + str(len(entries)) + '</strong></span></div>', unsafe_allow_html=True)
    open_metric.markdown(
        '<div class="soc-mini-stat" role="group" aria-label="Chưa hoàn tất: '
        + str(not_finalized) + '"><span class="soc-mini-stat-icon" aria-hidden="true">'
        '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3 2"/></svg>'
        '</span><span><span class="soc-mini-stat-label">Chưa hoàn tất</span><strong>'
        + str(not_finalized) + '</strong></span></div>', unsafe_allow_html=True)
    st.sidebar.caption(' · '.join(f'{STATUS.get(key, key)}: {count}'
                                  for key, count in status_counts.items()))

    filter_heading, reset_column = st.sidebar.columns([2.4, 1], vertical_alignment='center')
    filter_heading.markdown('<div class="sidebar-section-title">Bộ lọc sự cố</div>', unsafe_allow_html=True)
    reset_column.button(
        'Đặt lại', icon=':material/filter_alt_off:',
        key=f'queue-reset-{selected}', help='Xóa toàn bộ bộ lọc hàng đợi.',
        on_click=_reset_queue_filters, args=(selected,))
    scenario_blind = manifest.get('scenario_blind') is True
    if scenario_blind:
        scenario = 'Tất cả'
        st.sidebar.caption('Các ca được hiển thị ẩn nhãn kịch bản.')
    else:
        scenario = st.sidebar.radio(
            'Kịch bản', ['Tất cả', 'SSH', 'HTTP'], horizontal=True,
            key=f'queue-scenario-{selected}')
    severity_filter = st.sidebar.selectbox(
        'Severity', list(QUEUE_SEVERITY_FILTERS), key=f'queue-severity-{selected}')
    status_filter = st.sidebar.selectbox(
        'Trạng thái', list(QUEUE_STATUS_FILTERS), key=f'queue-status-{selected}')
    finding_filter = st.sidebar.selectbox(
        'Tình trạng finding', ['Tất cả', 'Có finding chờ xử lý'],
        key=f'queue-findings-{selected}')
    search_column, clear_column = st.sidebar.columns([4, .7], vertical_alignment='bottom')
    queue_query = search_column.text_input(
        'Tìm incident', key=f'queue-search-{selected}',
        placeholder='Tên, mã hoặc trạng thái', icon=':material/search:')
    clear_column.button(
        'Xóa', icon=':material/close:', key=f'queue-search-clear-{selected}',
        help='Xóa nội dung tìm kiếm.', on_click=_clear_queue_search, args=(selected,))
    sort_by = st.sidebar.selectbox('Sắp xếp', ['Ưu tiên xử lý', 'Tên incident'],
                                   key=f'queue-sort-{selected}')
    active_filters = []
    if scenario != 'Tất cả':
        active_filters.append(scenario)
    if severity_filter != 'Tất cả':
        active_filters.append(severity_filter)
    if status_filter != 'Tất cả':
        active_filters.append(status_filter)
    if finding_filter != 'Tất cả':
        active_filters.append('Có finding chờ xử lý')
    if queue_query.strip():
        active_filters.append('Tìm: ' + queue_query.strip())
    if active_filters:
        chips = ''.join(
            '<span class="sidebar-filter-chip">' + html_escape(item) + '</span>'
            for item in active_filters)
        st.sidebar.markdown('<div class="sidebar-filter-chips">' + chips + '</div>',
                            unsafe_allow_html=True)
    pending_findings, unknown_finding_state = ([], [])
    if finding_filter == 'Có finding chờ xử lý':
        pending_findings, unknown_finding_state = _pending_finding_state(selected, manifest)
        if unknown_finding_state:
            st.sidebar.caption(f'{len(unknown_finding_state)} incident chưa đọc được trạng thái finding; vẫn được giữ trong kết quả lọc.')
    queue = _queue_incidents(entries, scenario=scenario, status_filter=status_filter,
                             finding_filter=finding_filter,
                             pending_finding_ids=pending_findings,
                             unknown_finding_state=unknown_finding_state,
                             severity_filter=severity_filter,
                             severity_by_incident=severity_by_incident,
                             query=queue_query, sort_by=sort_by,
                             scenario_blind=scenario_blind)
    options = [incident_id for incident_id, _ in queue]
    _setup()
    if not options:
        st.sidebar.info('Không có incident khớp bộ lọc.')
        _sidebar_footer()
        st.info('Không có incident phù hợp. Hãy đổi bộ lọc hoặc tìm theo tên/mã incident.')
        return
    selection_key = f'active-incident-{selected}'
    if st.session_state.get(selection_key) not in options:
        st.session_state[selection_key] = options[0]
    with st.sidebar.container(border=True, key='sidebar-current-incident'):
        st.markdown('<div class="sidebar-section-title">Incident đang xem</div>', unsafe_allow_html=True)
        iid = st.selectbox(
            'Incident', options,
            format_func=lambda key: _sidebar_incident_name(entries[key], key),
            key=selection_key, label_visibility='collapsed')
        selected_entry = entries[iid]
        selected_status = selected_entry.get('status', 'pending')
        st.markdown(_sidebar_status_chip(selected_status), unsafe_allow_html=True)
        selected_severity = severity_by_incident.get(iid)
        if selected_severity:
            st.markdown(_severity_chip(selected_severity), unsafe_allow_html=True)
        else:
            st.caption('Chưa có severity trong quy trình đang chọn.')
        last_analysis = _format_sidebar_timestamp(
            selected_entry.get('analysis_finished_at') or selected_entry.get('analysis_started_at'))
        if last_analysis:
            st.caption('Phân tích lúc: ' + last_analysis)
        with st.expander('Thông tin đầy đủ', expanded=False):
            st.caption('Mã incident')
            st.markdown(
                '<div class="sidebar-detail-value">' + html_escape(str(iid)) + '</div>',
                unsafe_allow_html=True)
            folder_name = str(selected_entry.get('folder', iid))
            if folder_name != str(iid):
                st.caption('Thư mục nguồn')
                st.markdown(
                    '<div class="sidebar-detail-value">' + html_escape(folder_name) + '</div>',
                    unsafe_allow_html=True)

    st.sidebar.markdown('<div class="sidebar-section-title">Nguồn phân tích</div>', unsafe_allow_html=True)
    workflow_mode = st.sidebar.radio(
        'Nguồn phân tích', ['LLM + Analyst', 'Manual'], horizontal=True,
        key=workflow_key, label_visibility='collapsed',
        help='Manual dùng context và source evidence, không đọc output LLM hoặc gọi API.')
    st.sidebar.divider()
    _sidebar_footer()
    try:
        folder, manifest, context = load_run(selected, iid)
        root = incident_directory(folder, manifest, iid)
        if manifest.get('implementation_version') != CURRENT_IMPLEMENTATION_VERSION:
            st.info('Phiên lịch sử chỉ đọc. Tạo phiên mới để dùng hệ thống hiện tại.')
            st.title(root.name.replace('-', ' ').title())
            report = root / 'report.md'
            if report.exists():
                st.markdown(report.read_text(), unsafe_allow_html=False)
                st.download_button('Tải báo cáo lịch sử', report.read_bytes(), file_name=root.name + '.md')
            return
    except (ValueError, OSError, KeyError) as error:
        _error(error)
        return
    if workflow_mode == 'Manual':
        _manual_workspace(folder, iid, root, context, analyst)
        return
    analysis_dir = grounded_llm_dir(root)
    snapshot_problem = None
    if not (root / 'final').exists():
        try:
            assert_snapshot(manifest)
        except (ValueError, OSError, KeyError) as error:
            snapshot_problem = str(error)
    try:
        timing = llm_timing_status(folder, iid)
        if (timing and timing['status'] == 'in_progress' and timing.get('paused_at')
                and (analysis_dir.exists() or snapshot_problem is None)):
            set_llm_timing_paused(
                folder, iid, paused=False,
                analyst=analyst.strip() or timing.get('analyst', ''),
                reason='Tự tiếp tục phép đo nền khi mở quy trình LLM',
                expected_revision=timing['revision'])
            timing = llm_timing_status(folder, iid)
        review = review_status(folder, iid) if (grounded_llm_dir(root) / 'llm.json').is_file() else None
        if (review and review['state']['status'] == 'finalized' and timing
                and timing['status'] == 'in_progress'):
            final_record = read_json(root / 'final/report.json')
            finalize_llm_timing(
                folder, iid, analyst=final_record['finalized_by'],
                reason=final_record['reason'], finalized_at=final_record['finalized_at'],
                expected_revision=timing['revision'])
            timing = llm_timing_status(folder, iid)
        result = read_json(grounded_llm_dir(root) / 'llm.json')['result'] if review else None
    except (ValueError, OSError, KeyError) as error:
        _error(error)
        return
    _show_notice()
    api_key_available, api_key_problem = api_key_status()
    st.markdown('<div class="brand-mark">LLM-SOC · Không gian điều tra</div>', unsafe_allow_html=True)
    scenario_label = (
        'Điều tra sự cố' if context['incident_metadata'].get('scenario') is None else
        'HTTP · Điều tra truyền dữ liệu' if root.name.startswith('http') else
        'SSH · Điều tra xác thực'
    )
    title, status_col = st.columns([4, 1])
    title.title(scenario_label)
    title.caption(root.name)
    title.markdown('<span class="mode-chip">Quy trình LLM + Analyst</span>', unsafe_allow_html=True)
    meta = context['incident_metadata']
    title.caption(f"Phiên {folder.name} · Analyst: {analyst.strip() or 'Chưa nhập'} · {meta['start_time']} → {meta['end_time']} UTC")
    effective_status = review['state']['status'] if review else manifest['incidents'][iid].get('status', 'context_ready')
    status_col.markdown('**Trạng thái**')
    status_col.write(STATUS.get(effective_status, effective_status))
    phase = 1 if not review else (3 if review['state']['status'] == 'finalized' else 2)
    st.markdown('<div class="workflow">' + ''.join(
        f'<span class="{"active" if index == phase else ""}">{label}</span>'
        for index, label in enumerate(['1 · Context sẵn sàng', '2 · Phân tích bằng LLM', '3 · Analyst rà soát', '4 · Báo cáo đã khóa'])
    ) + '</div>', unsafe_allow_html=True)
    columns = st.columns(4)
    columns[0].metric('Sự kiện nguồn', len(context['source_events']))
    columns[1].metric('Mốc dòng thời gian', len(context['timeline']))
    columns[2].metric('Nhận định', len(review['state']['findings']) if review else 'Chưa có')
    with columns[3]:
        severity_level = result['severity']['level'] if result else 'insufficient_evidence'
        severity_note = '' if result else '<div class="severity-metric-note">Chưa có đề xuất</div>'
        st.markdown(
            '<div class="severity-metric"><span class="severity-metric-label">Severity đề xuất</span>'
            + _severity_chip(severity_level) + severity_note + '</div>',
            unsafe_allow_html=True,
        )
    llm_tabs_key = f'{folder.name}-{iid}-llm-tabs'
    selected_view = _llm_workspace_navigation(llm_tabs_key)
    if selected_view == LLM_WORKSPACE_VIEWS[0]:
        st.subheader('Tóm tắt incident')
        error_file = analysis_dir / 'error.json'
        attempts_path = analysis_dir / 'attempts.json'
        attempts = read_json(attempts_path) if attempts_path.is_file() else []
        active_attempt = any(item.get('status') == 'started'
                             and not item.get('finished_at_utc') for item in attempts)
        if result:
            st.text(result['summary']['text'])
            st.caption('Đây là đề xuất của LLM. Analyst cần kiểm tra chứng cứ và quyết định trước khi khóa báo cáo.')
            for item in result['recommendations'][:2]:
                st.text('Bước đề xuất: ' + item['action'])
        elif error_file.is_file():
            if attempts:
                st.error('Request đã bắt đầu gửi tới OpenAI nhưng lượt phân tích không hoàn tất. Không gửi lại tự động.')
            else:
                st.error('Phân tích dừng trước khi ghi nhận request tới OpenAI. Kiểm tra lỗi bên dưới.')
        elif analysis_dir.exists():
            if active_attempt:
                st.info('Request đã bắt đầu gửi tới OpenAI nhưng chưa có trạng thái hoàn tất được lưu. Nút gửi lại đã khóa để tránh request trùng.')
            elif (analysis_dir / 'api_response.json').is_file():
                st.success('Đã nhận phản hồi từ OpenAI; output điều tra chưa hoàn tất hoặc chưa đọc được. Nút gửi lại vẫn khóa để bảo toàn lượt này.')
            elif attempts:
                st.warning('Request đã kết thúc nhưng chưa có output điều tra đọc được. Không gửi lại tự động; kiểm tra lỗi bên dưới.')
            else:
                st.warning('Lượt phân tích đã được khóa nhưng chưa có bản ghi request. Kiểm tra trạng thái; hệ thống không tự gửi lại.')
        else:
            st.info('Context và chứng cứ đã sẵn sàng. Chưa gọi model cho incident này.')
        retry_error = analysis_dir / 'last_error.json'
        current_error = retry_error if retry_error.is_file() else error_file
        if result and current_error.is_file():
            st.warning('Request mới chưa hoàn tất. Kết quả LLM thành công gần nhất vẫn được giữ nguyên.')
            with st.expander('Chi tiết request gần nhất'):
                st.json(read_json(current_error))
        elif not result and error_file.is_file():
            st.error('Request chưa tạo được kết quả mới. Bạn có thể gửi lại khi đã xử lý nguyên nhân.')
            with st.expander('Chi tiết lỗi'):
                st.json(read_json(error_file))
        elif result:
            st.success('Đã có đề xuất LLM. Analyst có thể rà soát, chỉnh finding hoặc yêu cầu phân tích lại.')

        locked = bool(review and review['state']['status'] == 'finalized') or (root / 'final').exists()
        request_active = analysis_request_active(root)
        if not locked:
            if snapshot_problem:
                st.error('Phiên này không khớp mã/cấu hình hiện tại. Không thể gửi request trong phiên này; kết quả đã lưu được giữ nguyên. Hãy tạo phiên mới để phân tích bằng mã hiện hành.')
                st.caption(snapshot_problem)
            else:
                st.subheader('Phân tích bằng LLM')
                if result:
                    st.caption('Một request mới sẽ thay đề xuất LLM đang hoạt động và đưa các finding/phần báo cáo về trạng thái cần Analyst rà soát lại. Báo cáo đã khóa không bị thay đổi.')
                else:
                    st.caption('Một request cho incident đang chọn. Kết luận cuối thuộc Analyst.')
                st.caption('Mỗi lần bấm gửi đúng một request · tối đa 25.000 output tokens · timeout 120 giây · không tự gửi lại khi lỗi.')
                allow_label = ('Tôi xác nhận thay thế đề xuất LLM hiện hành bằng kết quả mới.'
                               if result else 'Tôi đồng ý gửi một request API có thể phát sinh phí cho incident này.')
                consent_key = f'{folder.name}-{iid}-live-consent-{manifest.get("updated_at", "initial")}'
                allow = st.checkbox(allow_label, key=consent_key)
                submit = st.button(
                    'Phân tích lại incident bằng LLM' if result else 'Phân tích incident bằng LLM',
                    type='primary', disabled=(not allow or not api_key_available
                                              or not analyst.strip() or request_active),
                    use_container_width=True, key=f'{folder.name}-{iid}-live-request-submit')
                if request_active:
                    st.info('Đang có request phân tích cho incident này. Nút gửi được khóa để tránh gửi trùng.')
                if submit:
                    try:
                        if not allow:
                            raise ValueError('Cần xác nhận trước khi gửi request API.')
                        with st.spinner(' ', show_time=False):
                            _analyze_with_timing(folder, iid, analyst)
                        st.rerun()
                    except (InvestigationLLMError, ValueError, OSError, KeyError) as error:
                        _error(error)
                if api_key_problem:
                    st.warning(api_key_problem)
                elif not api_key_available:
                    st.warning('Chưa lưu API key. Chạy một lần: `.venv/bin/python scripts/configure_api_key.py`')

        st.subheader('Phạm vi và thực thể')
        st.caption(f"{meta['start_time']} → {meta['end_time']} (UTC)")
        st.dataframe([{'Thực thể': key, 'Giá trị': str(value)} for key, value in meta['entities'].items() if value not in (None, [])],
                     hide_index=True, width='stretch')
        with st.expander('Giới hạn dữ liệu và knowledge hướng dẫn'):
            for line in meta['limitations']:
                st.text(line)
            for doc in context['knowledge_context']['knowledge_documents']:
                st.text(doc['document_id'] + ' — ' + doc['title'])
            st.caption('Knowledge là hướng dẫn, không phải bằng chứng incident.')
    elif selected_view == LLM_WORKSPACE_VIEWS[1]:
        _return_to_overview(llm_tabs_key, f'{folder.name}-{iid}-llm-return-timeline')
        _timeline(context, f'{folder.name}-{iid}-llm-timeline', llm_tabs_key,
                  f'{folder.name}-{iid}-all-evidence')
    elif selected_view == LLM_WORKSPACE_VIEWS[2]:
        _return_to_overview(llm_tabs_key, f'{folder.name}-{iid}-llm-return-evidence')
        _events(context, key=f'{folder.name}-{iid}-all-evidence')
    elif selected_view == LLM_WORKSPACE_VIEWS[3]:
        _return_to_overview(llm_tabs_key, f'{folder.name}-{iid}-llm-return-review')
        if review:
            if not analyst.strip():
                st.info('Nhập tên Analyst ở thanh bên để ghi quyết định.')
            if review['validation']['issues']:
                st.warning('Có lỗi evidence/liên kết cần xử lý trước khi khóa báo cáo.')
                st.dataframe(_validator_issue_rows(review), hide_index=True, width='stretch')
            review_warnings = review['validation'].get('review_warnings', [])
            if review_warnings:
                st.warning('Có sự kiện cần Analyst cân nhắc về tính đầy đủ; đây không phải lỗi cấu trúc hay kết luận ngữ nghĩa.')
                st.dataframe(_validator_warning_rows(review), hide_index=True, width='stretch')
            _findings(folder, iid, context, review, analyst)
            st.subheader('Duyệt các phần báo cáo')
            _sections(folder, iid, context, review, analyst)
        else:
            st.info('Chưa có kết quả LLM cho incident này. Sau khi phân tích, các nhận định sẽ xuất hiện tại đây để Analyst rà soát.')
    elif selected_view == LLM_WORKSPACE_VIEWS[4]:
        _return_to_overview(llm_tabs_key, f'{folder.name}-{iid}-llm-return-report')
        _reports(folder, iid, root, context, review, analyst)
