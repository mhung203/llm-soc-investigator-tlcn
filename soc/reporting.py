"""Render an investigation without presenting unreviewed findings as final."""

import html


def finding_status_label(llm_status, validator_status, *, analyst_decision=None):
    """Show validator state before the model's proposed evidence label."""
    llm_text = f'LLM đề xuất: {llm_status}'
    validator_status = validator_status or 'unknown'
    if validator_status == 'invalid':
        return f'Validator: invalid — {llm_text}; finding chưa được xác nhận'
    if analyst_decision == 'accepted':
        return f'Analyst đã chấp nhận; validator: {validator_status}; {llm_text}'
    if analyst_decision == 'rejected':
        return f'Analyst đã loại bỏ; validator: {validator_status}; {llm_text}'
    if validator_status == 'requires_review':
        return f'Validator: requires_review — cần Analyst xem xét; {llm_text}'
    if validator_status == 'supported_by_rule':
        return f'Validator: supported_by_rule — Analyst vẫn cần quyết định; {llm_text}'
    return f'Validator: {validator_status}; {llm_text}; chưa được xác nhận'


def render_brief_report(context, result=None, *, validation=None,
                        analyst_decision=None):
    """Compact report; the detailed evidence dossier remains a separate artifact."""
    def clean(value):
        return html.escape(''.join(c for c in str(value) if c in '\n\t' or ord(c) >= 32).replace('\x7f', ''))

    meta = context['incident_metadata']
    status = 'Analyst đã khóa báo cáo' if analyst_decision else 'Đề xuất cần Analyst xem xét'
    lines = ['# SOC Investigation — Brief Report', '', f"Incident: {clean(meta['incident_id'])}",
             f'Trạng thái: {status}', '']
    if 'evidence_relationships' in context:
        relations = context.get('evidence_relationships', [])
        conflicts = sum(r['status'] == 'content_mismatch' for r in relations)
        uncertain = sum(r['status'] in ('temporal_only', 'unverified') for r in relations)
        lines += [f'Quan hệ FIM–HTTP: {conflicts} tham chiếu mâu thuẫn nội dung; '
                  f'{uncertain} tham chiếu chưa đối chiếu được nội dung.',
                  'Khớp hash không tự chứng minh tệp đã được tiến trình gửi hoặc tính trái phép.', '']
    if result is None:
        return '\n'.join(lines + ['Context sẵn sàng; chưa có kết quả LLM.', ''])
    lines += ['## Tóm tắt', '', clean(result['summary']['text']), '',
              f"Severity: {clean(result['severity']['level'])}", '', '## Findings', '']
    checked = {
        item.get('path'): item for item in (validation or {}).get('findings', [])
    }
    for index, finding in enumerate(result['findings']):
        ids = list(dict.fromkeys(e['event_id'] for e in finding['evidence']))
        entry = checked.get(f"/findings/{index}", {})
        status_label = finding_status_label(
            finding['status'], entry.get('status', 'unknown'),
            analyst_decision='accepted' if analyst_decision else None,
        )
        lines += [f"- {clean(finding['finding_id'])} ({clean(status_label)}): {clean(finding['statement'])}",
                  '  Event IDs: ' + (', '.join(clean(eid) for eid in ids) if ids else 'Chưa có citation')]
    warnings = (validation or {}).get('review_warnings', [])
    if warnings:
        lines += ['', '## Gợi ý rà soát của Analyst', '']
        lines += [f"- {clean(w['code'])} — {clean(w['event_id'])}: {clean(w['reason'])}"
                  for w in warnings]
    lines += ['', '## MITRE mapping ứng viên', '']
    lines += [f"- {clean(m['technique_id'])}: {clean(m['status'])}" for m in result['mitre_attack']]
    if not result['mitre_attack']:
        lines.append('Chưa có mapping đủ căn cứ để đề xuất.')
    lines += ['', '## Bước tiếp theo', '']
    lines += ['- ' + clean(r['action']) for r in result['recommendations'][:3]]
    lines += ['', 'Giới hạn: xem hồ sơ bằng chứng đầy đủ; trạng thái supported của LLM '
              'không thay quyết định Analyst hoặc chứng minh sự cố thành công.', '']
    return '\n'.join(lines)


def render_report(context, run=None, validation=None, *, analyst_decision=None):
    def text(value):
        # Source text must not become active HTML or terminal escape sequences.
        value = str(value)
        return html.escape(''.join(c for c in value if c in '\n\t' or ord(c) >= 32).replace('\x7f', ''))

    meta = context['incident_metadata']
    status = '**Trạng thái: chưa có quyết định cuối của SOC Analyst.**'
    if analyst_decision:
        status = (f"**Trạng thái: Analyst đã khóa báo cáo — {text(analyst_decision['finalized_by'])}, "
                  f"{text(analyst_decision['finalized_at'])}.**\n\n"
                  'Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.')
    lines = [f"# Điều tra {text(meta['incident_id'])}", '', status, '']
    if meta.get('scenario'):
        lines.append(f"Kịch bản: {text(meta['scenario'])}")
    lines += [f"Thời gian: {text(meta['start_time'])} → {text(meta['end_time'])}",
              f"Source events: {len(context['source_events'])}", '', '## Timeline', '']
    if 'evidence_relationships' in context:
        lines = lines[:-2]  # introduce the timeline after relationship limitations
        lines += ['## Quan hệ chứng cứ — phạm vi có giới hạn', '']
        for relation in context.get('evidence_relationships', []):
            lines.append('- ' + text(relation['status']) + ': ' + ', '.join(text(x) for x in relation['event_ids']))
        lines += ['', 'Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.',
                  'Nhóm quan sát nhiều kênh: ' + str(len(context.get('observation_groups', []))), '', '## Timeline', '']
    for item in context['timeline']:
        lines.append(f"- {text(item['timestamp'])} — {text(item['security_event_type'])} — "
                     + ', '.join(text(eid) for eid in item['event_ids']))
    lines += ['', '## Giới hạn dữ liệu', '']
    lines += [f'- {text(item)}' for item in meta['limitations']]
    lines += ['', '## Knowledge hướng dẫn', '']
    for doc in context['knowledge_context']['knowledge_documents']:
        lines.append(f"- {text(doc['document_id'])}: {text(doc['title'])}")
    if run is None:
        lines += ['', 'Chưa có kết quả LLM. Context đã sẵn sàng cho điều tra.', '']
        return '\n'.join(lines)
    result = run['result']
    heading = '## Nội dung sau quyết định Analyst' if analyst_decision else '## Đề xuất LLM — cần Analyst xem xét'
    lines += ['', heading, '', text(result['summary']['text']), '']
    checked = {entry['path']: entry for entry in validation['findings']}
    for index, finding in enumerate(result['findings']):
        entry = checked.get(f'/findings/{index}', {})
        status_label = finding_status_label(
            finding['status'], entry.get('status', 'invalid'),
            analyst_decision='accepted' if analyst_decision else None,
        )
        lines += [f"### {text(finding['finding_id'])}", '', text(finding['statement']), '',
                  f"Trạng thái kiểm tra: {text(status_label)}", '']
        for evidence in finding['evidence']:
            lines.append(f"- {text(evidence['event_id'])} / {text(evidence['field'])}: "
                         f"{text(evidence['observed_value'])}")
        for missing in finding['missing_evidence']:
            lines.append(f'- Cần bổ sung: {text(missing)}')
        lines.append('')
    severity = result['severity']
    lines += ['## Severity đề xuất', '', text(severity['level']), '', text(severity['rationale']), '',
              '## MITRE mapping ứng viên', '']
    for mapping in result['mitre_attack']:
        lines += [f"- {text(mapping['technique_id'])} ({text(mapping['status'])}): {text(mapping['rationale'])}"]
    lines += ['', '## Recommendations', '']
    lines += [f"- {text(item['action'])}" for item in result['recommendations']]
    lines += ['', '## Giới hạn của báo cáo', '']
    lines += [f'- {text(item)}' for item in result['limitations']]
    lines += ['', '## Kết quả validator', '', f"Trạng thái: {text(validation['status'])}", '']
    for issue in validation['issues']:
        lines.append(f"- {text(issue['code'])} tại {text(issue['path'])}: {text(issue['reason'])}")
    if validation.get('review_warnings'):
        lines += ['', '### Gợi ý rà soát của Analyst', '']
        for warning in validation['review_warnings']:
            lines.append(f"- {text(warning['code'])} — {text(warning['event_id'])}: "
                         f"{text(warning['reason'])}")
    notice = ('Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. '
              'Các mục invalid/requires_review không phải kết luận đã xác nhận.')
    if analyst_decision:
        notice = ('Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. '
                  'Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.')
    lines += ['', notice, '']
    return '\n'.join(lines)
