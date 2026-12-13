"""Usage: .venv/bin/python -B -m soc --help."""

import argparse
import sys

from investigation.runtime.core.context_builder import load_incidents
from investigation.runtime.core.errors import InvestigationLLMError
from soc.pipeline import SCENARIOS, prepare, analyze, load_run
from soc.review import review_status, decide, finalize, SECTIONS
from soc.naming import incident_names, incident_directory


def main():
    parser = argparse.ArgumentParser(prog='soc', description='LLM-SOC Investigation — terminal')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('incidents', help='Liệt kê incident trong baseline, không gọi API')
    p = commands.add_parser('prepare', help='Chuẩn bị pipeline/context, không gọi API')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--incident-id', '--incident', help='Tên dễ đọc hoặc ID incident; mặc định đọc tất cả')
    mode.add_argument('--input-dir', help='Xử lý log đầu vào mới, output riêng trong system_runs')
    p.add_argument('--scenario', choices=SCENARIOS)
    p.add_argument('--run-id', help='Tiền tố Event IDs cho log đầu vào mới')
    p.add_argument('--objective')
    p.add_argument('--top-k', type=int, default=2)
    p.add_argument('--execution-id')
    p.add_argument('--retry-of')
    p.add_argument('--attempt-index', type=int)
    p = commands.add_parser('investigate', help='Điều tra một incident trong run đã chuẩn bị')
    p.add_argument('run_dir')
    p.add_argument('--incident-id', '--incident', required=True)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--live', action='store_true', help='Gọi đúng một request OpenAI trả phí, không retry')
    mode.add_argument('--result-file', help='Dùng kết quả LLM thật đã lưu, không gửi API')
    p = commands.add_parser('review', help='Xem hoặc ghi quyết định Analyst; không gọi API')
    p.add_argument('run_dir')
    p.add_argument('--incident-id', '--incident', required=True)
    p.add_argument('--action', choices=('status', 'accept', 'edit', 'reject', 'add'), default='status')
    target = p.add_mutually_exclusive_group()
    target.add_argument('--finding')
    target.add_argument('--section', choices=SECTIONS)
    p.add_argument('--file', help='JSON nội dung mới cho edit/add')
    p.add_argument('--analyst')
    p.add_argument('--reason')
    p.add_argument('--json', action='store_true', help='Xuất toàn bộ state và validation dạng JSON')
    p = commands.add_parser('finalize', help='Khóa và xuất báo cáo sau quyết định Analyst')
    p.add_argument('run_dir')
    p.add_argument('--incident-id', '--incident', required=True)
    p.add_argument('--analyst', required=True)
    p.add_argument('--reason', required=True)
    p = commands.add_parser('show', help='Xem báo cáo hoặc một source event')
    p.add_argument('run_dir')
    p.add_argument('--incident-id', '--incident', required=True)
    p.add_argument('--event-id')
    p.add_argument('--final', action='store_true', help='Đọc báo cáo cuối đã khóa')
    args = parser.parse_args()
    if args.command == 'prepare':
        if (args.input_dir and not (args.scenario and args.run_id)) or (
                not args.input_dir and (args.scenario or args.run_id)):
            parser.error('Log mới cần đủ --input-dir, --scenario, --run-id; baseline không dùng scenario/run-id')
    try:
        if args.command == 'incidents':
            incidents = load_incidents()
            names = incident_names(incidents)
            for item in incidents:
                print(names[item['incident_id']], item['start_time'], 'events:',len(item['evidence_event_ids']))
        elif args.command == 'prepare':
            prepare(incident_id=args.incident_id, input_dir=args.input_dir, scenario=args.scenario, run_id=args.run_id,
                    objective=args.objective, top_k=args.top_k, execution_id=args.execution_id,
                    retry_of=args.retry_of, attempt_index=args.attempt_index)
        elif args.command == 'investigate':
            print('Report:', analyze(args.run_dir, args.incident_id, live=args.live, result_file=args.result_file))
        elif args.command == 'review':
            import json
            if args.action == 'status':
                review = review_status(args.run_dir, args.incident_id)
                if args.json:
                    print(json.dumps(review, ensure_ascii=True, indent=2))
                else:
                    state = review['state']
                    print('Incident:', args.incident_id, '| revision:', state['revision'], '|', state['status'])
                    for key, item in state['findings'].items():
                        print(f"[{item['decision']}] {key}: " + json.dumps(item['value']['statement'], ensure_ascii=False))
                    for key, item in state['sections'].items():
                        print(f"[{item['decision']}] section: {key}")
                    print('Validator issues:', len(review['validation']['issues']))
            else:
                value = None
                if args.file:
                    from soc.pipeline import read_json
                    value = read_json(args.file)
                if (args.action in ('edit', 'add')) != bool(args.file):
                    raise ValueError('Chỉ edit/add dùng --file và phải có tệp JSON')
                print('Review revision:', decide(args.run_dir, args.incident_id, action=args.action,
                      analyst=args.analyst, reason=args.reason, finding_id=args.finding,
                      section=args.section, value=value))
        elif args.command == 'finalize':
            print('Final report:', finalize(args.run_dir, args.incident_id,
                                           analyst=args.analyst, reason=args.reason))
        else:
            folder, manifest, context = load_run(args.run_dir, args.incident_id)
            if args.event_id:
                import json
                event = next((e for e in context['source_events'] if e['event_id'] == args.event_id), None)
                if event is None:
                    raise ValueError('Event không thuộc incident')
                # JSON escaping prevents control sequences in untrusted raw logs.
                print(json.dumps(event, ensure_ascii=True, indent=2, allow_nan=False))
            else:
                report = incident_directory(folder, manifest, args.incident_id) / ('final/report.md' if args.final else 'report.md')
                print(report.read_text(encoding='utf-8'))
        return 0
    except InvestigationLLMError as error:
        print(f'Lỗi API: {error.code}; {error.api_error}', file=sys.stderr)
    except (ValueError, OSError, KeyError) as error:
        print(f'Lỗi: {error}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
