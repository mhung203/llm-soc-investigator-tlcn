# Điều tra INC-EX-f8039324c5f475a1

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-05T17:32:48.842358+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:59.092000+00:00 → 2026-10-09T22:02:53.119920+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-003:alerts.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-003:archives.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-004:alerts.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-004:archives.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-005:alerts.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-005:archives.json:1, EX-006:suricata_eve.json:3
- content_match: EX-006:alerts.json:1, EX-006:suricata_eve.json:3
- content_match: EX-006:archives.json:1, EX-006:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:01:59.092000+00:00 — file_created — EX-003:alerts.json:1, EX-003:archives.json:1
- 2026-10-09T22:02:17.029000+00:00 — file_created — EX-004:alerts.json:1, EX-004:archives.json:1
- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:52.843000+00:00 — file_created — EX-006:alerts.json:1, EX-006:archives.json:1
- 2026-10-09T22:02:53.119340+00:00 — http_file_transfer — EX-006:suricata_eve.json:1
- 2026-10-09T22:02:53.119920+00:00 — http_file_transfer — EX-006:suricata_eve.json:4
- 2026-10-09T22:02:53.119920+00:00 — http_post — EX-006:suricata_eve.json:3
- 2026-10-09T22:02:53.119920+00:00 — http_post_context_alert — EX-006:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Wazuh ghi nhận các file EX-003, EX-004, EX-005 và EX-006 được thêm trên Linux-01. Suricata ghi nhận HTTP POST trên flow_id 851141798510889. Context cho biết hash của POST body khớp với file EX-006, nhưng không khớp các file EX-003, EX-004 và EX-005. Hash khớp không chứng minh tiến trình đã đọc file, việc truyền được cho phép hoặc dữ liệu được lưu bền ở đích; chưa đủ căn cứ xác nhận exfiltration độc hại.

### F001

Hai source events EX-006:suricata_eve.json:1 và :3 cùng có flow_id 851141798510889, xác nhận chúng thuộc cùng flow.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:suricata_eve.json:1 / flow_id: 851141798510889
- EX-006:suricata_eve.json:3 / flow_id: 851141798510889

### F002

Context ghi nhận hash của file EX-006 trong FIM khớp hash của POST body. Đây là content match, không tự chứng minh tiến trình đã đọc file hoặc việc truyền được cho phép.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:alerts.json:1 / security_event_type: file_created
- EX-006:suricata_eve.json:3 / security_event_type: http_post

### F003

Context ghi nhận hash của POST body không khớp các file EX-003, EX-004 và EX-005; không gán các file này cho giao dịch POST. EX-006 là content-match candidate, nhưng dữ liệu chưa xác minh process causality, quyền truyền, độ nhạy cảm hoặc việc lưu bền ở đích. Alert ET INFO Python BaseHTTP ServerBanner không đặc hiệu cho exfiltration.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-003:alerts.json:1 / security_event_type: file_created
- EX-004:alerts.json:1 / security_event_type: file_created
- EX-005:alerts.json:1 / security_event_type: file_created
- EX-006:alerts.json:1 / security_event_type: file_created
- EX-006:suricata_eve.json:2 / signature: ET INFO Python BaseHTTP ServerBanner
- EX-006:suricata_eve.json:3 / security_event_type: http_post
- EX-006:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:53.119920+0700&quot;, &quot;flow_id&quot;: 851141798510889, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 37594, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- Cần bổ sung: Process/file-read telemetry liên kết cụ thể file nguồn với giao dịch POST.
- Cần bổ sung: Log server/ứng dụng xác nhận dữ liệu được nhận và lưu bền ở đích.
- Cần bổ sung: Bằng chứng xác định nội dung và độ nhạy cảm của dữ liệu.
- Cần bổ sung: Chính sách/ngữ cảnh nghiệp vụ xác định việc truyền có được phép hay không.
- Cần bổ sung: Bằng chứng xác nhận kênh truyền là non-C2 nếu muốn xác nhận T1048.003.

## Severity đề xuất

insufficient_evidence

Hash của POST body khớp với file EX-006, nhưng chưa xác minh process/file-read causality, quyền truyền, độ nhạy cảm của dữ liệu hoặc việc lưu bền ở đích. Hash của các file EX-003, EX-004 và EX-005 không khớp POST body.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- FIM được liên kết theo host/thời gian; chưa xác minh tiến trình đọc file gây ra POST.
- Hash match với EX-006 không chứng minh file-read causality hoặc việc truyền được cho phép.
- Hash của EX-003, EX-004 và EX-005 không khớp POST body; không gán các file này cho giao dịch POST.
- HTTP status 200 không tự chứng minh dữ liệu được lưu bền ở đích.
- Alert ET INFO Python BaseHTTP ServerBanner không phải bằng chứng đặc hiệu cho exfiltration.
- Đồng bộ clock và độ trễ cảm biến chưa được xác minh.
- Knowledge Base là hướng dẫn điều tra, không phải bằng chứng incident.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
