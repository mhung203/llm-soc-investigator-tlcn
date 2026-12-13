# Điều tra INC-EX-4a1f771b53fb3928

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-05T15:47:52.263263+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:02:35.205188+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-002:alerts.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-002:archives.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-003:alerts.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-003:archives.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-004:alerts.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-004:archives.json:1, EX-005:suricata_eve.json:3
- content_match: EX-005:alerts.json:1, EX-005:suricata_eve.json:3
- content_match: EX-005:archives.json:1, EX-005:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EX-002:alerts.json:1, EX-002:archives.json:1
- 2026-10-09T22:01:59.092000+00:00 — file_created — EX-003:alerts.json:1, EX-003:archives.json:1
- 2026-10-09T22:02:17.029000+00:00 — file_created — EX-004:alerts.json:1, EX-004:archives.json:1
- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:35.205018+00:00 — http_file_transfer — EX-005:suricata_eve.json:1
- 2026-10-09T22:02:35.205188+00:00 — http_file_transfer — EX-005:suricata_eve.json:4
- 2026-10-09T22:02:35.205188+00:00 — http_post — EX-005:suricata_eve.json:3
- 2026-10-09T22:02:35.205188+00:00 — http_post_context_alert — EX-005:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Wazuh ghi nhận các sự kiện tạo file EX-002, EX-003, EX-004 và EX-005. Suricata ghi nhận HTTP POST trên flow_id 1184517158803135. Context cho biết hash của POST body khớp với file EX-005, nhưng không khớp với các file EX-002, EX-003 và EX-004. Hash khớp không chứng minh tiến trình đã đọc file, việc truyền được cho phép hay dữ liệu được lưu bền ở đích; chưa đủ căn cứ xác nhận exfiltration độc hại.

### F001

Hai source events EX-005:suricata_eve.json:1 và :3 cùng có flow_id 1184517158803135, xác nhận chúng thuộc cùng flow.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-005:suricata_eve.json:1 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:3 / flow_id: 1184517158803135

### F002

Context ghi nhận hash của file EX-005 trong FIM khớp hash của POST body. Đây là content match, không tự chứng minh tiến trình đã đọc file hoặc việc truyền được cho phép.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-005:alerts.json:1 / security_event_type: file_created
- EX-005:suricata_eve.json:3 / security_event_type: http_post

### F003

Context ghi nhận các file EX-002, EX-003 và EX-004 trong cùng khoảng host/thời gian, nhưng hash của chúng không khớp POST body; không quy các file này cho giao dịch POST. Dù EX-005 có content match, dữ liệu vẫn chưa xác minh quan hệ nhân quả, quyền truyền, độ nhạy cảm hoặc lưu bền ở đích. Suricata cũng ghi nhận alert ET INFO Python BaseHTTP ServerBanner, không đặc hiệu cho exfiltration.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-002:alerts.json:1 / security_event_type: file_created
- EX-003:alerts.json:1 / security_event_type: file_created
- EX-004:alerts.json:1 / security_event_type: file_created
- EX-005:alerts.json:1 / security_event_type: file_created
- EX-005:suricata_eve.json:3 / security_event_type: http_post
- EX-005:suricata_eve.json:2 / signature: ET INFO Python BaseHTTP ServerBanner
- Cần bổ sung: Process/file-read telemetry liên kết cụ thể file nguồn với giao dịch POST.
- Cần bổ sung: Log server/ứng dụng xác nhận dữ liệu được nhận và lưu bền ở đích.
- Cần bổ sung: Bằng chứng xác định nội dung và độ nhạy cảm của dữ liệu.
- Cần bổ sung: Chính sách/ngữ cảnh nghiệp vụ xác định việc truyền có được phép hay không.
- Cần bổ sung: Bằng chứng xác nhận kênh truyền là non-C2 nếu muốn xác nhận T1048.003.

## Severity đề xuất

insufficient_evidence

Hash của POST body khớp với file EX-005 trong context, nhưng các chứng cứ hiện có chưa xác minh quan hệ nhân quả, quyền truyền, độ nhạy cảm của dữ liệu hoặc việc lưu bền ở đích.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- FIM được liên kết theo host/thời gian; chưa xác minh tiến trình đọc file gây ra POST.
- Hash match với EX-005 không chứng minh file-read causality hoặc việc truyền được cho phép.
- Các file EX-002, EX-003 và EX-004 là các ứng viên gần thời gian nhưng hash không khớp POST body.
- HTTP POST và status 200 không tự chứng minh dữ liệu đã được lưu bền ở đích.
- Alert ET INFO Python BaseHTTP ServerBanner không phải bằng chứng đặc hiệu cho exfiltration.
- Đồng bộ clock và độ trễ cảm biến chưa được xác minh.
- Knowledge Base là hướng dẫn điều tra, không phải bằng chứng incident.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
