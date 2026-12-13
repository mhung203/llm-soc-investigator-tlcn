# Điều tra INC-EX-4a1f771b53fb3928

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T20:36:15.580257+00:00.**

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

Suricata ghi nhận POST /upload với body hoàn chỉnh 89 byte và phản hồi HTTP 200 trên flow 1184517158803135. Một sự kiện FIM riêng ghi nhận tạo EX-005.txt; SHA-256 của file khớp body POST. Đây là dấu hiệu hoạt động truyền dữ liệu đáng ngờ, nhưng chưa xác nhận file được đọc từ host, transfer được ủy quyền hoặc dữ liệu được lưu bền ở phía nhận; exfiltration thành công chưa được xác nhận.

### F001

Event EX-005:suricata_eve.json:3 ghi nhận một HTTP POST tới /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-005:suricata_eve.json:3 / security_event_type: http_post
- EX-005:suricata_eve.json:3 / http_url: /upload

### F002

Quan sát thấy sự kiện file_created cho &#x27;/home/kali/exfil-lab/EX-005.txt&#x27; trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-005:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-005.txt&#x27; added
Mode: realtime

- EX-005:alerts.json:1 / host: Linux-01
- EX-005:alerts.json:1 / security_event_type: file_created

### F003

Các Suricata records EX-005:suricata_eve.json:2, :3 và :4 cùng flow_id 1184517158803135 và URL /upload. FIM event EX-005:alerts.json:1 ghi nhận tạo EX-005.txt. Dữ liệu chưa xác minh ủy quyền hoặc lưu bền ở đích, nên hoạt động này chưa thể được xác nhận là exfiltration thành công.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-005:suricata_eve.json:2 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:3 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:4 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:3 / http_url: /upload
- EX-005:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-005.txt&#x27; added
Mode: realtime

- Cần bổ sung: Bản ghi phía đích hoặc ứng dụng xác nhận file đã được lưu/nhận thành công.
- Cần bổ sung: Bằng chứng về ủy quyền hoặc mục đích hợp lệ của lần upload.
- Cần bổ sung: Bằng chứng bổ sung cho thấy dữ liệu đã rời khỏi biên kiểm soát và được tiếp nhận bền vững ở đích.

### F004

SHA-256 của file EX-005.txt được ghi nhận trong FIM trùng với SHA-256 của HTTP POST body hoàn chỉnh được Suricata quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-005:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-005.txt&#x27; added
Mode: realtime

- EX-005:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:35.205188+0700&quot;, &quot;flow_id&quot;: 1184517158803135, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 58666, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

medium

Medium được hỗ trợ cho hoạt động truyền dữ liệu đáng ngờ: EX-005:alerts.json:1 ghi nhận tạo EX-005.txt; EX-005:suricata_eve.json:3 ghi nhận POST body hoàn chỉnh 89 byte có SHA-256 trùng hash FIM và HTTP 200; EX-005:suricata_eve.json:1, :2 và :4 ghi fileinfo/response cùng flow. Điều này chưa xác nhận file-read/process causality, authorization hay lưu bền phía nhận, nên chưa đủ căn cứ cho high hoặc kết luận exfiltration thành công.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST/fileinfo trên cùng flow và SHA-256 khớp giữa file FIM với complete POST body khiến T1048.003 phù hợp làm mapping ứng viên. Context chưa xác minh kênh non-C2, file-read/process causality, authorization hoặc receiver persistence; mapping giữ insufficient_evidence.

## Recommendations

- Rà soát log phía máy đích và ứng dụng upload để xác minh file có được lưu/nhận thành công và có ủy quyền hợp lệ hay không.
- Đối chiếu FIM SHA-256 với complete POST body và thời điểm; kiểm tra process/file-read telemetry, receiver receipt và authorization trước khi kết luận.

## Giới hạn của báo cáo

- EX-005:suricata_eve.json:1, :2, :3 và :4 ghi nhận POST/fileinfo cùng phản hồi HTTP 200; các quan sát này không tự xác nhận exfiltration thành công hoặc trái phép.
- EX-005:alerts.json:1 và EX-005:suricata_eve.json:3 có SHA-256 trùng nhau; hash match chỉ xác nhận content equality trong các record, không chứng minh file-read/process causality, authorization hoặc receiver-side durable receipt.
- Các FIM candidate EX-002:alerts.json:1, EX-003:alerts.json:1 và EX-004:alerts.json:1 có hash khác POST body của EX-005:suricata_eve.json:3; temporal proximity không xác nhận quan hệ nhân quả.
- Provenance của EX-005:alerts.json:1 và EX-005:suricata_eve.json:3 đánh dấu clock synchronization chưa được xác minh; độ trễ cảm biến cũng chưa rõ.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
