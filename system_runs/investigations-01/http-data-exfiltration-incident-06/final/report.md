# Điều tra INC-EX-6163ff6e423f544b

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T20:42:41.148720+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:01:59.372963+00:00
Source events: 8

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-002:alerts.json:1, EX-003:suricata_eve.json:3
- content_mismatch: EX-002:archives.json:1, EX-003:suricata_eve.json:3
- content_match: EX-003:alerts.json:1, EX-003:suricata_eve.json:3
- content_match: EX-003:archives.json:1, EX-003:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 6

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EX-002:alerts.json:1, EX-002:archives.json:1
- 2026-10-09T22:01:59.092000+00:00 — file_created — EX-003:alerts.json:1, EX-003:archives.json:1
- 2026-10-09T22:01:59.372768+00:00 — http_file_transfer — EX-003:suricata_eve.json:1
- 2026-10-09T22:01:59.372963+00:00 — http_file_transfer — EX-003:suricata_eve.json:4
- 2026-10-09T22:01:59.372963+00:00 — http_post — EX-003:suricata_eve.json:3
- 2026-10-09T22:01:59.372963+00:00 — http_post_context_alert — EX-003:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Suricata ghi nhận POST /upload với body hoàn chỉnh 89 byte và phản hồi HTTP 200; FIM ghi nhận tạo EX-003.txt, có SHA-256 khớp với body POST. Hash match xác nhận content equality trong các record, nhưng không xác minh file-read/quan hệ nhân quả, ủy quyền hoặc lưu bền phía nhận; exfiltration thành công chưa được xác nhận.

### F001

Quan sát được security_event_type = http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-003:suricata_eve.json:3 / security_event_type: http_post

### F002

Quan sát được security_event_type = http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-003:suricata_eve.json:1 / security_event_type: http_file_transfer

### F003

Cùng một flow HTTP có http_post và http_file_transfer, nhưng chưa thể xác nhận truyền dữ liệu thành công hoặc trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-003:suricata_eve.json:1 / flow_id: 1016371334322607
- EX-003:suricata_eve.json:3 / flow_id: 1016371334322607
- EX-003:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-003:suricata_eve.json:3 / security_event_type: http_post
- Cần bổ sung: Log phía máy nhận/ứng dụng xác nhận dữ liệu được nhận và lưu bền.
- Cần bổ sung: Bằng chứng về tính trái phép hoặc ngữ cảnh ủy quyền của thao tác upload.
- Cần bổ sung: Telemetry liên kết việc đọc file/process với POST; hash match không tự chứng minh quan hệ nhân quả.

### F004

SHA-256 của file EX-003.txt được ghi nhận trong FIM trùng với SHA-256 của HTTP POST body hoàn chỉnh được Suricata quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-003:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-003.txt&#x27; added
Mode: realtime

- EX-003:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:01:59.372963+0700&quot;, &quot;flow_id&quot;: 1016371334322607, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 51362, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

medium

Medium được hỗ trợ theo rubric cho hoạt động truyền dữ liệu đáng ngờ: EX-003:alerts.json:1 ghi nhận tạo EX-003.txt; EX-003:suricata_eve.json:3 ghi nhận POST body hoàn chỉnh 89 byte và HTTP 200, với SHA-256 khớp file FIM; EX-003:suricata_eve.json:1 ghi nhận fileinfo trên cùng flow. Hash match hỗ trợ cùng nội dung trong record, nhưng không chứng minh file-read/quan hệ nhân quả, authorization hoặc lưu bền phía nhận; chưa đủ căn cứ cho high hay kết luận exfiltration thành công.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): POST/fileinfo cùng flow và SHA-256 khớp giữa file FIM EX-003.txt với complete POST body phù hợp để giữ T1048.003 làm ứng viên. Context chưa xác minh kênh non-C2, file-read causality, authorization hoặc receiver persistence; status vẫn insufficient_evidence.

## Recommendations

- Xác minh log phía máy nhận và log ứng dụng HTTP để kiểm tra tệp đã được nhận, lưu bền và xử lý như thế nào.
- Đối chiếu FIM SHA-256 với POST body; xác minh ngữ cảnh/ủy quyền và process/file-read telemetry trước khi kết luận exfiltration.

## Giới hạn của báo cáo

- EX-003:suricata_eve.json:1 và :3 ghi nhận fileinfo, POST body hoàn chỉnh và HTTP 200; các sự kiện này không tự xác nhận exfiltration thành công hoặc trái phép.
- EX-003:alerts.json:1 và EX-003:suricata_eve.json:3 có SHA-256 khớp; hash match chỉ xác nhận content equality trong record, không chứng minh file-read/process causality, authorization hoặc receiver-side durable receipt.
- EX-002:alerts.json:1 có SHA-256 khác body của EX-003:suricata_eve.json:3; host/time proximity không xác nhận quan hệ nhân quả.
- Provenance của EX-003:alerts.json:1 và EX-003:suricata_eve.json:3 đánh dấu clock synchronization chưa được xác minh; sensor latency cũng chưa rõ.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
