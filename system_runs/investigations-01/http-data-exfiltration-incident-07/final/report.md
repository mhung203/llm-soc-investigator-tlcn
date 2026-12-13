# Điều tra INC-EX-9dcc25b2056b00ac

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T20:49:05.371350+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:02:17.297423+00:00
Source events: 10

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-002:alerts.json:1, EX-004:suricata_eve.json:3
- content_mismatch: EX-002:archives.json:1, EX-004:suricata_eve.json:3
- content_mismatch: EX-003:alerts.json:1, EX-004:suricata_eve.json:3
- content_mismatch: EX-003:archives.json:1, EX-004:suricata_eve.json:3
- content_match: EX-004:alerts.json:1, EX-004:suricata_eve.json:3
- content_match: EX-004:archives.json:1, EX-004:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 7

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EX-002:alerts.json:1, EX-002:archives.json:1
- 2026-10-09T22:01:59.092000+00:00 — file_created — EX-003:alerts.json:1, EX-003:archives.json:1
- 2026-10-09T22:02:17.029000+00:00 — file_created — EX-004:alerts.json:1, EX-004:archives.json:1
- 2026-10-09T22:02:17.297098+00:00 — http_file_transfer — EX-004:suricata_eve.json:1
- 2026-10-09T22:02:17.297423+00:00 — http_file_transfer — EX-004:suricata_eve.json:4
- 2026-10-09T22:02:17.297423+00:00 — http_post — EX-004:suricata_eve.json:3
- 2026-10-09T22:02:17.297423+00:00 — http_post_context_alert — EX-004:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Suricata ghi nhận HTTP POST /upload với body hoàn chỉnh 89 byte, HTTP 200 và fileinfo trên flow 1868722627771304. Một sự kiện FIM riêng ghi nhận tạo EX-004.txt; SHA-256 của file khớp body POST. Hash match xác nhận content equality trong các record, nhưng không xác minh file-read/quan hệ nhân quả, ủy quyền hoặc lưu bền phía nhận; exfiltration thành công chưa được xác nhận.

### F001

Suricata ghi nhận security_event_type = http_post trên flow_id 1868722627771304 từ 192.168.186.186 sang 192.168.186.185 qua cổng 8081 với URL /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:suricata_eve.json:3 / security_event_type: http_post
- EX-004:suricata_eve.json:3 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-004:suricata_eve.json:3 / dst_ip: 192.168.186.185
- EX-004:suricata_eve.json:3 / src_port: 40362
- EX-004:suricata_eve.json:3 / dst_port: 8081
- EX-004:suricata_eve.json:3 / http_url: /upload

### F002

Wazuh ghi nhận security_event_type = file_created cho file &#x27;/home/kali/exfil-lab/EX-004.txt&#x27;.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:alerts.json:1 / security_event_type: file_created
- EX-004:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-004.txt&#x27; added
Mode: realtime

- EX-004:alerts.json:1 / host: Linux-01
- EX-004:alerts.json:1 / agent_ip: 192.168.186.186

### F003

Sự kiện http_post và http_file_transfer cùng thuộc flow_id 1868722627771304 trên /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-004:suricata_eve.json:1 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:1 / http_url: /upload
- EX-004:suricata_eve.json:3 / security_event_type: http_post
- EX-004:suricata_eve.json:3 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:3 / http_url: /upload

### F004

Từ các bản ghi hiện có chưa thể xác nhận rằng dữ liệu đã được exfiltrate thành công hoặc được phép qua /upload.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-004:suricata_eve.json:3 / security_event_type: http_post
- EX-004:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-004:alerts.json:1 / security_event_type: file_created
- Cần bổ sung: Log phía máy chủ/ứng dụng đích xác nhận dữ liệu đã được nhận và lưu bền.
- Cần bổ sung: Dấu vết xác thực hoặc ủy quyền cho việc truyền dữ liệu này.
- Cần bổ sung: Telemetry liên kết việc đọc file/process trên host nguồn với HTTP POST; hash match và thời gian gần nhau không tự xác nhận quan hệ nhân quả.

### F005

SHA-256 của file EX-004.txt được ghi nhận trong FIM trùng với SHA-256 của HTTP POST body hoàn chỉnh được Suricata quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-004.txt&#x27; added
Mode: realtime

- EX-004:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:17.297423+0700&quot;, &quot;flow_id&quot;: 1868722627771304, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 40362, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

medium

Medium phù hợp rubric cho hoạt động truyền dữ liệu đáng ngờ: EX-004:alerts.json:1 ghi nhận tạo EX-004.txt; EX-004:suricata_eve.json:3 ghi nhận POST body hoàn chỉnh 89 byte, HTTP 200 và body hash trùng hash FIM; EX-004:suricata_eve.json:1 ghi fileinfo trên cùng flow. Hash match hỗ trợ content equality nhưng không chứng minh file-read/process causality, authorization hoặc lưu bền phía nhận; chưa đủ căn cứ cho high hoặc exfiltration thành công.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): EX-004:suricata_eve.json:1 và :3 ghi fileinfo/POST cùng flow; EX-004:alerts.json:1 và :3 có cùng content hash. Đây là cơ sở để giữ T1048.003 làm ứng viên, nhưng context chưa xác minh non-C2, file-read/process causality, authorization hoặc receiver persistence; mapping giữ insufficient_evidence.

## Recommendations

- Xác minh phía máy chủ 192.168.186.185:8081 có log ứng dụng và log lưu file cho endpoint /upload để xác định liệu upload có được chấp thuận và đã được ghi nhận bền vững hay không.
- Bảo toàn pcap/HTTP logs; đối chiếu FIM SHA-256 với POST body và xác minh process/file-read, authorization, cùng receipt ở phía đích.
- Rà soát ngữ cảnh nghiệp vụ của lưu lượng curl/8.17.0 tới /upload để xác định đây có phải hoạt động hợp lệ được cho phép hay không.

## Giới hạn của báo cáo

- EX-004:suricata_eve.json:1, :3 và :4 ghi nhận fileinfo, POST và HTTP 200; các quan sát này không tự xác nhận exfiltration thành công hoặc trái phép.
- EX-004:alerts.json:1 và EX-004:suricata_eve.json:3 có SHA-256 khớp; điều này chỉ xác nhận content equality trong record, không chứng minh file-read/process causality, authorization hoặc receiver-side durable receipt.
- Các FIM candidates EX-002:alerts.json:1 và EX-003:alerts.json:1 có hash khác POST body tại EX-004:suricata_eve.json:3; host/time proximity không xác nhận nhân quả.
- Provenance của EX-004:alerts.json:1 và EX-004:suricata_eve.json:3 đánh dấu clock synchronization chưa được xác minh; sensor latency cũng chưa rõ.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
