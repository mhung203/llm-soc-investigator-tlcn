# Điều tra INC-EX-6f7240b4ca97411a

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:05:49.702821+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:02:34.932000+00:00 → 2026-10-09T22:03:29.139433+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-005:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-005:archives.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-006:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-006:archives.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-007:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-007:archives.json:1, EX-008:suricata_eve.json:3
- content_match: EX-008:alerts.json:1, EX-008:suricata_eve.json:3
- content_match: EX-008:archives.json:1, EX-008:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:52.843000+00:00 — file_created — EX-006:alerts.json:1, EX-006:archives.json:1
- 2026-10-09T22:03:10.863000+00:00 — file_created — EX-007:alerts.json:1, EX-007:archives.json:1
- 2026-10-09T22:03:28.851000+00:00 — file_created — EX-008:alerts.json:1, EX-008:archives.json:1
- 2026-10-09T22:03:29.138404+00:00 — http_file_transfer — EX-008:suricata_eve.json:1
- 2026-10-09T22:03:29.139433+00:00 — http_file_transfer — EX-008:suricata_eve.json:4
- 2026-10-09T22:03:29.139433+00:00 — http_post — EX-008:suricata_eve.json:3
- 2026-10-09T22:03:29.139433+00:00 — http_post_context_alert — EX-008:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Suricata ghi nhận body POST hoàn chỉnh 89 byte tới /upload; hash của body khớp với hash FIM của EX-008.txt. POST và http_file_transfer thuộc cùng flow và có phản hồi HTTP 200. Đây là hoạt động truyền dữ liệu đáng ngờ, nhưng chưa có xác nhận độc lập phía nhận hoặc authorization; chưa kết luận exfiltration thành công hay trái phép.

### F001

Wazuh ghi nhận sự kiện file_created cho tệp /home/kali/exfil-lab/EX-008.txt trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:alerts.json:1 / security_event_type: file_created
- EX-008:alerts.json:1 / host: Linux-01
- EX-008:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-008.txt&#x27; added
Mode: realtime


### F002

Suricata ghi nhận http_post và http_file_transfer trên cùng flow_id 689311728079274 cho URL /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:suricata_eve.json:3 / flow_id: 689311728079274
- EX-008:suricata_eve.json:3 / security_event_type: http_post
- EX-008:suricata_eve.json:3 / http_url: /upload
- EX-008:suricata_eve.json:4 / flow_id: 689311728079274
- EX-008:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-008:suricata_eve.json:4 / http_url: /upload

### F003

Chưa thể xác định từ dữ liệu hiện có rằng HTTP POST này đã hoàn tất chuyển tệp hoặc dẫn tới exfiltration thành công.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-008:suricata_eve.json:3 / raw_log: &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}
- EX-008:suricata_eve.json:4 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}
- Cần bổ sung: Bản ghi phía máy đích hoặc server-side xác nhận đã nhận và lưu nội dung /upload.
- Cần bổ sung: Nhật ký ứng dụng/dịch vụ trên 192.168.186.185 để xác minh việc nhận tệp.
- Cần bổ sung: Bằng chứng về quyền/ủy quyền hoặc ngữ cảnh để kết luận hành vi là hợp lệ hay trái phép.

### F004

SHA-256 được ghi nhận cho EX-008.txt trong Wazuh FIM trùng với SHA-256 của body POST hoàn chỉnh 89 byte mà Suricata quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-008.txt&#x27; added
Mode: realtime

- EX-008:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:29.139433+0700&quot;, &quot;flow_id&quot;: 689311728079274, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59224, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

medium

Medium phù hợp với hoạt động truyền dữ liệu đáng ngờ: EX-008:suricata_eve.json:3 ghi nhận body POST hoàn chỉnh 89 byte; EX-008:alerts.json:1 và :3 có SHA-256 content_match; EX-008:suricata_eve.json:3 và :4 ghi POST/fileinfo cùng flow với HTTP 200. Hash match không xác minh file-read/process causality, authorization hoặc receiver-side durable receipt; chưa đủ căn cứ kết luận exfiltration thành công hoặc nâng lên high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST /upload, http_file_transfer cùng flow và content_match giữa EX-008.txt với body POST là hành vi ứng viên cần review. Context chưa xác minh đây là non-C2 channel, transfer không được phép hoặc receiver-side durable receipt; do đó chưa xác nhận technique.

## Recommendations

- Xác minh với chủ dịch vụ và log phía máy đích 192.168.186.185 xem POST /upload có được phép và nội dung có được nhận/lưu hay không.
- Đối chiếu telemetry endpoint trên Linux-01 để xác định ngữ cảnh tạo EX-008.txt và liệu có bằng chứng trực tiếp về file-read/process causality.
- Bảo toàn PCAP cùng các bản ghi Suricata và Wazuh; content_match xác nhận bytes bằng nhau nhưng chưa xác định authorization hoặc receipt phía đích.

## Giới hạn của báo cáo

- Suricata quan sát body POST hoàn chỉnh và HTTP 200, nhưng không có xác nhận độc lập từ ứng dụng/máy nhận về lưu bền nội dung.
- Hash equality xác nhận cùng bytes trong FIM và body POST; không chứng minh file-read/process causality, authorization hoặc hành vi trái phép.
- Clock synchronization và sensor latency chưa được xác minh; timestamp là thời gian ghi nhận của sensor.
- Dữ liệu hiện có chưa đủ để khẳng định exfiltration thành công hoặc trái phép.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
