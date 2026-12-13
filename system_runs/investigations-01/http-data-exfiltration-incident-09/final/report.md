# Điều tra INC-EX-4f92e456b8d111d1

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:02:11.584869+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:02:17.029000+00:00 → 2026-10-09T22:03:11.141526+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-004:alerts.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-004:archives.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-005:alerts.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-005:archives.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-006:alerts.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-006:archives.json:1, EX-007:suricata_eve.json:3
- content_match: EX-007:alerts.json:1, EX-007:suricata_eve.json:3
- content_match: EX-007:archives.json:1, EX-007:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:02:17.029000+00:00 — file_created — EX-004:alerts.json:1, EX-004:archives.json:1
- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:52.843000+00:00 — file_created — EX-006:alerts.json:1, EX-006:archives.json:1
- 2026-10-09T22:03:10.863000+00:00 — file_created — EX-007:alerts.json:1, EX-007:archives.json:1
- 2026-10-09T22:03:11.140813+00:00 — http_file_transfer — EX-007:suricata_eve.json:1
- 2026-10-09T22:03:11.141526+00:00 — http_file_transfer — EX-007:suricata_eve.json:4
- 2026-10-09T22:03:11.141526+00:00 — http_post — EX-007:suricata_eve.json:3
- 2026-10-09T22:03:11.141526+00:00 — http_post_context_alert — EX-007:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Wazuh ghi nhận EX-007.txt được tạo; SHA-256 của file khớp với body POST hoàn chỉnh 89 byte mà Suricata quan sát trên /upload, cùng flow có fileinfo. Đây là hoạt động truyền dữ liệu đáng ngờ, nhưng chưa xác minh được ủy quyền, quan hệ nhân quả file-read hay lưu bền phía nhận; chưa kết luận exfiltration thành công.

### F001

Quan sát được sự kiện file_created đối với /home/kali/exfil-lab/EX-007.txt trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:alerts.json:1 / security_event_type: file_created
- EX-007:alerts.json:1 / host: Linux-01
- EX-007:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-007.txt&#x27; added
Mode: realtime


### F002

Quan sát được sự kiện http_post trên flow_id 168153952753815 tới /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:suricata_eve.json:3 / security_event_type: http_post
- EX-007:suricata_eve.json:3 / flow_id: 168153952753815
- EX-007:suricata_eve.json:3 / http_url: /upload
- EX-007:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.141526+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

### F003

Quan sát được sự kiện http_file_transfer trên flow_id 168153952753815 cho /upload với fileinfo size 89.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-007:suricata_eve.json:1 / flow_id: 168153952753815
- EX-007:suricata_eve.json:1 / http_url: /upload
- EX-007:suricata_eve.json:1 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.140813+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}

### F004

Chưa thể xác định rằng chuỗi file_created, HTTP POST và http_file_transfer này là exfiltration thành công hoặc trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-007:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-007.txt&#x27; added
Mode: realtime

- EX-007:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.141526+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EX-007:suricata_eve.json:1 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.140813+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Xác nhận phía nhận đã lưu hoặc tiếp nhận dữ liệu sau HTTP 200.
- Cần bổ sung: Xác nhận quyền/ủy quyền hoặc ngữ cảnh nghiệp vụ hợp lệ của POST /upload.
- Cần bổ sung: Bằng chứng trực tiếp nối file_created của EX-007.txt với payload HTTP ngoài content_match.

### F005

SHA-256 được ghi nhận cho EX-007.txt trong Wazuh FIM trùng với SHA-256 của body POST hoàn chỉnh mà Suricata quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-007.txt&#x27; added
Mode: realtime

- EX-007:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.141526+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

medium

Medium phù hợp với hoạt động truyền dữ liệu đáng ngờ: EX-007:alerts.json:1 ghi nhận EX-007.txt; EX-007:suricata_eve.json:3 ghi body POST hoàn chỉnh 89 byte và HTTP 200; quan hệ content_match xác nhận SHA-256 của file FIM trùng body POST; EX-007:suricata_eve.json:1 ghi fileinfo trên cùng flow. Hash match không xác minh file-read/process causality, authorization hoặc receiver-side durable receipt; chưa đủ căn cứ kết luận exfiltration thành công hoặc nâng lên high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST /upload, fileinfo trên cùng flow và content_match giữa EX-007.txt với body POST là hành vi ứng viên phù hợp để tiếp tục rà soát. Tuy nhiên context chưa xác minh đây là non-C2 channel, transfer không được phép hoặc receiver-side durable receipt; mapping chưa được xác nhận.

## Recommendations

- Xác minh với chủ hệ thống xem lưu lượng POST /upload và dịch vụ đích có phải là hành vi hợp lệ hay không, đồng thời thu thập xác nhận về phía nhận đã lưu dữ liệu.
- Bảo toàn PCAP, bản ghi Suricata và FIM của EX-007.txt để SOC Analyst đối chiếu mối liên hệ giữa file_created và dữ liệu HTTP trước khi kết luận.

## Giới hạn của báo cáo

- Chỉ sử dụng dữ liệu trong context hiện tại; không có ground truth hoặc xác minh độc lập.
- HTTP POST, http_file_transfer, file_created và HTTP 200 không tự xác nhận exfiltration thành công hoặc trái phép.
- Content match xác nhận cùng bytes được băm, nhưng không chứng minh file-read/process causality, authorization hay lưu bền phía nhận.
- Clock synchronization và sensor latency chưa được xác minh; SOC Analyst cần review cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
