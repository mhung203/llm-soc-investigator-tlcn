# Điều tra INC-EX-233f03c5dc147047

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T14:56:20.373597+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:03:10.863000+00:00 → 2026-10-09T22:04:05.086675+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-007:alerts.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-007:archives.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-008:alerts.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-008:archives.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-009:alerts.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-009:archives.json:1, EX-010:suricata_eve.json:3
- content_match: EX-010:alerts.json:1, EX-010:suricata_eve.json:3
- content_match: EX-010:archives.json:1, EX-010:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:03:10.863000+00:00 — file_created — EX-007:alerts.json:1, EX-007:archives.json:1
- 2026-10-09T22:03:28.851000+00:00 — file_created — EX-008:alerts.json:1, EX-008:archives.json:1
- 2026-10-09T22:03:46.839000+00:00 — file_created — EX-009:alerts.json:1, EX-009:archives.json:1
- 2026-10-09T22:04:04.794000+00:00 — file_created — EX-010:alerts.json:1, EX-010:archives.json:1
- 2026-10-09T22:04:05.086133+00:00 — http_file_transfer — EX-010:suricata_eve.json:1
- 2026-10-09T22:04:05.086675+00:00 — http_file_transfer — EX-010:suricata_eve.json:4
- 2026-10-09T22:04:05.086675+00:00 — http_post — EX-010:suricata_eve.json:3
- 2026-10-09T22:04:05.086675+00:00 — http_post_context_alert — EX-010:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Đã có một finding được hỗ trợ về HTTP POST tới /upload trên flow liên quan, kèm status 200. Tuy nhiên, các finding cũng cho thấy hiện chưa đủ dữ liệu để xác minh đây là exfiltration thành công hoặc dữ liệu đã được lưu bền ở đích.

### F001

Suricata ghi nhận một HTTP POST tới /upload từ 192.168.186.186 đến 192.168.186.185 trên flow 1272344950948545; bản ghi này cho thấy status 200.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-010:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:04:05.086675+0700&quot;, &quot;flow_id&quot;: 1272344950948545, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 45952, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

### F002

Dữ liệu hiện tại chưa đủ để xác minh rằng HTTP POST này đã dẫn đến exfiltration thành công hoặc dữ liệu đã được lưu bền ở đích.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-010:suricata_eve.json:4 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:04:05.086675+0700&quot;, &quot;flow_id&quot;: 1272344950948545, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 45952, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}
- EX-010:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:04:05.086675+0700&quot;, &quot;flow_id&quot;: 1272344950948545, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 45952, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- Cần bổ sung: Bằng chứng phía đích xác nhận payload đã được nhận và lưu bền.
- Cần bổ sung: Log ứng dụng hoặc hệ thống trên 192.168.186.185 cho thấy file/dữ liệu đã được ghi ra đĩa hoặc được xử lý thành công.
- Cần bổ sung: Chỉ dấu ủy quyền/chính sách hợp lệ cho việc gửi dữ liệu này tới /upload.

## Severity đề xuất

insufficient_evidence

Có quan sát HTTP POST tới /upload trên cùng flow với status 200 và fileinfo kích thước 9 bytes, cho thấy hoạt động truyền dữ liệu đáng ngờ; tuy nhiên chưa có bằng chứng xác nhận dữ liệu đã được nhận/lưu bền ở đích hoặc được ủy quyền hợp lệ, nên chưa đủ mức high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST /upload và fileinfo trên cùng flow gợi ý truyền dữ liệu qua HTTP không mã hóa, nhưng thiếu bằng chứng phía đích hoặc xác nhận lưu bền để kết luận exfiltration thành công theo T1048.003.

## Recommendations

- Đối chiếu log/phía đích và artifact lưu trữ để xác minh payload có được nhận và ghi bền hay không.
- Rà soát tính hợp lệ của hoạt động gửi dữ liệu tới /upload và bảo toàn PCAP, HTTP, cùng metadata file để Analyst review.

## Giới hạn của báo cáo

- HTTP POST và fileinfo liên quan chưa chứng minh exfiltration thành công.
- Không có xác nhận độc lập từ phía đích về việc dữ liệu đã được lưu bền hoặc xử lý thành công.
- Bằng chứng hiện có chỉ hỗ trợ đánh giá ứng viên; SOC Analyst cần review thủ công trước khi kết luận cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
