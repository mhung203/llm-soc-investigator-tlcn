# Điều tra INC-EX-233f03c5dc147047

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:12:13.056314+00:00.**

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

Suricata ghi nhận HTTP POST và http_file_transfer trên cùng flow tới /upload; body POST hoàn chỉnh 89 byte có SHA-256 trùng với hash FIM của EX-010.txt. Đây là hoạt động truyền dữ liệu đáng ngờ, nhưng chưa có xác nhận phía nhận hoặc ủy quyền; chưa đủ căn cứ kết luận exfiltration thành công hay trái phép.

### F001

Sự kiện `http_post` và `http_file_transfer` cùng xuất hiện trên flow_id 1272344950948545 giữa 192.168.186.186 và 192.168.186.185 tại URL `/upload`.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-010:suricata_eve.json:3 / security_event_type: http_post
- EX-010:suricata_eve.json:3 / flow_id: 1272344950948545
- EX-010:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-010:suricata_eve.json:3 / dst_ip: 192.168.186.185
- EX-010:suricata_eve.json:3 / http_url: /upload
- EX-010:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-010:suricata_eve.json:4 / flow_id: 1272344950948545
- EX-010:suricata_eve.json:4 / src_ip: 192.168.186.185
- EX-010:suricata_eve.json:4 / dst_ip: 192.168.186.186
- EX-010:suricata_eve.json:4 / http_url: /upload

### F002

Chưa đủ căn cứ để kết luận đây là exfiltration trái phép hoặc transfer thành công ra ngoài; bằng chứng hiện có mới cho thấy hoạt động truyền HTTP trên cùng flow.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-010:suricata_eve.json:3 / security_event_type: http_post
- EX-010:suricata_eve.json:3 / flow_id: 1272344950948545
- EX-010:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-010:suricata_eve.json:4 / flow_id: 1272344950948545
- Cần bổ sung: Log phía máy đích hoặc dịch vụ xác nhận đã nhận và lưu dữ liệu
- Cần bổ sung: Bằng chứng ủy quyền hoặc ngữ cảnh nghiệp vụ hợp lệ cho upload này
- Cần bổ sung: Bằng chứng độc lập cho transfer_completed hoặc receipt ở phía ngoài

### F003

SHA-256 được ghi nhận cho EX-010.txt trong Wazuh FIM trùng với SHA-256 của body POST hoàn chỉnh 89 byte mà Suricata quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-010:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-010.txt&#x27; added
Mode: realtime

- EX-010:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:04:05.086675+0700&quot;, &quot;flow_id&quot;: 1272344950948545, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 45952, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

medium

Medium phản ánh hoạt động truyền dữ liệu đáng ngờ: EX-010:suricata_eve.json:3/:4 ghi nhận POST và http_file_transfer cùng flow tới /upload; request body hoàn chỉnh 89 byte có SHA-256 content_match với FIM EX-010.txt tại EX-010:alerts.json:1. Hash match không xác minh file-read/process causality, authorization hoặc receiver-side durable receipt; chưa đủ căn cứ kết luận exfiltration thành công hoặc nâng lên high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST /upload, fileinfo cùng flow và content_match giữa EX-010.txt với body POST là hành vi ứng viên cần review. Context chưa xác minh đây là non-C2 channel, transfer không được phép hoặc receiver-side durable receipt; chưa xác nhận technique.

## Recommendations

- Xác minh log dịch vụ trên 192.168.186.185:8081 và trạng thái lưu nhận để biết POST /upload có được tiếp nhận/lưu hay không.
- Đối chiếu PCAP, metadata flow và chính sách ủy quyền; content_match cho biết cùng bytes nhưng không chứng minh authorization hay file-read/process causality.

## Giới hạn của báo cáo

- Chỉ có bằng chứng Suricata và FIM trong context; chưa có log phía đích xác nhận nhận/lưu bền dữ liệu.
- SHA-256 equality xác nhận cùng bytes trong FIM và body POST; không chứng minh file-read/process causality, authorization hoặc hành vi trái phép.
- Timestamp là ghi nhận của sensor, không phải bằng chứng nhân quả tuyệt đối; clock/sensor latency chưa được xác minh độc lập.
- Không có bằng chứng độc lập về authorization hoặc receiver-side durable receipt; chưa kết luận exfiltration thành công.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
