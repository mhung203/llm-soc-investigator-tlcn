# Điều tra INC-EX-6f7240b4ca97411a

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T14:27:15.797590+00:00.**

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

Các findings cho thấy có một file_created và hai quan sát HTTP trên cùng flow, nhưng chưa thể xác minh transfer_completed hay exfiltration thành công.

### F001

EX-008:alerts.json:1 có security_event_type = file_created.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:alerts.json:1 / security_event_type: file_created
- EX-008:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-008.txt&#x27; added
Mode: realtime


### F002

EX-008:suricata_eve.json:3 có security_event_type = http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:suricata_eve.json:3 / security_event_type: http_post
- EX-008:suricata_eve.json:3 / raw_log: &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200

### F003

EX-008:suricata_eve.json:4 có security_event_type = http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-008:suricata_eve.json:4 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}

### F004

Chưa thể xác minh transfer_completed cho flow_id 689311728079274.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-008:suricata_eve.json:3 / flow_id: 689311728079274
- EX-008:suricata_eve.json:4 / flow_id: 689311728079274
- EX-008:suricata_eve.json:3 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9
- EX-008:suricata_eve.json:4 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}
- Cần bổ sung: Bằng chứng phía đích xác nhận file đã được lưu bền vững hoặc xử lý hoàn tất.
- Cần bổ sung: Bằng chứng ủy quyền hoặc ngữ cảnh nghiệp vụ xác nhận upload /upload là hợp lệ.
- Cần bổ sung: Bằng chứng độc lập cho thấy transfer_completed thay vì chỉ request/response trong cùng flow.

## Severity đề xuất

insufficient_evidence

Dữ liệu hiện có chỉ cho thấy một HTTP POST và một http_file_transfer trong cùng flow, với fileinfo ghi stored=false; chưa có bằng chứng độc lập đủ để kết luận transfer_completed, ủy quyền hợp lệ hoặc mức tác động rõ ràng theo rubric.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Đây là ứng viên cho Exfiltration Over Unencrypted Non-C2 Protocol vì có HTTP POST /upload và http_file_transfer trên cùng flow, nhưng chưa xác minh transfer_completed, quyền/ủy quyền, hoặc việc dữ liệu đã được lưu bền vững ở đích.

## Recommendations

- Kiểm tra nhật ký phía máy chủ hoặc ứng dụng đích để xác minh request /upload có được lưu bền vững hay không.
- Đối chiếu pcap và nhật ký HTTP với file EX-008.txt để xác minh nội dung truyền và các biến đổi có thể có.
- Xác minh ngữ cảnh nghiệp vụ và quyền thực hiện upload từ hệ thống nguồn trước khi kết luận exfiltration.

## Giới hạn của báo cáo

- HTTP POST và http_file_transfer cùng flow không tự chứng minh exfiltration thành công.
- FIM liên kết theo host và độ gần thời gian; không độc lập xác minh file-content identity hoặc transfer_completed.
- Clock synchronization và sensor latency không được xác minh.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
