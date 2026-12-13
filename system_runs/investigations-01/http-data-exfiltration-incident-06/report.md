# Điều tra INC-EX-6163ff6e423f544b

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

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

## Đề xuất LLM — cần Analyst xem xét

Đã quan sát được http_post và http_file_transfer trong cùng một flow HTTP, nhưng chưa đủ căn cứ để xác nhận truyền dữ liệu thành công hoặc trái phép.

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
- Cần bổ sung: Log phía máy nhận hoặc ứng dụng HTTP xác nhận dữ liệu đã được nhận và lưu bền.
- Cần bổ sung: Bằng chứng về tính trái phép hoặc ngữ cảnh ủy quyền của thao tác upload.
- Cần bổ sung: Đối chiếu nội dung tệp nguồn/đích để xác minh việc truyền đã hoàn tất.

## Severity đề xuất

insufficient_evidence

Bằng chứng hiện có chỉ hỗ trợ quan sát HTTP POST và HTTP file transfer trong cùng flow 1016371334322607, nhưng chưa xác minh được dữ liệu đã được nhận và lưu ở đích, cũng chưa xác minh được tính trái phép; vì vậy chưa đủ căn cứ để nâng lên medium hoặc high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST và HTTP file transfer trong cùng flow HTTP phù hợp với nghi vấn Exfiltration Over Unencrypted Non-C2 Protocol, nhưng chưa có bằng chứng xác nhận dữ liệu đã được nhận/lưu ở đích hoặc tính trái phép.

## Recommendations

- Xác minh log phía máy nhận và log ứng dụng HTTP để kiểm tra tệp đã được nhận, lưu bền và xử lý như thế nào.
- Đối chiếu nội dung tệp nguồn với dữ liệu POST và xác minh ngữ cảnh/ủy quyền của thao tác upload trước khi kết luận exfiltration.

## Giới hạn của báo cáo

- HTTP POST và HTTP file transfer chỉ là chỉ dấu truyền dữ liệu, không tự chứng minh exfiltration thành công hoặc trái phép.
- FIM được liên kết theo host và thời gian; việc xác minh nội dung tệp và đích nhận vẫn chưa độc lập đầy đủ.
- Không có log phía máy nhận hoặc bằng chứng ủy quyền trong context hiện tại để xác nhận kết luận cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
