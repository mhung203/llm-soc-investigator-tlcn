# Điều tra INC-BLIND-0019

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T22:03:10.863000+00:00 → 2026-10-09T22:03:11.141526+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0019-000001, EVT-BLIND-0019-000005
- content_match: EVT-BLIND-0019-000002, EVT-BLIND-0019-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:03:10.863000+00:00 — file_created — EVT-BLIND-0019-000001, EVT-BLIND-0019-000002
- 2026-10-09T22:03:11.140813+00:00 — http_file_transfer — EVT-BLIND-0019-000003
- 2026-10-09T22:03:11.141526+00:00 — http_file_transfer — EVT-BLIND-0019-000006
- 2026-10-09T22:03:11.141526+00:00 — http_post — EVT-BLIND-0019-000005
- 2026-10-09T22:03:11.141526+00:00 — http_post_context_alert — EVT-BLIND-0019-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0019-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0019-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Đề xuất LLM — cần Analyst xem xét

Các finding cho thấy có một sự kiện file_created, một sự kiện http_post và một cụm sự kiện HTTP cùng flow liên quan đến cùng giao dịch; tuy nhiên chưa đủ căn cứ để xác nhận việc truyền dữ liệu này là exfiltration thành công.

### F001

Sự kiện EVT-BLIND-0019-000001 được phân loại là file_created.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0019-000001 / security_event_type: file_created

### F002

Sự kiện EVT-BLIND-0019-000005 được phân loại là http_post.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0019-000005 / security_event_type: http_post

### F003

EVT-BLIND-0019-000003, EVT-BLIND-0019-000005 và EVT-BLIND-0019-000006 cùng có flow_id 168153952753815.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0019-000003 / flow_id: 168153952753815
- EVT-BLIND-0019-000005 / flow_id: 168153952753815
- EVT-BLIND-0019-000006 / flow_id: 168153952753815

### F004

Bằng chứng hiện có chưa đủ để xác nhận việc truyền dữ liệu qua HTTP trong incident này là exfiltration thành công.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0019-000001 / security_event_type: file_created
- EVT-BLIND-0019-000003 / security_event_type: http_file_transfer
- EVT-BLIND-0019-000005 / security_event_type: http_post
- EVT-BLIND-0019-000006 / security_event_type: http_file_transfer
- Cần bổ sung: Xác nhận từ phía đích rằng dữ liệu hoặc tệp đã được lưu/nhận thành công.
- Cần bổ sung: Bằng chứng bổ sung cho thấy việc truyền đã hoàn tất và có lưu bền ở đích.
- Cần bổ sung: Log hoặc artefact phía ứng dụng/đích để phân biệt chuyển dữ liệu hợp lệ với exfiltration.

## Severity đề xuất

insufficient_evidence

Các quan sát hiện có cho thấy file_created và các sự kiện HTTP cùng flow, nhưng chưa có bằng chứng phía đích hoặc xác nhận lưu bền để kết luận exfiltration thành công theo rubric. Vì vậy chưa thể áp dụng rõ mức medium/high/critical.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Quan sát HTTP POST và http_file_transfer trên cùng flow cho thấy một ứng viên truyền dữ liệu qua HTTP không mã hóa, nhưng chưa có bằng chứng receiver-side hoặc durable receipt để xác nhận exfiltration thành công theo T1048.003.

## Recommendations

- Xác minh log và artefact phía đích để tìm dấu hiệu dữ liệu hoặc tệp đã được lưu, xử lý hoặc xác nhận upload hoàn tất.
- Đối chiếu thêm HTTP server logs và capture mạng cho flow này để làm rõ chiều truyền và việc nhận file.
- Yêu cầu SOC Analyst review trước khi quy kết T1048.003 hoặc xem đây là exfiltration thành công.

## Giới hạn của báo cáo

- Không có bằng chứng phía đích hoặc xác nhận lưu bền để kết luận exfiltration thành công.
- Các quan sát file_created/http_post/http_file_transfer chỉ là bằng chứng điều tra; chúng không tự chứng minh nhân quả hoặc tính trái phép.
- Kết luận cần SOC Analyst review, đặc biệt đối với mapping T1048.003.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
