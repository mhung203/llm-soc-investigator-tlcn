# Điều tra INC-BLIND-0018

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T22:02:52.843000+00:00 → 2026-10-09T22:02:53.119920+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0018-000001, EVT-BLIND-0018-000005
- content_match: EVT-BLIND-0018-000002, EVT-BLIND-0018-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:02:52.843000+00:00 — file_created — EVT-BLIND-0018-000001, EVT-BLIND-0018-000002
- 2026-10-09T22:02:53.119340+00:00 — http_file_transfer — EVT-BLIND-0018-000003
- 2026-10-09T22:02:53.119920+00:00 — http_file_transfer — EVT-BLIND-0018-000006
- 2026-10-09T22:02:53.119920+00:00 — http_post — EVT-BLIND-0018-000005
- 2026-10-09T22:02:53.119920+00:00 — http_post_context_alert — EVT-BLIND-0018-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0018-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0018-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Đề xuất LLM — cần Analyst xem xét

Các finding cho thấy một file_created, một HTTP POST và các sự kiện HTTP cùng flow, nhưng chưa đủ căn cứ để kết luận exfiltration thành công hoặc trái phép.

### F001

EVT-BLIND-0018-000001 có security_event_type là file_created.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0018-000001 / security_event_type: file_created

### F002

EVT-BLIND-0018-000005 có security_event_type là http_post.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0018-000005 / security_event_type: http_post

### F003

EVT-BLIND-0018-000003 và EVT-BLIND-0018-000005 có cùng flow_id 851141798510889.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0018-000003 / flow_id: 851141798510889
- EVT-BLIND-0018-000005 / flow_id: 851141798510889

### F004

Chưa thể xác định từ các sự kiện hiện có rằng chuỗi HTTP này đã dẫn đến exfiltration thành công hoặc trái phép.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0018-000003 / security_event_type: http_file_transfer
- EVT-BLIND-0018-000004 / security_event_type: http_post_context_alert
- EVT-BLIND-0018-000005 / security_event_type: http_post
- EVT-BLIND-0018-000006 / security_event_type: http_file_transfer
- Cần bổ sung: Xác nhận từ phía nhận/destination rằng dữ liệu đã được lưu, chấp nhận hoặc xử lý thành công.
- Cần bổ sung: Nhật ký ứng dụng hoặc máy chủ liên quan để xác định việc POST /upload có được ủy quyền hay không.
- Cần bổ sung: Bằng chứng bổ sung ngoài các sự kiện hiện có để chứng minh dữ liệu đã rời nguồn và được nhận bền vững ở đích.

## Severity đề xuất

insufficient_evidence

Bằng chứng hiện có chỉ hỗ trợ quan sát file_created, HTTP POST và các sự kiện HTTP/fileinfo cùng flow; chưa có bằng chứng phía nhận hay xác nhận ủy quyền để kết luận exfiltration thành công hoặc trái phép. Do đó chưa đủ căn cứ để áp dụng rõ mức low/medium/high/critical.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST và sự kiện file transfer cùng flow cho thấy khả năng truyền dữ liệu qua HTTP không mã hóa, phù hợp với ứng viên T1048.003, nhưng source evidence chưa xác nhận dữ liệu được nhận/lưu ở đích hoặc việc truyền là trái phép.

## Recommendations

- Đối chiếu nhật ký phía đích và ứng dụng liên quan đến luồng HTTP này để xác nhận dữ liệu đã được lưu, xử lý hay bị từ chối.
- Bảo tồn và rà soát metadata HTTP, flow và file để SOC Analyst xác minh tính hợp lệ của transfer trước khi quyết định containment.

## Giới hạn của báo cáo

- Không có bằng chứng phía nhận hoặc xác nhận ủy quyền trong source evidence hiện có.
- Đối sánh theo thời gian hoặc cùng flow không tự chứng minh quan hệ nhân quả hay exfiltration thành công.
- Kết luận cần SOC Analyst review; hiện tại chưa đủ căn cứ để khẳng định high hoặc critical.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
