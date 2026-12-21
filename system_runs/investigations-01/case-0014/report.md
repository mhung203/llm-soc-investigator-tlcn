# Điều tra INC-BLIND-0014

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:01:41.412016+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0014-000001, EVT-BLIND-0014-000005
- content_match: EVT-BLIND-0014-000002, EVT-BLIND-0014-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EVT-BLIND-0014-000001, EVT-BLIND-0014-000002
- 2026-10-09T22:01:41.411825+00:00 — http_file_transfer — EVT-BLIND-0014-000003
- 2026-10-09T22:01:41.412016+00:00 — http_file_transfer — EVT-BLIND-0014-000006
- 2026-10-09T22:01:41.412016+00:00 — http_post — EVT-BLIND-0014-000005
- 2026-10-09T22:01:41.412016+00:00 — http_post_context_alert — EVT-BLIND-0014-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0014-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0014-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Đề xuất LLM — cần Analyst xem xét

Các findings xác nhận một sự kiện file_created và các sự kiện HTTP liên quan (http_post, http_file_transfer) trên cùng flow_id, nhưng chưa đủ căn cứ để kết luận chuyển dữ liệu thành công hay trái phép.

### F001

EVT-BLIND-0014-000001 có security_event_type = file_created.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0014-000001 / security_event_type: file_created

### F002

EVT-BLIND-0014-000005 có security_event_type = http_post.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0014-000005 / security_event_type: http_post

### F003

EVT-BLIND-0014-000006 có security_event_type = http_file_transfer.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0014-000006 / security_event_type: http_file_transfer

### F004

Các sự kiện EVT-BLIND-0014-000003, EVT-BLIND-0014-000005 và EVT-BLIND-0014-000006 cùng flow_id 587510258676591, nhưng dữ liệu hiện có vẫn chưa đủ để khẳng định chuyển dữ liệu thành công hoặc trái phép.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0014-000003 / flow_id: 587510258676591
- EVT-BLIND-0014-000005 / flow_id: 587510258676591
- EVT-BLIND-0014-000006 / flow_id: 587510258676591
- Cần bổ sung: Log phía máy chủ đích cho biết yêu cầu HTTP đã được nhận và lưu bền.
- Cần bổ sung: Thông tin xác thực hoặc ủy quyền của yêu cầu HTTP.
- Cần bổ sung: Bằng chứng xác nhận mục đích chuyển dữ liệu là hợp lệ hoặc được phê duyệt.

## Severity đề xuất

insufficient_evidence

Có bằng chứng về file_created trên máy nguồn và các sự kiện http_post/http_file_transfer trên cùng flow_id, nhưng chưa có bằng chứng xác nhận việc nhận/lưu bền ở đích hoặc tính trái phép của hoạt động; vì vậy chưa thể áp dụng rõ mức medium hoặc high theo rubric.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Chuỗi file_created và HTTP POST/http_file_transfer trên cùng flow_id phù hợp với một ứng viên Exfiltration Over Unencrypted Non-C2 Protocol, nhưng chưa có bằng chứng xác nhận dữ liệu đã được nhận và lưu bền hoặc rằng hoạt động là trái phép.

## Recommendations

- Đối chiếu log và telemetry phía máy chủ đích cho flow liên quan đến F004 để xác minh yêu cầu POST có được nhận và lưu bền hay không.
- Rà soát ngữ cảnh tạo file được phản ánh ở F001 để xác định liệu file đó có phải dữ liệu dự kiến truyền đi hay không.
- Giữ lại và kiểm tra các chứng cứ network/file liên quan đến F002, F003 và F004 để SOC Analyst xác minh mức độ hợp lệ của luồng HTTP này.

## Giới hạn của báo cáo

- Chỉ dựa trên sự kiện và trường được trích dẫn trong incident hiện tại.
- Không dùng content match, cùng flow hoặc HTTP 200 đơn lẻ để kết luận nhân quả hay exfiltration thành công.
- Chưa có bằng chứng phía máy chủ đích hoặc xác thực/ủy quyền để xác nhận dữ liệu đã được nhận và lưu bền.
- Kết luận vẫn cần SOC Analyst review và xác minh thêm.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
