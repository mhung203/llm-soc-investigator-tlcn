# Điều tra INC-BLIND-0021

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T22:03:46.839000+00:00 → 2026-10-09T22:03:47.116813+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0021-000001, EVT-BLIND-0021-000005
- content_match: EVT-BLIND-0021-000002, EVT-BLIND-0021-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:03:46.839000+00:00 — file_created — EVT-BLIND-0021-000001, EVT-BLIND-0021-000002
- 2026-10-09T22:03:47.115999+00:00 — http_file_transfer — EVT-BLIND-0021-000003
- 2026-10-09T22:03:47.116813+00:00 — http_file_transfer — EVT-BLIND-0021-000006
- 2026-10-09T22:03:47.116813+00:00 — http_post — EVT-BLIND-0021-000005
- 2026-10-09T22:03:47.116813+00:00 — http_post_context_alert — EVT-BLIND-0021-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0021-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0021-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Đề xuất LLM — cần Analyst xem xét

Đã ghi nhận một sự kiện file_created, một sự kiện http_post và ba sự kiện cùng flow_id 1534597800376920; tuy nhiên bằng chứng hiện có vẫn chưa đủ để kết luận exfiltration thành công vì chưa có xác nhận nhận/lưu bền vững ở đích.

### F001

Sự kiện EVT-BLIND-0021-000001 có security_event_type là file_created.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0021-000001 / security_event_type: file_created

### F002

Sự kiện EVT-BLIND-0021-000005 có security_event_type là http_post.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0021-000005 / security_event_type: http_post

### F003

Các sự kiện EVT-BLIND-0021-000003, EVT-BLIND-0021-000005 và EVT-BLIND-0021-000006 cùng flow_id 1534597800376920.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0021-000003 / flow_id: 1534597800376920
- EVT-BLIND-0021-000005 / flow_id: 1534597800376920
- EVT-BLIND-0021-000006 / flow_id: 1534597800376920

### F004

Chưa thể xác định việc trao đổi HTTP này là exfiltration thành công; bằng chứng hiện có chỉ cho thấy file_created, http_post và http_file_transfer liên quan, nhưng chưa có xác nhận nhận/lưu bền vững ở đích.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0021-000001 / security_event_type: file_created
- EVT-BLIND-0021-000003 / security_event_type: http_file_transfer
- EVT-BLIND-0021-000005 / security_event_type: http_post
- EVT-BLIND-0021-000006 / security_event_type: http_file_transfer
- EVT-BLIND-0021-000005 / raw_log: &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}
- EVT-BLIND-0021-000003 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}
- EVT-BLIND-0021-000006 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}
- Cần bổ sung: Xác nhận phía đích rằng nội dung đã được lưu hoặc nhận bền vững sau POST /upload.
- Cần bổ sung: Log máy chủ hoặc ứng dụng cho biết /upload đã ghi tệp ra đâu và với trạng thái nào.
- Cần bổ sung: Ngữ cảnh nghiệp vụ/ủy quyền cho lưu lượng POST /upload để phân biệt hoạt động hợp lệ với chuyển dữ liệu trái phép.

## Severity đề xuất

insufficient_evidence

Không đủ căn cứ để áp dụng rõ mức medium hoặc cao hơn: có quan sát file_created, http_post và http_file_transfer trong cùng ngữ cảnh, nhưng chưa có bằng chứng nguồn về việc dữ liệu đã được nhận/lưu bền vững ở đích hoặc về tính trái phép; các raw_log fileinfo còn cho thấy stored=false.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST tới /upload và các sự kiện http_file_transfer cho thấy một ứng viên phù hợp với T1048.003, nhưng nguồn evidence chưa xác nhận việc truyền đã thành công theo nghĩa nhận/lưu bền vững ở đích hoặc tính trái phép; raw_log fileinfo còn hiển thị stored=false.

## Recommendations

- Xác minh log phía đích và trạng thái lưu trữ của /upload để kiểm tra liệu tệp có được nhận và ghi bền vững hay không.
- Đối chiếu ngữ cảnh nghiệp vụ/ủy quyền của lưu lượng POST /upload trước khi kết luận hành vi exfiltration.

## Giới hạn của báo cáo

- Chỉ sử dụng source_events của incident hiện tại; knowledge_context và metadata tương quan không phải bằng chứng incident.
- Temporal/content match không tự chứng minh causation hay việc nhận/lưu bền vững ở đích.
- Chưa có bằng chứng về ủy quyền, nội dung hoặc tác động nghiêm trọng trong context hiện có.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
