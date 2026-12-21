# Điều tra INC-BLIND-0022

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T22:04:04.794000+00:00 → 2026-10-09T22:04:05.086675+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0022-000001, EVT-BLIND-0022-000005
- content_match: EVT-BLIND-0022-000002, EVT-BLIND-0022-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:04:04.794000+00:00 — file_created — EVT-BLIND-0022-000001, EVT-BLIND-0022-000002
- 2026-10-09T22:04:05.086133+00:00 — http_file_transfer — EVT-BLIND-0022-000003
- 2026-10-09T22:04:05.086675+00:00 — http_file_transfer — EVT-BLIND-0022-000006
- 2026-10-09T22:04:05.086675+00:00 — http_post — EVT-BLIND-0022-000005
- 2026-10-09T22:04:05.086675+00:00 — http_post_context_alert — EVT-BLIND-0022-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0022-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0022-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Đề xuất LLM — cần Analyst xem xét

Các findings ghi nhận một sự kiện file_created, một http_post và một http_file_transfer trên cùng flow; tuy nhiên chưa đủ bằng chứng để kết luận việc chuyển tải là exfiltration thành công.

### F001

EVT-BLIND-0022-000001 có security_event_type là file_created.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0022-000001 / security_event_type: file_created

### F002

EVT-BLIND-0022-000005 có security_event_type là http_post.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0022-000005 / security_event_type: http_post

### F003

EVT-BLIND-0022-000006 có security_event_type là http_file_transfer.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0022-000006 / security_event_type: http_file_transfer

### F004

EVT-BLIND-0022-000003, EVT-BLIND-0022-000005 và EVT-BLIND-0022-000006 cùng có flow_id 1272344950948545.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0022-000003 / flow_id: 1272344950948545
- EVT-BLIND-0022-000005 / flow_id: 1272344950948545
- EVT-BLIND-0022-000006 / flow_id: 1272344950948545

### F005

Chưa thể kết luận việc chuyển tải HTTP này là exfiltration thành công; các quan sát hiện có chỉ cho thấy POST /upload nhận HTTP status 200 và fileinfo state CLOSED/stored false.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0022-000005 / raw_log: &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EVT-BLIND-0022-000006 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Xác nhận phía đích hoặc ứng dụng rằng tệp đã được nhận và/hoặc lưu bền.
- Cần bổ sung: Bằng chứng bổ sung về tính hợp lệ/ủy quyền của chuyển tải để loại trừ transfer hợp lệ.

## Severity đề xuất

medium

Có bằng chứng về file_created và chuỗi HTTP POST/http_file_transfer trên cùng flow_id 1272344950948545; phản hồi HTTP 200 và trạng thái fileinfo CLOSED/stored false cho thấy có chuyển tải dữ liệu qua HTTP, nhưng source evidence chưa xác nhận việc nhận/lưu ở đích hay tính trái phép của chuyển tải.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Quan sát được HTTP POST /upload và http_file_transfer trên cùng flow, nên kỹ thuật exfiltration over unencrypted non-C2 protocol là ứng viên phù hợp; tuy nhiên chưa có bằng chứng phía đích/ủy quyền để xác nhận exfiltration thành công.

## Recommendations

- Xác minh log phía đích và ứng dụng để tìm bằng chứng nhận/lưu bền file, rồi đối chiếu với các sự kiện HTTP trên cùng flow.
- Đối chiếu metadata HTTP/file/pcap với kiểm soát vận hành bình thường trước khi quyết định containment.

## Giới hạn của báo cáo

- Content match hoặc temporal proximity trong context không tự chứng minh quan hệ nhân quả hoặc exfiltration thành công.
- Không có bằng chứng source-side hoặc receiver-side xác nhận file đã được nhận/lưu bền ở đích.
- Kết luận chỉ giới hạn ở các sự kiện và trường đã được trích; không có user/identity được xác minh.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
