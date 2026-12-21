# Điều tra INC-BLIND-0012

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T01:07:10.809837+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T21:36:00.160887+00:00 → 2026-10-09T21:40:33.243364+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:36:00.160887+00:00 — http_file_transfer — EVT-BLIND-0012-000001
- 2026-10-09T21:40:33.243364+00:00 — http_post — EVT-BLIND-0012-000002

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0012-0002: General Incident Triage
- KB-BLIND-0012-0001: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Suricata ghi nhận fileinfo và HTTP POST /upload cùng flow_id 1384299605536744, từ 192.168.186.186:50674 đến 192.168.186.185:8080. Hai event xác nhận hoạt động HTTP được quan sát; stored=false là trạng thái lưu của sensor, không cho biết trạng thái phía nhận. Chưa có xác nhận receiver-side, authorization hoặc phân loại dữ liệu để kết luận exfiltration thành công.

### F001

Suricata ghi nhận http_file_transfer trên /upload từ 192.168.186.186:50674 đến 192.168.186.185:8080, với fileinfo size 89 và state CLOSED. Trường stored=false mô tả trạng thái lưu của sensor, không xác định việc server đích đã lưu dữ liệu.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0012-000001 / security_event_type: http_file_transfer
- EVT-BLIND-0012-000001 / src_ip: 192.168.186.186
- EVT-BLIND-0012-000001 / dst_ip: 192.168.186.185
- EVT-BLIND-0012-000001 / src_port: 50674
- EVT-BLIND-0012-000001 / dst_port: 8080
- EVT-BLIND-0012-000001 / http_url: /upload
- EVT-BLIND-0012-000001 / flow_id: 1384299605536744
- EVT-BLIND-0012-000001 / raw_log: &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 50674, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080
- EVT-BLIND-0012-000001 / raw_log: &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89

### F002

Suricata ghi nhận HTTP POST /upload từ 192.168.186.186:50674 tới 192.168.186.185:8080 qua HTTP/1.1, user-agent curl/8.17.0. Bản ghi này xác nhận request HTTP được quan sát, không xác nhận server đã lưu nội dung hoặc request có được cho phép hay không.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0012-000002 / security_event_type: http_post
- EVT-BLIND-0012-000002 / src_ip: 192.168.186.186
- EVT-BLIND-0012-000002 / dst_ip: 192.168.186.185
- EVT-BLIND-0012-000002 / src_port: 50674
- EVT-BLIND-0012-000002 / dst_port: 8080
- EVT-BLIND-0012-000002 / http_url: /upload
- EVT-BLIND-0012-000002 / flow_id: 1384299605536744
- EVT-BLIND-0012-000002 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;

### F003

Hai source events 000001 (fileinfo) và 000002 (HTTP POST) cùng có flow_id 1384299605536744; đây là mối liên hệ cùng flow, không tự chứng minh receipt hoặc exfiltration thành công.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0012-000001 / flow_id: 1384299605536744
- EVT-BLIND-0012-000001 / security_event_type: http_file_transfer
- EVT-BLIND-0012-000002 / flow_id: 1384299605536744
- EVT-BLIND-0012-000002 / security_event_type: http_post

### F004

Hai event HTTP cùng flow cho thấy hoạt động POST/fileinfo qua /upload, nhưng source logs hiện có không đủ để kết luận dữ liệu đã được nhận hoặc lưu bền ở đích, request có trái phép hay nội dung có nhạy cảm; chưa thể xác nhận exfiltration thành công.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0012-000001 / flow_id: 1384299605536744
- EVT-BLIND-0012-000001 / security_event_type: http_file_transfer
- EVT-BLIND-0012-000002 / flow_id: 1384299605536744
- EVT-BLIND-0012-000002 / security_event_type: http_post
- EVT-BLIND-0012-000001 / raw_log: &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0
- EVT-BLIND-0012-000002 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;
- Cần bổ sung: Xác nhận từ ứng dụng/server phía nhận rằng request được tiếp nhận và dữ liệu được lưu bền.
- Cần bổ sung: Log phía server cho biết request POST /upload được xử lý ra sao.
- Cần bổ sung: Ngữ cảnh authorization, mục đích nghiệp vụ và phân loại độ nhạy của dữ liệu.

## Severity đề xuất

insufficient_evidence

Chỉ có hai quan sát Suricata về HTTP fileinfo và POST cùng flow. Chưa có bằng chứng receiver-side, ngữ cảnh authorization hoặc độ nhạy dữ liệu để đánh giá tác động và phân loại severity của exfiltration.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST/fileinfo trên cùng flow là tín hiệu để xem xét, nhưng T1048.003 là exfiltration qua giao thức không mã hóa ngoài kênh C2. Hai source events chưa xác nhận data theft, mục đích trái phép hoặc rằng flow không phải C2; mapping chưa được xác nhận.

## Recommendations

- Đối chiếu flow_id 1384299605536744 với log server/ứng dụng phía nhận để xác minh request được xử lý và nội dung có được lưu hay không.
- Xác minh tính hợp lệ nghiệp vụ của POST /upload, nguồn gốc và độ nhạy dữ liệu trước khi phân loại sự việc.
- Bảo toàn source event và dữ liệu mạng liên quan để phục vụ đối chiếu đầu-cuối và review của Analyst.

## Giới hạn của báo cáo

- Context chỉ có hai Suricata event; không có log server/ứng dụng phía nhận hoặc tiến trình/người dùng khởi tạo request.
- Suricata ghi stored=false cho fileinfo; trường này không xác nhận trạng thái lưu trữ trên server đích.
- HTTP POST và cùng flow không tự chứng minh receiver receipt, tính trái phép hoặc exfiltration thành công.
- Chưa có bằng chứng về nội dung hoặc độ nhạy dữ liệu và authorization/business purpose.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
