# Điều tra INC-BLIND-0011

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T01:24:38.979106+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T21:19:41.993218+00:00 → 2026-10-09T21:22:33.293645+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:19:41.993218+00:00 — http_file_transfer — EVT-BLIND-0011-000001
- 2026-10-09T21:22:33.293645+00:00 — http_post — EVT-BLIND-0011-000002

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0011-0002: General Incident Triage
- KB-BLIND-0011-0001: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Context có hai Suricata observations: http_file_transfer và HTTP POST /upload từ 192.168.186.186:59522 tới 192.168.186.185:8080, cùng flow_id. Fileinfo ghi state=CLOSED, size=89 và stored=false ở sensor; context không có source-side file_created hoặc log server phía nhận. Chưa đủ bằng chứng về durable receipt, authorization hay nội dung dữ liệu để kết luận exfiltration thành công/trái phép.

### F001

Suricata ghi nhận http_file_transfer trên /upload từ 192.168.186.186:59522 tới 192.168.186.185:8080. Raw log ghi fileinfo state=CLOSED, size=89 và stored=false; stored=false mô tả sensor không lưu bản sao file, không xác định server đích có lưu nội dung hay không.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0011-000001 / security_event_type: http_file_transfer
- EVT-BLIND-0011-000001 / src_ip: 192.168.186.186
- EVT-BLIND-0011-000001 / dst_ip: 192.168.186.185
- EVT-BLIND-0011-000001 / src_port: 59522
- EVT-BLIND-0011-000001 / dst_port: 8080
- EVT-BLIND-0011-000001 / http_url: /upload
- EVT-BLIND-0011-000001 / flow_id: 469439295114597
- EVT-BLIND-0011-000001 / raw_log: &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59522, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080
- EVT-BLIND-0011-000001 / raw_log: &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0

### F002

Suricata ghi nhận HTTP POST /upload từ 192.168.186.186:59522 tới 192.168.186.185:8080, dùng HTTP/1.1 và user-agent curl/8.17.0. Đây là quan sát về request HTTP, không tự xác nhận server đã lưu nội dung hoặc mục đích/ủy quyền của request.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0011-000002 / security_event_type: http_post
- EVT-BLIND-0011-000002 / src_ip: 192.168.186.186
- EVT-BLIND-0011-000002 / dst_ip: 192.168.186.185
- EVT-BLIND-0011-000002 / src_port: 59522
- EVT-BLIND-0011-000002 / dst_port: 8080
- EVT-BLIND-0011-000002 / http_url: /upload
- EVT-BLIND-0011-000002 / flow_id: 469439295114597
- EVT-BLIND-0011-000002 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0

### F003

Hai source events 000001 (fileinfo) và 000002 (HTTP POST) cùng flow_id 469439295114597; đây là liên hệ cùng flow, không tự chứng minh receiver receipt hoặc exfiltration thành công.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0011-000001 / flow_id: 469439295114597
- EVT-BLIND-0011-000001 / security_event_type: http_file_transfer
- EVT-BLIND-0011-000002 / flow_id: 469439295114597
- EVT-BLIND-0011-000002 / security_event_type: http_post

### F004

Hai Suricata event cho thấy POST /upload và fileinfo cùng flow; fileinfo ghi state=CLOSED và stored=false ở sensor. Context không có source-side file_created event hoặc log server phía nhận, nên chưa đủ căn cứ kết luận dữ liệu đã được lưu bền hay chuyển trái phép.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0011-000001 / flow_id: 469439295114597
- EVT-BLIND-0011-000001 / security_event_type: http_file_transfer
- EVT-BLIND-0011-000002 / flow_id: 469439295114597
- EVT-BLIND-0011-000002 / security_event_type: http_post
- EVT-BLIND-0011-000001 / raw_log: &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0
- EVT-BLIND-0011-000002 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0
- Cần bổ sung: Log/confirmation từ server hoặc ứng dụng phía nhận về việc tiếp nhận và lưu bền nội dung.
- Cần bổ sung: Source-side file/process evidence để xác định file nào được gửi và process nào khởi tạo request.
- Cần bổ sung: Ngữ cảnh authorization, business purpose và độ nhạy của nội dung.

## Severity đề xuất

insufficient_evidence

Hai Suricata events xác nhận HTTP POST/fileinfo cùng flow, nhưng không có source-side file/process context, receiver confirmation, authorization hay phân loại nội dung. Chưa đủ cơ sở đánh giá impact hoặc xếp mức severity cho exfiltration.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST/fileinfo trên cùng flow là tín hiệu cần xem xét, nhưng T1048.003 mô tả exfiltration qua giao thức không mã hóa ngoài kênh C2. Hai events chưa xác nhận data theft, tính trái phép hoặc flow không phải C2; mapping chưa được xác nhận.

## Recommendations

- Đối chiếu HTTP flow với log server/ứng dụng phía nhận để xác minh trạng thái tiếp nhận và durable receipt cho /upload.
- Thu thập source-side file/process context và kiểm tra authorization, business purpose cùng độ nhạy dữ liệu trước khi đánh giá exfiltration.

## Giới hạn của báo cáo

- Context chỉ có hai Suricata events; không có Wazuh file_created event hoặc process/user attribution.
- Suricata stored=false mô tả trạng thái lưu của sensor, không trạng thái lưu ở server đích.
- Cùng flow và HTTP POST không tự xác nhận receiver receipt, tính trái phép hoặc exfiltration thành công.
- Không có log phía nhận, authorization/business purpose hoặc phân loại độ nhạy dữ liệu.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
