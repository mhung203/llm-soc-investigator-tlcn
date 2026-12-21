# Điều tra INC-BLIND-0022

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T01:18:58.398573+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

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

## Nội dung sau quyết định Analyst

Wazuh ghi nhận file_created; alerts/archive là hai bản ghi trùng của cùng một quan sát. Suricata ghi nhận HTTP POST /upload với status 200 và fileinfo events cùng flow. Hash của file_created khớp POST body, xác nhận nội dung trùng giữa hai event. Chưa có căn cứ về authorization, độ nhạy dữ liệu hoặc durable receipt phía nhận để kết luận exfiltration trái phép/thành công.

### F001

Wazuh ghi nhận file_created cho /home/kali/exfil-lab/RUN-BLIND-0022-0001.txt. Event 000001 (alerts) và 000002 (archives) có cùng timestamp và raw_log, nên là hai bản ghi của cùng một quan sát, không phải bằng chứng về hai lần tạo file độc lập.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0022-000001 / security_event_type: file_created
- EVT-BLIND-0022-000001 / event_type: wazuh_alert
- EVT-BLIND-0022-000002 / event_type: wazuh_archive
- EVT-BLIND-0022-000001 / timestamp: 2026-10-09T22:04:04.794000+00:00
- EVT-BLIND-0022-000002 / timestamp: 2026-10-09T22:04:04.794000+00:00
- EVT-BLIND-0022-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0022-0001.txt&#x27; added
- EVT-BLIND-0022-000002 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0022-0001.txt&#x27; added

### F002

Suricata ghi nhận HTTP POST /upload từ 192.168.186.186:45952 tới 192.168.186.185:8081; HTTP transaction có status 200 và length 9. Đây là request/response HTTP được ghi nhận, không tự xác định tính hợp lệ hoặc mục đích của việc gửi dữ liệu.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0022-000005 / security_event_type: http_post
- EVT-BLIND-0022-000005 / src_ip: 192.168.186.186
- EVT-BLIND-0022-000005 / dst_ip: 192.168.186.185
- EVT-BLIND-0022-000005 / src_port: 45952
- EVT-BLIND-0022-000005 / dst_port: 8081
- EVT-BLIND-0022-000005 / http_url: /upload
- EVT-BLIND-0022-000005 / flow_id: 1272344950948545
- EVT-BLIND-0022-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9

### F003

Suricata fileinfo event 000006 theo chiều từ 192.168.186.185:8081 về 192.168.186.186:45952 ghi state CLOSED, stored=false và size 9. stored=false là trạng thái lưu của sensor, không xác định server đích có lưu nội dung hay không.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0022-000006 / security_event_type: http_file_transfer
- EVT-BLIND-0022-000006 / src_ip: 192.168.186.185
- EVT-BLIND-0022-000006 / dst_ip: 192.168.186.186
- EVT-BLIND-0022-000006 / src_port: 8081
- EVT-BLIND-0022-000006 / dst_port: 45952
- EVT-BLIND-0022-000006 / flow_id: 1272344950948545
- EVT-BLIND-0022-000006 / raw_log: &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 45952
- EVT-BLIND-0022-000006 / raw_log: &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0

### F004

Suricata fileinfo/HTTP events 000003, 000005 và 000006 cùng có flow_id 1272344950948545. Đây là quan sát cùng flow; không tự chứng minh request được cho phép hay receiver đã lưu bền dữ liệu.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0022-000003 / flow_id: 1272344950948545
- EVT-BLIND-0022-000003 / security_event_type: http_file_transfer
- EVT-BLIND-0022-000005 / flow_id: 1272344950948545
- EVT-BLIND-0022-000005 / security_event_type: http_post
- EVT-BLIND-0022-000006 / flow_id: 1272344950948545
- EVT-BLIND-0022-000006 / security_event_type: http_file_transfer

### F005

HTTP POST có status 200 và fileinfo được ghi nhận trong cùng flow; dù nội dung POST body khớp file_created, source events chưa xác định authorization/business purpose, độ nhạy dữ liệu hoặc durable receipt phía nhận. Chưa đủ căn cứ kết luận exfiltration trái phép/thành công ở phía nhận.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0022-000001 / security_event_type: file_created
- EVT-BLIND-0022-000003 / flow_id: 1272344950948545
- EVT-BLIND-0022-000005 / flow_id: 1272344950948545
- EVT-BLIND-0022-000005 / security_event_type: http_post
- EVT-BLIND-0022-000006 / security_event_type: http_file_transfer
- EVT-BLIND-0022-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9
- EVT-BLIND-0022-000006 / raw_log: &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0
- Cần bổ sung: Ngữ cảnh authorization và business purpose của HTTP POST.
- Cần bổ sung: Bằng chứng về độ nhạy/phân loại dữ liệu được gửi.
- Cần bổ sung: Log server/ứng dụng phía nhận xác nhận durable receipt hoặc lưu trữ nội dung.

### F006

Wazuh file_created event 000001 và Suricata HTTP POST body trong event 000005 có cùng full-content SHA-256. Metadata xác nhận nội dung trùng khớp; content match không tự chứng minh process đã đọc file để tạo request hoặc việc truyền được cho phép.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0022-000001 / security_event_type: file_created
- EVT-BLIND-0022-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0022-0001.txt&#x27; added
- EVT-BLIND-0022-000005 / security_event_type: http_post
- EVT-BLIND-0022-000005 / flow_id: 1272344950948545
- EVT-BLIND-0022-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9

## Severity đề xuất

insufficient_evidence

Hash match và HTTP status 200 cho thấy nội dung trùng khớp xuất hiện trong request/response context, nhưng authorization, độ nhạy dữ liệu và durable receipt phía nhận chưa được xác định. Chưa đủ cơ sở xếp mức severity của hành vi exfiltration.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST và full-content match được quan sát, nhưng T1048.003 mô tả exfiltration qua giao thức không mã hóa ngoài kênh C2. Event hiện có chưa xác nhận data theft, tính trái phép hoặc flow không phải C2; mapping chưa được xác nhận.

## Recommendations

- Đối chiếu log ứng dụng/server phía nhận để xác minh xử lý request và durable receipt; kiểm tra authorization/business purpose trước khi phân loại exfiltration.
- Xác minh nguồn gốc, process khởi tạo POST và phân loại độ nhạy của file trước khi đánh giá tác động.
- Bảo toàn PCAP, HTTP metadata và file metadata; đối chiếu flow/content hash nhưng không suy diễn quan hệ nhân quả từ hash match đơn lẻ.

## Giới hạn của báo cáo

- Alerts và archives chứa cùng raw_log, timestamp và file path; không tính là hai lần tạo file độc lập.
- Full-content hash match xác nhận nội dung trùng giữa file metadata và POST body nhưng không tự chứng minh file được đọc để tạo request hoặc truyền trái phép.
- HTTP status 200 không tự chứng minh dữ liệu được lưu bền ở endpoint nhận.
- Suricata stored=false mô tả trạng thái lưu của sensor, không trạng thái lưu trữ phía nhận.
- Source events không xác định process/user, authorization, business purpose hoặc độ nhạy của dữ liệu.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
