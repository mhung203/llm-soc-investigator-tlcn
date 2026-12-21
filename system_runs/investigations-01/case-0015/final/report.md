# Điều tra INC-BLIND-0015

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:53:05.309881+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T22:01:59.092000+00:00 → 2026-10-09T22:01:59.372963+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0015-000001, EVT-BLIND-0015-000005
- content_match: EVT-BLIND-0015-000002, EVT-BLIND-0015-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:01:59.092000+00:00 — file_created — EVT-BLIND-0015-000001, EVT-BLIND-0015-000002
- 2026-10-09T22:01:59.372768+00:00 — http_file_transfer — EVT-BLIND-0015-000003
- 2026-10-09T22:01:59.372963+00:00 — http_file_transfer — EVT-BLIND-0015-000006
- 2026-10-09T22:01:59.372963+00:00 — http_post — EVT-BLIND-0015-000005
- 2026-10-09T22:01:59.372963+00:00 — http_post_context_alert — EVT-BLIND-0015-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0015-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0015-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Nội dung sau quyết định Analyst

Wazuh ghi nhận file_created cho RUN-BLIND-0015-0001.txt; alerts/archive là hai bản ghi trùng của cùng một quan sát. Suricata ghi nhận POST /upload và fileinfo events cùng flow_id, với HTTP status 200. Bằng chứng xác nhận hoạt động HTTP quan sát được nhưng chưa xác định tính trái phép, độ nhạy dữ liệu hay việc lưu bền ở máy nhận; chưa đủ căn cứ kết luận exfiltration thành công.

### F001

Wazuh ghi nhận file_created cho /home/kali/exfil-lab/RUN-BLIND-0015-0001.txt. Event 000001 (alerts) và 000002 (archives) có cùng timestamp và raw_log, nên đây là hai bản ghi của cùng một quan sát, không phải bằng chứng về hai lần tạo file độc lập.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0015-000001 / security_event_type: file_created
- EVT-BLIND-0015-000001 / event_type: wazuh_alert
- EVT-BLIND-0015-000002 / event_type: wazuh_archive
- EVT-BLIND-0015-000001 / timestamp: 2026-10-09T22:01:59.092000+00:00
- EVT-BLIND-0015-000002 / timestamp: 2026-10-09T22:01:59.092000+00:00
- EVT-BLIND-0015-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0015-0001.txt&#x27; added
- EVT-BLIND-0015-000002 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0015-0001.txt&#x27; added

### F002

Suricata ghi nhận HTTP POST tới /upload từ 192.168.186.186:51362 đến 192.168.186.185:8081; bản ghi HTTP có status 200 và length 9. Đây là bằng chứng về quan sát HTTP, không tự xác định tính hợp lệ hay mục đích của request.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0015-000005 / security_event_type: http_post
- EVT-BLIND-0015-000005 / src_ip: 192.168.186.186
- EVT-BLIND-0015-000005 / dst_ip: 192.168.186.185
- EVT-BLIND-0015-000005 / src_port: 51362
- EVT-BLIND-0015-000005 / dst_port: 8081
- EVT-BLIND-0015-000005 / http_url: /upload
- EVT-BLIND-0015-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9

### F003

Suricata có fileinfo event theo chiều từ 192.168.186.185:8081 về 192.168.186.186:51362; raw_log ghi state CLOSED, stored=false và size 9. stored=false mô tả trạng thái lưu file của sensor, không chứng minh máy nhận đã hoặc chưa lưu dữ liệu.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0015-000006 / security_event_type: http_file_transfer
- EVT-BLIND-0015-000006 / src_ip: 192.168.186.185
- EVT-BLIND-0015-000006 / dst_ip: 192.168.186.186
- EVT-BLIND-0015-000006 / src_port: 8081
- EVT-BLIND-0015-000006 / dst_port: 51362
- EVT-BLIND-0015-000006 / raw_log: &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 51362
- EVT-BLIND-0015-000006 / raw_log: &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9

### F004

Các HTTP POST và fileinfo events của Suricata mang cùng flow_id 1016371334322607; bản ghi POST có status 200. Đây là quan sát cùng một flow HTTP, không tự chứng minh exfiltration trái phép hay lưu bền ở máy nhận.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0015-000003 / flow_id: 1016371334322607
- EVT-BLIND-0015-000003 / security_event_type: http_file_transfer
- EVT-BLIND-0015-000005 / flow_id: 1016371334322607
- EVT-BLIND-0015-000005 / security_event_type: http_post
- EVT-BLIND-0015-000006 / flow_id: 1016371334322607
- EVT-BLIND-0015-000006 / security_event_type: http_file_transfer
- EVT-BLIND-0015-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9
- EVT-BLIND-0015-000006 / raw_log: &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0

## Severity đề xuất

insufficient_evidence

Có file_created và HTTP POST/fileinfo cùng flow, nhưng log không xác định mục đích hay authorization, độ nhạy dữ liệu, hoặc durable receipt ở phía nhận. Không đủ cơ sở xếp mức độ nghiêm trọng của hành vi exfiltration.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST over HTTP is observed, but T1048.003 concerns exfiltration over an unencrypted non-C2 protocol; events do not establish data theft or unauthorized non-C2 exfiltration. Keep this as an unconfirmed candidate.

## Recommendations

- Đối chiếu log ứng dụng/filesystem phía nhận để xác nhận kết quả lưu trữ; kiểm tra authorization và ngữ cảnh nghiệp vụ trước khi phân loại thành exfiltration.
- Rà soát tiến trình/người dùng khởi tạo HTTP POST và phân loại dữ liệu của file trước khi đánh giá tác động.

## Giới hạn của báo cáo

- Alerts và archives chứa cùng raw_log, timestamp và file path; không tính là hai lần tạo file độc lập.
- Source events không cung cấp process hoặc user khởi tạo HTTP POST và không có ngữ cảnh authorization/business purpose.
- Suricata ghi stored=false cho fileinfo; trường này không chứng minh trạng thái lưu trữ trên endpoint nhận.
- Không có log phía nhận để xác minh durable receipt; HTTP status 200 không tự chứng minh exfiltration trái phép.
- Thời điểm gần nhau hoặc nội dung tương tự không tự chứng minh quan hệ nhân quả.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
