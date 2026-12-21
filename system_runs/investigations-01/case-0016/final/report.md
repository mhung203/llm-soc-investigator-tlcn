# Điều tra INC-BLIND-0016

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T01:01:39.099737+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T22:02:17.029000+00:00 → 2026-10-09T22:02:17.297423+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0016-000001, EVT-BLIND-0016-000005
- content_match: EVT-BLIND-0016-000002, EVT-BLIND-0016-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:02:17.029000+00:00 — file_created — EVT-BLIND-0016-000001, EVT-BLIND-0016-000002
- 2026-10-09T22:02:17.297098+00:00 — http_file_transfer — EVT-BLIND-0016-000003
- 2026-10-09T22:02:17.297423+00:00 — http_file_transfer — EVT-BLIND-0016-000006
- 2026-10-09T22:02:17.297423+00:00 — http_post — EVT-BLIND-0016-000005
- 2026-10-09T22:02:17.297423+00:00 — http_post_context_alert — EVT-BLIND-0016-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0016-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0016-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Nội dung sau quyết định Analyst

Wazuh ghi nhận file_created; alerts/archive là hai bản ghi trùng của cùng một quan sát. Suricata ghi nhận HTTP POST /upload và fileinfo activity; hash của file_created khớp hash của POST body. Bằng chứng cho thấy nội dung trùng nhau trong các event, nhưng không xác định request có trái phép, dữ liệu có nhạy cảm, hoặc phía nhận đã lưu bền hay chưa; chưa đủ căn cứ kết luận exfiltration trái phép/thành công ở phía nhận.

### F001

Wazuh ghi nhận file_created cho /home/kali/exfil-lab/RUN-BLIND-0016-0001.txt. Event 000001 (alerts) và 000002 (archives) có cùng timestamp và raw_log, nên là hai bản ghi của cùng một quan sát, không phải bằng chứng về hai lần tạo file độc lập.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0016-000001 / security_event_type: file_created
- EVT-BLIND-0016-000001 / event_type: wazuh_alert
- EVT-BLIND-0016-000002 / event_type: wazuh_archive
- EVT-BLIND-0016-000001 / timestamp: 2026-10-09T22:02:17.029000+00:00
- EVT-BLIND-0016-000002 / timestamp: 2026-10-09T22:02:17.029000+00:00
- EVT-BLIND-0016-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0016-0001.txt&#x27; added
- EVT-BLIND-0016-000002 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0016-0001.txt&#x27; added

### F002

Suricata ghi nhận HTTP POST tới /upload từ 192.168.186.186:40362 đến 192.168.186.185:8081; HTTP record có status 200 và length 9. Đây là quan sát HTTP, không tự xác định tính hợp lệ hoặc mục đích của request.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0016-000005 / security_event_type: http_post
- EVT-BLIND-0016-000005 / src_ip: 192.168.186.186
- EVT-BLIND-0016-000005 / dst_ip: 192.168.186.185
- EVT-BLIND-0016-000005 / src_port: 40362
- EVT-BLIND-0016-000005 / dst_port: 8081
- EVT-BLIND-0016-000005 / http_url: /upload
- EVT-BLIND-0016-000005 / flow_id: 1868722627771304
- EVT-BLIND-0016-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9

### F003

Suricata ghi nhận fileinfo event từ 192.168.186.186:40362 đến 192.168.186.185:8081 với size 89, state CLOSED và stored=false. stored=false là trạng thái lưu của sensor, không cho biết server nhận đã hoặc chưa lưu nội dung.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0016-000003 / security_event_type: http_file_transfer
- EVT-BLIND-0016-000003 / src_ip: 192.168.186.186
- EVT-BLIND-0016-000003 / dst_ip: 192.168.186.185
- EVT-BLIND-0016-000003 / src_port: 40362
- EVT-BLIND-0016-000003 / dst_port: 8081
- EVT-BLIND-0016-000003 / flow_id: 1868722627771304
- EVT-BLIND-0016-000003 / raw_log: &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 40362, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081
- EVT-BLIND-0016-000003 / raw_log: &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89

### F004

Wazuh file_created event 000001 và Suricata HTTP POST event 000005 có matching full-content hash. Đây là bằng chứng hai event ghi nhận nội dung giống nhau; riêng content match không chứng minh tiến trình đã đọc file để tạo request, tính trái phép hay durable receipt ở phía nhận.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0016-000001 / security_event_type: file_created
- EVT-BLIND-0016-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0016-0001.txt&#x27; added
- EVT-BLIND-0016-000005 / security_event_type: http_post
- EVT-BLIND-0016-000005 / flow_id: 1868722627771304
- EVT-BLIND-0016-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9

### F005

HTTP POST /upload và fileinfo được quan sát trong flow liên quan, với HTTP status 200. Dù nội dung event details cho thấy body hash khớp file_created, các bản ghi chưa xác định request có được cho phép hay không, file có dữ liệu nhạy cảm hay không, hoặc server đã lưu bền nội dung; chưa đủ căn cứ kết luận exfiltration trái phép/thành công ở phía nhận.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0016-000003 / flow_id: 1868722627771304
- EVT-BLIND-0016-000005 / flow_id: 1868722627771304
- EVT-BLIND-0016-000005 / security_event_type: http_post
- EVT-BLIND-0016-000006 / security_event_type: http_file_transfer
- EVT-BLIND-0016-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9
- EVT-BLIND-0016-000006 / raw_log: &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0
- Cần bổ sung: Ngữ cảnh nghiệp vụ/authorization cho HTTP POST tới /upload.
- Cần bổ sung: Phân loại độ nhạy của nội dung được gửi.
- Cần bổ sung: Log phía nhận xác nhận durable receipt hoặc lưu trữ nội dung.

## Severity đề xuất

insufficient_evidence

Content match giữa file_created và POST body cùng HTTP status 200 hỗ trợ việc cùng nội dung xuất hiện trong request; tuy nhiên authorization, độ nhạy dữ liệu và tác động phía nhận chưa xác định. Chưa đủ cơ sở phân loại mức severity của hành vi exfiltration.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST và matching file content được quan sát, nhưng T1048.003 là exfiltration qua giao thức không mã hóa ngoài kênh C2. Event hiện có chưa xác nhận data theft, authorization, hoặc việc HTTP flow không phải C2; giữ mapping ở mức ứng viên chưa xác nhận.

## Recommendations

- Đối chiếu flow_id 1868722627771304 với log ứng dụng/server phía nhận để xác minh xử lý và lưu trữ nội dung; kiểm tra authorization và ngữ cảnh nghiệp vụ.
- Xác minh nguồn gốc, độ nhạy của file và process/user khởi tạo HTTP POST trước khi đánh giá tác động.
- Bảo toàn PCAP, HTTP metadata và file metadata để hỗ trợ xác minh end-to-end và review quan hệ giữa các event.

## Giới hạn của báo cáo

- Wazuh alerts và archives có cùng raw_log, timestamp và file path; không tính là hai lần tạo file độc lập.
- Matching full-content hash xác nhận nội dung giống nhau trong hai event, nhưng không tự chứng minh file được đọc để tạo request hoặc quan hệ nhân quả.
- Source events không xác định process/user khởi tạo request, authorization, hay business purpose.
- Suricata ghi stored=false; trạng thái này không xác định việc lưu trữ trên endpoint nhận.
- HTTP status 200 không tự chứng minh durable receipt hoặc exfiltration trái phép.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
