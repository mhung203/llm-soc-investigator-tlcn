# Điều tra INC-BLIND-0017

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:59:10.118487+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T22:02:34.932000+00:00 → 2026-10-09T22:02:35.205188+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0017-000001, EVT-BLIND-0017-000005
- content_match: EVT-BLIND-0017-000002, EVT-BLIND-0017-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:02:34.932000+00:00 — file_created — EVT-BLIND-0017-000001, EVT-BLIND-0017-000002
- 2026-10-09T22:02:35.205018+00:00 — http_file_transfer — EVT-BLIND-0017-000003
- 2026-10-09T22:02:35.205188+00:00 — http_file_transfer — EVT-BLIND-0017-000006
- 2026-10-09T22:02:35.205188+00:00 — http_post — EVT-BLIND-0017-000005
- 2026-10-09T22:02:35.205188+00:00 — http_post_context_alert — EVT-BLIND-0017-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0017-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0017-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Nội dung sau quyết định Analyst

Hai Wazuh records (alert và archive) có raw_log giống nhau về một file được thêm trên Linux-01; đây là hai bản ghi trùng nội dung, không chứng minh hai lần tạo file độc lập. Các Suricata events cùng flow_id ghi nhận POST /upload với HTTP status 200, fileinfo stored=false và một alert thông tin ET INFO Python BaseHTTP ServerBanner. Chưa đủ bằng chứng về ủy quyền, lưu bền phía nhận hoặc exfiltration trái phép thành công.

### F001

EVT-BLIND-0017-000001 và EVT-BLIND-0017-000002 có cùng raw_log, đều ghi nhận file &#x27;/home/kali/exfil-lab/RUN-BLIND-0017-0001.txt&#x27; added.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0017-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0017-0001.txt&#x27; added
Mode: realtime

- EVT-BLIND-0017-000002 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0017-0001.txt&#x27; added
Mode: realtime


### F002

EVT-BLIND-0017-000003, EVT-BLIND-0017-000004, EVT-BLIND-0017-000005 và EVT-BLIND-0017-000006 có cùng flow_id 1184517158803135.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0017-000003 / flow_id: 1184517158803135
- EVT-BLIND-0017-000004 / flow_id: 1184517158803135
- EVT-BLIND-0017-000005 / flow_id: 1184517158803135
- EVT-BLIND-0017-000006 / flow_id: 1184517158803135

### F003

EVT-BLIND-0017-000005 được phân loại là http_post.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0017-000005 / security_event_type: http_post

### F004

EVT-BLIND-0017-000003 được phân loại là http_file_transfer.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0017-000003 / security_event_type: http_file_transfer

### F005

EVT-BLIND-0017-000004 là bản ghi Suricata alert trên flow_id 1184517158803135, có chữ ký ET INFO Python BaseHTTP ServerBanner và severity 3.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0017-000004 / signature: ET INFO Python BaseHTTP ServerBanner
- EVT-BLIND-0017-000004 / flow_id: 1184517158803135
- EVT-BLIND-0017-000004 / severity: 3

### F006

EVT-BLIND-0017-000006 được phân loại là http_file_transfer.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0017-000006 / security_event_type: http_file_transfer

### F007

Các bản ghi cùng flow ghi nhận POST /upload với HTTP status 200 và fileinfo có stored=false; dữ liệu này chưa đủ xác định upload trái phép hoặc file được lưu bền phía nhận.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0017-000005 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:35.205188+0700&quot;, &quot;flow_id&quot;: 1184517158803135, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 58666, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EVT-BLIND-0017-000006 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:35.205188+0700&quot;, &quot;flow_id&quot;: 1184517158803135, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 58666, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Log ứng dụng hoặc phía nhận xác nhận nội dung upload đã được xử lý và lưu bền.
- Cần bổ sung: Bằng chứng về quyền hạn/ủy quyền và tính nhạy cảm của dữ liệu được gửi.
- Cần bổ sung: Bằng chứng cho thấy hoạt động truyền dữ liệu vượt ra ngoài phạm vi được phép.

## Severity đề xuất

insufficient_evidence

Các source events ghi nhận POST /upload với HTTP status 200, fileinfo stored=false, cùng một alert thông tin; hai Wazuh records về file có raw_log trùng nhau. Chưa có xác nhận lưu bền phía nhận, dữ liệu nhạy cảm hoặc hành động trái phép, nên chưa đủ căn cứ gán mức độ của một vụ exfiltration đã xác nhận.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP capture ghi nhận POST /upload trên HTTP không mã hóa, nhưng không có bằng chứng rằng dữ liệu nhạy cảm được chuyển trái phép hoặc lưu bền phía nhận; giữ T1048.003 ở mức ứng viên chưa đủ bằng chứng, không xác nhận kỹ thuật đã xảy ra.

## Recommendations

- Xác minh log ứng dụng/web server phía nhận đối với /upload để biết request được xử lý và file có được lưu bền hay không.
- Đối chiếu log ứng dụng, web server và flow_id 1184517158803135 để xác minh nguồn, mục đích và tính được phép của request.
- Bảo toàn traffic.pcap, raw HTTP và fileinfo metadata để SOC Analyst có thể xác minh nội dung, hướng truyền và kết quả phía nhận.

## Giới hạn của báo cáo

- Fileinfo có stored=false; không có log phía nhận hoặc xác nhận lưu bền trong context để chứng minh file đã được lưu.
- HTTP status 200 là quan sát về phản hồi, không tự xác nhận authorization, ý nghĩa nghiệp vụ hoặc việc exfiltration trái phép.
- Hai Wazuh records alert/archive có raw_log giống nhau; không xem chúng là hai lần tạo file độc lập hoặc bằng chứng liên kết nhân quả với flow HTTP.
- Cùng flow_id, cùng nội dung hoặc alert thông tin không tự chứng minh quan hệ nhân quả hay exfiltration trái phép.
- Kết luận giới hạn trong source Event ID được trích dẫn; knowledge context chỉ là hướng dẫn điều tra, không phải bằng chứng incident.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
