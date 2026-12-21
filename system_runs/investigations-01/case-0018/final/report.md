# Điều tra INC-BLIND-0018

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:32:23.273732+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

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

## Nội dung sau quyết định Analyst

Wazuh alert/archive ghi nhận cùng một quan sát file_created cho /home/kali/exfil-lab/RUN-BLIND-0018-0001.txt. Bốn Suricata records thuộc flow_id 851141798510889, gồm POST /upload với HTTP status 200 và một alert informational ET INFO Python BaseHTTP ServerBanner. Capture metadata cho biết request body hoàn chỉnh có hash khớp file FIM; đây là content match, nhưng không chứng minh exfiltration trái phép hay lưu bền ở đích. Suricata fileinfo stored=false mô tả trạng thái sensor, không phải server.

### F001

Wazuh alert EVT-BLIND-0018-000001 và archive EVT-BLIND-0018-000002 có cùng raw_log và file hash cho file /home/kali/exfil-lab/RUN-BLIND-0018-0001.txt; đây là hai bản ghi của cùng một quan sát file_created, không phải hai lần tạo file độc lập.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0018-000001 / security_event_type: file_created
- EVT-BLIND-0018-000002 / security_event_type: file_created
- EVT-BLIND-0018-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0018-0001.txt&#x27; added
Mode: realtime

- EVT-BLIND-0018-000002 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0018-0001.txt&#x27; added
Mode: realtime


### F002

EVT-BLIND-0018-000005 có security_event_type là http_post.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0018-000005 / security_event_type: http_post

### F003

Bốn Suricata events EVT-BLIND-0018-000003, -000004, -000005 và -000006 cùng thuộc flow_id 851141798510889.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0018-000003 / flow_id: 851141798510889
- EVT-BLIND-0018-000004 / flow_id: 851141798510889
- EVT-BLIND-0018-000005 / flow_id: 851141798510889
- EVT-BLIND-0018-000006 / flow_id: 851141798510889

### F004

Suricata ghi nhận POST /upload với HTTP status 200; request body capture hoàn chỉnh có hash khớp file FIM. Tuy nhiên context không xác nhận quyền hạn hoặc lưu bền tại phía nhận, nên chưa đủ kết luận exfiltration trái phép thành công. Suricata fileinfo stored=false là trạng thái của sensor, không phải xác nhận server không lưu file.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0018-000001 / security_event_type: file_created
- EVT-BLIND-0018-000003 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:53.119340+0700&quot;, &quot;flow_id&quot;: 851141798510889, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 37594, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}
- EVT-BLIND-0018-000004 / signature: ET INFO Python BaseHTTP ServerBanner
- EVT-BLIND-0018-000005 / security_event_type: http_post
- EVT-BLIND-0018-000005 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:53.119920+0700&quot;, &quot;flow_id&quot;: 851141798510889, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 37594, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EVT-BLIND-0018-000006 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:53.119920+0700&quot;, &quot;flow_id&quot;: 851141798510889, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 37594, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Log phía nhận/ứng dụng xác nhận /upload đã nhận và lưu bền nội dung.
- Cần bổ sung: Ngữ cảnh nghiệp vụ và bằng chứng ủy quyền cho request từ nguồn tới đích.
- Cần bổ sung: Bằng chứng đây là một kênh non-C2 và nội dung được chuyển vượt phạm vi cho phép.

### F005

SHA-256 của file ghi nhận trong EVT-BLIND-0018-000001 khớp SHA-256 của HTTP request body hoàn chỉnh được capture cho EVT-BLIND-0018-000005.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0018-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0018-0001.txt&#x27; added
Mode: realtime

- EVT-BLIND-0018-000005 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:53.119920+0700&quot;, &quot;flow_id&quot;: 851141798510889, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 37594, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

insufficient_evidence

Capture metadata shows a complete HTTP request body with SHA-256 matching the local FIM file, but the source context does not establish authorization, data sensitivity, a non-C2 channel, or durable receiver-side storage. HTTP 200 and Suricata fileinfo stored=false do not resolve receiver persistence; severity for unauthorized exfiltration remains insufficient_evidence.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): The complete HTTP POST body hash matches the local FIM file, making T1048.003 a candidate for review. The relationship is a content match and context explicitly does not establish file transmission; there is no evidence of a non-C2 channel, unauthorized activity, or durable receipt, so the technique is not confirmed.

## Recommendations

- Đối chiếu log phía đích/ứng dụng liên quan đến /upload để xác minh server đã nhận và lưu bền dữ liệu hay chỉ trả response.
- Xác minh mục đích nghiệp vụ, authorization và vai trò của nguồn/đích trước khi phân loại request là exfiltration.
- Bảo toàn traffic.pcap, flow và file metadata; so sánh hash phía nhận nếu có trước khi ra quyết định containment.

## Giới hạn của báo cáo

- Wazuh alert/archive có raw_log và file hash giống nhau; đó là hai bản ghi của cùng một file_created observation.
- FIM file hash khớp HTTP request-body hash hoàn chỉnh; context phân loại mối liên hệ là content_match và supports_file_transmission=false, nên không suy ra quan hệ nhân quả hoặc transmission chỉ từ hash.
- HTTP status 200 là response observation, không xác nhận authorization hoặc durable receipt của ứng dụng đích.
- Suricata fileinfo stored=false mô tả trạng thái lưu file ở sensor, không cho biết server phía nhận có lưu file hay không.
- Chưa có ngữ cảnh về tính nhạy cảm, ủy quyền hoặc việc flow dùng kênh non-C2; knowledge documents chỉ là hướng dẫn, không phải incident evidence.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
