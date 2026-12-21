# Điều tra INC-BLIND-0021

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:11:45.466717+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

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

## Nội dung sau quyết định Analyst

Wazuh alert/archive ghi nhận cùng một quan sát file_created cho /home/kali/exfil-lab/RUN-BLIND-0021-0001.txt. Bốn Suricata records thuộc flow_id 1534597800376920, trong đó có POST /upload với HTTP status 200; capture metadata cho biết request body hoàn chỉnh và hash khớp file FIM. Đây là content match, nhưng không tự chứng minh truyền trái phép hay lưu bền tại đích; Suricata fileinfo stored=false không phải trạng thái lưu phía nhận.

### F001

Wazuh alert EVT-BLIND-0021-000001 và archive EVT-BLIND-0021-000002 có cùng raw_log về file được thêm tại /home/kali/exfil-lab/RUN-BLIND-0021-0001.txt; đây là hai bản ghi của cùng một quan sát file_created, không phải hai lần tạo độc lập.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0021-000001 / security_event_type: file_created
- EVT-BLIND-0021-000002 / security_event_type: file_created
- EVT-BLIND-0021-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0021-0001.txt&#x27; added
Mode: realtime

- EVT-BLIND-0021-000002 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0021-0001.txt&#x27; added
Mode: realtime


### F002

Sự kiện EVT-BLIND-0021-000005 có security_event_type là http_post.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0021-000005 / security_event_type: http_post

### F003

Bốn Suricata events EVT-BLIND-0021-000003, -000004, -000005 và -000006 cùng mang flow_id 1534597800376920.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0021-000003 / flow_id: 1534597800376920
- EVT-BLIND-0021-000004 / flow_id: 1534597800376920
- EVT-BLIND-0021-000005 / flow_id: 1534597800376920
- EVT-BLIND-0021-000006 / flow_id: 1534597800376920

### F004

Capture ghi nhận POST /upload với HTTP status 200 và metadata của request body hoàn chỉnh có hash khớp file FIM; tuy nhiên chưa có bằng chứng về ủy quyền hoặc lưu bền phía nhận để kết luận exfiltration trái phép thành công. Suricata fileinfo stored=false mô tả trạng thái lưu file của sensor, không xác nhận trạng thái lưu phía nhận.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0021-000001 / security_event_type: file_created
- EVT-BLIND-0021-000003 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:47.115999+0700&quot;, &quot;flow_id&quot;: 1534597800376920, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 38740, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}
- EVT-BLIND-0021-000004 / signature: ET INFO Python BaseHTTP ServerBanner
- EVT-BLIND-0021-000005 / security_event_type: http_post
- EVT-BLIND-0021-000005 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:47.116813+0700&quot;, &quot;flow_id&quot;: 1534597800376920, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 38740, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EVT-BLIND-0021-000006 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:47.116813+0700&quot;, &quot;flow_id&quot;: 1534597800376920, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 38740, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Log phía nhận hoặc ứng dụng xác nhận request đã ghi file bền vững và trạng thái xử lý của /upload.
- Cần bổ sung: Ngữ cảnh nghiệp vụ và quyền hạn để xác định request có được cho phép hay không.
- Cần bổ sung: Bằng chứng về độ nhạy cảm của nội dung và việc dữ liệu đi ra ngoài phạm vi kiểm soát được phép.

### F005

SHA-256 của file ghi nhận trong EVT-BLIND-0021-000001 khớp SHA-256 của HTTP request body hoàn chỉnh được capture cho EVT-BLIND-0021-000005.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0021-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0021-0001.txt&#x27; added
Mode: realtime

- EVT-BLIND-0021-000005 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:47.116813+0700&quot;, &quot;flow_id&quot;: 1534597800376920, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 38740, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

insufficient_evidence

Capture metadata supports a complete HTTP request body whose SHA-256 matches the local FIM file, but the context does not establish whether the transfer was authorized, whether the data was sensitive, or whether the receiving application persisted it. HTTP 200 and Suricata fileinfo stored=false do not settle those questions, so severity for confirmed exfiltration remains insufficient_evidence.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Complete HTTP POST body metadata has a SHA-256 match to the local FIM file, making T1048.003 a candidate for review. The evidence does not establish unauthorized exfiltration, a non-C2 channel, or durable receiver-side storage; the technique is not confirmed.

## Recommendations

- Xác minh log phía đích và trạng thái ứng dụng/storage của /upload để biết request đã được nhận và lưu bền hay chưa.
- Đối chiếu chủ sở hữu nguồn, mục đích nghiệp vụ và quyền hạn của POST /upload trước khi phân loại transfer là trái phép.
- Bảo toàn traffic.pcap và HTTP/fileinfo metadata; đối chiếu request-body hash với log hoặc hash phía nhận nếu có.

## Giới hạn của báo cáo

- Wazuh alert và archive có raw_log/hash file giống nhau; chúng biểu diễn cùng một quan sát file_created, không phải hai lần tạo độc lập.
- FIM file hash trùng HTTP request-body hash hoàn chỉnh hỗ trợ content match; context relationship vẫn đánh dấu supports_file_transmission=false, nên không suy ra nhân quả hoặc exfiltration chỉ từ hash.
- HTTP status 200 là response observation, không tự xác nhận authorization hoặc durable receipt ở ứng dụng đích.
- Suricata fileinfo stored=false mô tả trạng thái lưu trữ của sensor, không cho biết server có lưu file hay không.
- Chưa có ngữ cảnh về tính nhạy cảm, mục đích nghiệp vụ hoặc quyền hạn; knowledge documents chỉ là hướng dẫn điều tra, không phải incident evidence.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
