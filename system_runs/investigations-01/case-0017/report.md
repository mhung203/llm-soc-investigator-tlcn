# Điều tra INC-BLIND-0017

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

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

## Đề xuất LLM — cần Analyst xem xét

Các findings cho thấy hai bản ghi file_created có cùng raw_log cho cùng một file, và các sự kiện HTTP liên quan cùng một flow_id ghi nhận POST /upload, fileinfo và một alert thông tin. Tuy nhiên, dữ liệu hiện có chưa đủ để kết luận đây là chuyển dữ liệu trái phép thành công.

### F001

EVT-BLIND-0017-000001 và EVT-BLIND-0017-000002 có cùng raw_log, đều ghi nhận file &#x27;/home/kali/exfil-lab/RUN-BLIND-0017-0001.txt&#x27; added.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0017-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0017-0001.txt&#x27; added
Mode: realtime

- EVT-BLIND-0017-000002 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0017-0001.txt&#x27; added
Mode: realtime


### F002

EVT-BLIND-0017-000003, EVT-BLIND-0017-000004, EVT-BLIND-0017-000005 và EVT-BLIND-0017-000006 có cùng flow_id 1184517158803135.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0017-000003 / flow_id: 1184517158803135
- EVT-BLIND-0017-000004 / flow_id: 1184517158803135
- EVT-BLIND-0017-000005 / flow_id: 1184517158803135
- EVT-BLIND-0017-000006 / flow_id: 1184517158803135

### F003

EVT-BLIND-0017-000005 được phân loại là http_post.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0017-000005 / security_event_type: http_post

### F004

EVT-BLIND-0017-000003 được phân loại là http_file_transfer.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0017-000003 / security_event_type: http_file_transfer

### F005

EVT-BLIND-0017-000004 được phân loại là http_post_context_alert.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0017-000004 / security_event_type: http_post_context_alert

### F006

EVT-BLIND-0017-000006 được phân loại là http_file_transfer.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0017-000006 / security_event_type: http_file_transfer

### F007

Chưa thể xác định chuỗi HTTP này là chuyển dữ liệu trái phép thành công.

Trạng thái kiểm tra: Validator: invalid — LLM đề xuất: insufficient_evidence; finding chưa được xác nhận

- EVT-BLIND-0017-000005 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:35.205188+0700&quot;, &quot;flow_id&quot;: 1184517158803135, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 58666, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EVT-BLIND-0017-000006 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:35.205188+0700&quot;, &quot;flow_id&quot;: 1184517158803135, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 58666, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Bản ghi phía máy chủ/bên nhận xác nhận đã nhận và lưu file.
- Cần bổ sung: Thông tin ủy quyền hoặc xác nhận hợp lệ cho hành động upload.
- Cần bổ sung: Bằng chứng bổ sung cho thấy dữ liệu đã ra ngoài phạm vi kiểm soát của nguồn.

## Severity đề xuất

insufficient_evidence

Dữ liệu hiện có chủ yếu là các quan sát file_created trùng raw_log và chuỗi HTTP/fileinfo cùng flow_id, nhưng chưa có xác nhận phía nhận, tính trái phép hoặc việc truyền đã hoàn tất theo cách cho phép kết luận medium/high. Vì vậy chưa đủ căn cứ để xếp mức cao hơn.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Các sự kiện HTTP cùng flow_id ghi nhận POST /upload và fileinfo trên HTTP không mã hóa, nên đây là ứng viên phù hợp cho Exfiltration Over Unencrypted Non-C2 Protocol. Tuy nhiên, `stored=false`, alert chỉ mang tính thông tin và không có xác nhận phía nhận hay bằng chứng quyền hạn/ủy quyền, nên chưa đủ để khẳng định kỹ thuật đã xảy ra.

## Recommendations

- Xác minh log phía máy chủ/đích /upload để xem file có được nhận và lưu bền hay không.
- Đối chiếu log ứng dụng và web server với flow_id 1184517158803135 để xác nhận đây là request/response hợp lệ hay hoạt động truyền dữ liệu đáng ngờ.
- Lưu giữ pcap, raw HTTP và metadata fileinfo để SOC Analyst review trước khi kết luận về T1048.003.

## Giới hạn của báo cáo

- Không có log phía bên nhận hoặc xác nhận lưu bền để chứng minh chuyển giao thành công.
- Quan sát cùng flow_id, same_content hoặc alert thông tin không tự chứng minh quan hệ nhân quả hay exfiltration trái phép.
- Kết luận phải giới hạn trong source evidence hiện có; knowledge context chỉ dùng làm hướng dẫn điều tra, không phải bằng chứng incident.

## Kết quả validator

Trạng thái: invalid

- raw_log_excerpt_mismatch tại /findings/6/evidence/1/observed_value: Expected a nonempty verbatim raw_log excerpt.

Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
