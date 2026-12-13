# Điều tra INC-EX-126a741cd41ae18b

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:01:41.412016+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EX-002:alerts.json:1, EX-002:suricata_eve.json:3
- content_match: EX-002:archives.json:1, EX-002:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EX-002:alerts.json:1, EX-002:archives.json:1
- 2026-10-09T22:01:41.411825+00:00 — http_file_transfer — EX-002:suricata_eve.json:1
- 2026-10-09T22:01:41.412016+00:00 — http_file_transfer — EX-002:suricata_eve.json:4
- 2026-10-09T22:01:41.412016+00:00 — http_post — EX-002:suricata_eve.json:3
- 2026-10-09T22:01:41.412016+00:00 — http_post_context_alert — EX-002:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Đề xuất LLM — cần Analyst xem xét

Có một sự kiện file_created, các sự kiện Suricata HTTP được liên kết cùng một flow_id, và vẫn chưa đủ căn cứ để xác nhận dữ liệu đã được chuyển thành công hoặc được ủy quyền. Vì vậy, chưa thể kết luận exfiltration thành công.

### F001

Sự kiện được phân loại là file_created.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-002:alerts.json:1 / security_event_type: file_created
- EX-002:archives.json:1 / security_event_type: file_created

### F002

Sự kiện được phân loại là http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-002:suricata_eve.json:3 / security_event_type: http_post

### F003

Bốn sự kiện Suricata trong timeline cùng có flow_id 587510258676591.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-002:suricata_eve.json:1 / flow_id: 587510258676591
- EX-002:suricata_eve.json:2 / flow_id: 587510258676591
- EX-002:suricata_eve.json:3 / flow_id: 587510258676591
- EX-002:suricata_eve.json:4 / flow_id: 587510258676591

### F004

Chưa thể xác định việc truyền dữ liệu qua HTTP đã hoàn tất và được lưu bền ở đích.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-002:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:01:41.412016+0700&quot;, &quot;flow_id&quot;: 587510258676591, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 49286, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EX-002:suricata_eve.json:4 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:01:41.412016+0700&quot;, &quot;flow_id&quot;: 587510258676591, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 49286, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Cần xác minh phía nhận/receiver confirmation hoặc log ứng dụng đích cho thấy dữ liệu đã được chấp nhận và lưu bền.
- Cần bổ sung: Cần bằng chứng ủy quyền hoặc bối cảnh sử dụng hợp lệ cho giao dịch HTTP này.
- Cần bổ sung: Cần dữ liệu phía đích bổ sung để xác nhận chuyển giao thành công thay vì chỉ là quan sát cùng flow.

## Severity đề xuất

insufficient_evidence

Có file_created và các bản ghi Suricata HTTP trên cùng flow_id 587510258676591, nhưng context và evidence đều không xác minh độc lập việc dữ liệu đã được nhận/lưu bền ở đích hoặc được ủy quyền; do đó chưa đủ căn cứ để nâng lên medium, high hay critical.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Quan sát phù hợp để xem xét kỹ thuật Exfiltration Over Unencrypted Non-C2 Protocol vì có HTTP POST và các bản ghi file-related cùng flow, nhưng chưa có bằng chứng độc lập về transfer thành công, receiver confirmation hoặc ủy quyền nên chưa thể đánh giá supported.

## Recommendations

- Đối chiếu log phía nhận hoặc log ứng dụng đích để xác minh dữ liệu đã được chấp nhận, lưu bền và có quyền truy cập hợp lệ hay không.
- Bảo toàn và review pcap, Suricata và Wazuh artifacts để xác minh tính nhất quán của cùng flow và các quan sát liên quan.
- Xác nhận với chủ hệ thống hoặc chính sách vận hành liệu giao dịch HTTP này có nằm trong hoạt động được phép hay không.

## Giới hạn của báo cáo

- HTTP POST và các bản ghi Suricata liên quan không tự chứng minh exfiltration thành công.
- FIM chỉ được ghép bằng host và thời gian; file-content identity và receiver-side receipt không được xác minh độc lập.
- Clock synchronization và sensor latency chưa được xác minh.
- Không có dữ liệu ủy quyền hoặc phê duyệt từ phía hệ thống đích.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
