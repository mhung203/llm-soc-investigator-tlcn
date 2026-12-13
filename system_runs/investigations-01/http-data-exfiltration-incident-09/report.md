# Điều tra INC-EX-4f92e456b8d111d1

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:02:17.029000+00:00 → 2026-10-09T22:03:11.141526+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-004:alerts.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-004:archives.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-005:alerts.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-005:archives.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-006:alerts.json:1, EX-007:suricata_eve.json:3
- content_mismatch: EX-006:archives.json:1, EX-007:suricata_eve.json:3
- content_match: EX-007:alerts.json:1, EX-007:suricata_eve.json:3
- content_match: EX-007:archives.json:1, EX-007:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:02:17.029000+00:00 — file_created — EX-004:alerts.json:1, EX-004:archives.json:1
- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:52.843000+00:00 — file_created — EX-006:alerts.json:1, EX-006:archives.json:1
- 2026-10-09T22:03:10.863000+00:00 — file_created — EX-007:alerts.json:1, EX-007:archives.json:1
- 2026-10-09T22:03:11.140813+00:00 — http_file_transfer — EX-007:suricata_eve.json:1
- 2026-10-09T22:03:11.141526+00:00 — http_file_transfer — EX-007:suricata_eve.json:4
- 2026-10-09T22:03:11.141526+00:00 — http_post — EX-007:suricata_eve.json:3
- 2026-10-09T22:03:11.141526+00:00 — http_post_context_alert — EX-007:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Đề xuất LLM — cần Analyst xem xét

Đã quan sát file_created cho EX-007.txt cùng các sự kiện HTTP POST và http_file_transfer trên /upload. Tuy nhiên, dữ liệu hiện có vẫn chưa đủ để kết luận exfiltration thành công hoặc trái phép.

### F001

Quan sát được sự kiện file_created đối với /home/kali/exfil-lab/EX-007.txt trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:alerts.json:1 / security_event_type: file_created
- EX-007:alerts.json:1 / host: Linux-01
- EX-007:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-007.txt&#x27; added
Mode: realtime


### F002

Quan sát được sự kiện http_post trên flow_id 168153952753815 tới /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:suricata_eve.json:3 / security_event_type: http_post
- EX-007:suricata_eve.json:3 / flow_id: 168153952753815
- EX-007:suricata_eve.json:3 / http_url: /upload
- EX-007:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.141526+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

### F003

Quan sát được sự kiện http_file_transfer trên flow_id 168153952753815 cho /upload với fileinfo size 89.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-007:suricata_eve.json:1 / flow_id: 168153952753815
- EX-007:suricata_eve.json:1 / http_url: /upload
- EX-007:suricata_eve.json:1 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.140813+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}

### F004

Chưa thể xác định rằng chuỗi file_created, HTTP POST và http_file_transfer này là exfiltration thành công hoặc trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-007:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-007.txt&#x27; added
Mode: realtime

- EX-007:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.141526+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EX-007:suricata_eve.json:1 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.140813+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Xác nhận phía nhận đã lưu hoặc tiếp nhận dữ liệu sau HTTP 200.
- Cần bổ sung: Xác nhận quyền/ủy quyền hoặc ngữ cảnh nghiệp vụ hợp lệ của POST /upload.
- Cần bổ sung: Bằng chứng trực tiếp nối file_created của EX-007.txt với payload HTTP ngoài content_match.

## Severity đề xuất

insufficient_evidence

Có bằng chứng về file_created, http_post và http_file_transfer trên /upload, nhưng chưa có xác nhận ủy quyền, receiver durable receipt, hay liên kết nhân quả trực tiếp giữa file và body HTTP. Theo rubric, chưa đủ căn cứ để áp dụng medium hoặc high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST /upload và http_file_transfer trên cùng luồng phù hợp với quan sát ứng viên của kỹ thuật Exfiltration Over Unencrypted Non-C2 Protocol, nhưng chưa có bằng chứng xác nhận dữ liệu đã được chuyển ra ngoài một cách trái phép hoặc được phía nhận lưu bền vững.

## Recommendations

- Xác minh với chủ hệ thống xem lưu lượng POST /upload và dịch vụ đích có phải là hành vi hợp lệ hay không, đồng thời thu thập xác nhận về phía nhận đã lưu dữ liệu.
- Bảo toàn PCAP, bản ghi Suricata và FIM của EX-007.txt để SOC Analyst đối chiếu mối liên hệ giữa file_created và dữ liệu HTTP trước khi kết luận.

## Giới hạn của báo cáo

- Chỉ sử dụng dữ liệu trong context hiện tại; không có ground truth, công cụ ngoài context hoặc xác minh độc lập.
- HTTP POST, http_file_transfer và file_created chỉ là quan sát; chúng không tự xác nhận exfiltration thành công hoặc trái phép.
- Liên kết FIM dựa trên host và thời gian; content_match không đồng nghĩa quan hệ nhân quả, quyền truy cập hay lưu bền ở đích.
- Clock synchronization và sensor latency không được xác minh; SOC Analyst cần review cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
