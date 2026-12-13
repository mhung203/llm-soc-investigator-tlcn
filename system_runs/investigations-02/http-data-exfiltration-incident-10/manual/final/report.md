# Điều tra INC-EX-6f7240b4ca97411a

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-06T14:29:51.120987+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:02:34.932000+00:00 → 2026-10-09T22:03:29.139433+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-005:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-005:archives.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-006:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-006:archives.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-007:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-007:archives.json:1, EX-008:suricata_eve.json:3
- content_match: EX-008:alerts.json:1, EX-008:suricata_eve.json:3
- content_match: EX-008:archives.json:1, EX-008:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:52.843000+00:00 — file_created — EX-006:alerts.json:1, EX-006:archives.json:1
- 2026-10-09T22:03:10.863000+00:00 — file_created — EX-007:alerts.json:1, EX-007:archives.json:1
- 2026-10-09T22:03:28.851000+00:00 — file_created — EX-008:alerts.json:1, EX-008:archives.json:1
- 2026-10-09T22:03:29.138404+00:00 — http_file_transfer — EX-008:suricata_eve.json:1
- 2026-10-09T22:03:29.139433+00:00 — http_file_transfer — EX-008:suricata_eve.json:4
- 2026-10-09T22:03:29.139433+00:00 — http_post — EX-008:suricata_eve.json:3
- 2026-10-09T22:03:29.139433+00:00 — http_post_context_alert — EX-008:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Wazuh ghi nhận tạo file /home/kali/exfil-lab/EX-008.txt. Suricata ghi nhận HTTP POST tới 192.168.186.185:8081/upload trong flow 689311728079274; body được phân tích đầy đủ là 89 byte và có tên EX-008.txt. Context đánh dấu hash body khớp hash FIM của file. Bản ghi HTTP có status 200, nhưng chưa xác nhận việc gửi được ủy quyền hoặc máy nhận lưu dữ liệu bền vững. Alert ET INFO Python BaseHTTP ServerBanner là informational. Chưa đủ căn cứ kết luận exfiltration trái phép hay dữ liệu nhạy cảm bị gửi đi.

### F001

EX-008:suricata_eve.json:1, :3 và :4 có cùng flow_id 689311728079274, thuộc cùng HTTP flow. Trong đó :1 là fileinfo chiều request, :3 là HTTP POST và :4 là fileinfo chiều response.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:suricata_eve.json:1 / flow_id: 689311728079274
- EX-008:suricata_eve.json:3 / flow_id: 689311728079274
- EX-008:suricata_eve.json:4 / flow_id: 689311728079274

### F002

Context đánh dấu content_match giữa hash FIM của EX-008.txt và hash body của POST; cả hai có SHA-256 7741080a34ddb808e08ace88205e84d0b8cb3aca4a9e8e4830899f066fb14b61. Body được ghi nhận đầy đủ 89 byte, x_filename là EX-008.txt; FIM và POST cách nhau khoảng 0.288433 giây. Điều này xác nhận nội dung khớp trong dữ liệu quan sát, chưa chứng minh process causality, quyền gửi hoặc việc máy nhận lưu dữ liệu bền vững.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-008.txt&#x27; added
Mode: realtime

- EX-008:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:29.139433+0700&quot;, &quot;flow_id&quot;: 689311728079274, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59224, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

### F003

Suricata ghi nhận HTTP POST với status 200 và response HTTP/1.0 200 OK. Alert ET INFO Python BaseHTTP ServerBanner được phân loại informational. Các bản ghi fileinfo có stored:false, đây là trạng thái lưu file của Suricata, không cho biết máy chủ nhận có lưu dữ liệu hay không. Telemetry hiện có chưa đủ để kết luận exfiltration trái phép hoặc dữ liệu nhạy cảm đã bị gửi đi.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-008:suricata_eve.json:1 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:29.138404+0700&quot;, &quot;flow_id&quot;: 689311728079274, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59224, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}
- EX-008:suricata_eve.json:2 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:29.139433+0700&quot;, &quot;flow_id&quot;: 689311728079274, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;alert&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 59224, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;alert&quot;: {&quot;action&quot;: &quot;allowed&quot;, &quot;gid&quot;: 1, &quot;signature_id&quot;: 2034635, &quot;rev&quot;: 4, &quot;signature&quot;: &quot;ET INFO Python BaseHTTP ServerBanner&quot;, &quot;category&quot;: &quot;Misc activity&quot;, &quot;severity&quot;: 3, &quot;metadata&quot;: {&quot;affected_product&quot;: [&quot;Windows_XP_Vista_7_8_10_Server_32_64_Bit&quot;], &quot;attack_target&quot;: [&quot;Client_Endpoint&quot;], &quot;confidence&quot;: [&quot;High&quot;], &quot;created_at&quot;: [&quot;2021_12_08&quot;], &quot;deployment&quot;: [&quot;Perimeter&quot;], &quot;signature_severity&quot;: [&quot;Informational&quot;], &quot;tag&quot;: [&quot;Description_Generated_By_Proofpoint_Nexus&quot;], &quot;updated_at&quot;: [&quot;2026_04_14&quot;]}}, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;files&quot;: [{&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}], &quot;app_proto&quot;: &quot;http&quot;, &quot;flow&quot;: {&quot;pkts_toserver&quot;: 5, &quot;pkts_toclient&quot;: 5, &quot;bytes_toserver&quot;: 588, &quot;bytes_toclient&quot;: 439, &quot;start&quot;: &quot;2026-10-10T05:03:29.135594+0700&quot;}}
- EX-008:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:29.139433+0700&quot;, &quot;flow_id&quot;: 689311728079274, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59224, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EX-008:suricata_eve.json:4 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:29.139433+0700&quot;, &quot;flow_id&quot;: 689311728079274, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 59224, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}
- Cần bổ sung: Log phía máy chủ hoặc xác nhận bên nhận về việc nội dung được ghi nhận và lưu bền vững.
- Cần bổ sung: Xác nhận chủ sở hữu dịch vụ 192.168.186.185:8081 và việc gửi tới dịch vụ này có được ủy quyền hay không.
- Cần bổ sung: Phân loại độ nhạy và mục đích nghiệp vụ của nội dung được gửi.
- Cần bổ sung: Telemetry tiến trình chứng minh tiến trình nào đọc EX-008.txt và tạo request.

## Severity đề xuất

insufficient_evidence

Có bằng chứng về HTTP POST và hash của body khớp với file FIM EX-008.txt trong dữ liệu quan sát. Chưa xác minh được quyền gửi, độ nhạy dữ liệu, process causality hoặc việc máy nhận lưu dữ liệu bền vững, nên chưa đủ căn cứ phân loại đây là exfiltration trái phép.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- Hash khớp xác nhận nội dung được so khớp trong dữ liệu quan sát, không chứng minh tiến trình đã đọc file hoặc quyền gửi.
- HTTP status 200 không xác nhận máy nhận đã lưu dữ liệu bền vững.
- Body 89 byte không cho biết độ nhạy hoặc tính trái phép của nội dung.
- FIM được liên kết theo host và khoảng cách thời gian; đồng bộ clock chưa được xác minh.
- stored:false mô tả trạng thái lưu file tại Suricata, không mô tả trạng thái lưu trên máy nhận.
- Alert ET INFO Python BaseHTTP ServerBanner được phân loại informational.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
