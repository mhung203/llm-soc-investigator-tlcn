# Điều tra INC-EX-4f92e456b8d111d1

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-05T18:02:02.899771+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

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

## Nội dung sau quyết định Analyst

Wazuh ghi nhận tạo file /home/kali/exfil-lab/EX-007.txt. Suricata ghi nhận HTTP POST tới 192.168.186.185:8081/upload trong flow 168153952753815; body được phân tích đầy đủ là 89 byte và có tên EX-007.txt. Context đánh dấu hash FIM và hash body trùng nhau. Bản ghi HTTP có status 200, nhưng chưa xác nhận máy nhận đã lưu dữ liệu bền vững hoặc việc gửi có được phép. Alert ET INFO Python BaseHTTP ServerBanner là informational. Chưa đủ căn cứ kết luận exfiltration trái phép hay dữ liệu nhạy cảm bị gửi đi.

### F001

EX-007:suricata_eve.json:1, :3 và :4 cùng có flow_id 168153952753815, thuộc cùng một HTTP flow. Trong đó :1 là fileinfo chiều request, :3 là HTTP POST và :4 là fileinfo chiều response.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:suricata_eve.json:1 / flow_id: 168153952753815
- EX-007:suricata_eve.json:3 / flow_id: 168153952753815
- EX-007:suricata_eve.json:4 / flow_id: 168153952753815

### F002

Context ghi nhận hash SHA-256 của file EX-007.txt trong sự kiện FIM khớp với hash body của HTTP POST (content_match). Điều này cho thấy nội dung được so khớp trong dữ liệu quan sát; tự nó không chứng minh tiến trình đọc file, việc gửi được ủy quyền hay dữ liệu được lưu bền vững ở máy nhận.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-007:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-007.txt&#x27; added
Mode: realtime

- EX-007:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.141526+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

### F003

EX-007:suricata_eve.json:3 ghi nhận POST và status 200; :2 là alert ET INFO Python BaseHTTP ServerBanner, được phân loại informational. Các dữ liệu này chưa đủ để kết luận có exfiltration trái phép, dữ liệu nhạy cảm bị gửi đi, hoặc máy nhận đã lưu dữ liệu bền vững.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-007:suricata_eve.json:2 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.141526+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;alert&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 59896, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;alert&quot;: {&quot;action&quot;: &quot;allowed&quot;, &quot;gid&quot;: 1, &quot;signature_id&quot;: 2034635, &quot;rev&quot;: 4, &quot;signature&quot;: &quot;ET INFO Python BaseHTTP ServerBanner&quot;, &quot;category&quot;: &quot;Misc activity&quot;, &quot;severity&quot;: 3, &quot;metadata&quot;: {&quot;affected_product&quot;: [&quot;Windows_XP_Vista_7_8_10_Server_32_64_Bit&quot;], &quot;attack_target&quot;: [&quot;Client_Endpoint&quot;], &quot;confidence&quot;: [&quot;High&quot;], &quot;created_at&quot;: [&quot;2021_12_08&quot;], &quot;deployment&quot;: [&quot;Perimeter&quot;], &quot;signature_severity&quot;: [&quot;Informational&quot;], &quot;tag&quot;: [&quot;Description_Generated_By_Proofpoint_Nexus&quot;], &quot;updated_at&quot;: [&quot;2026_04_14&quot;]}}, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;files&quot;: [{&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}], &quot;app_proto&quot;: &quot;http&quot;, &quot;flow&quot;: {&quot;pkts_toserver&quot;: 5, &quot;pkts_toclient&quot;: 5, &quot;bytes_toserver&quot;: 588, &quot;bytes_toclient&quot;: 439, &quot;start&quot;: &quot;2026-10-10T05:03:11.137367+0700&quot;}}
- EX-007:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:11.141526+0700&quot;, &quot;flow_id&quot;: 168153952753815, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59896, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- Cần bổ sung: Log phía máy chủ hoặc xác nhận từ bên nhận về việc nội dung được ghi nhận và lưu bền vững.
- Cần bổ sung: Xác nhận chủ sở hữu, mục đích nghiệp vụ và quyền gửi tới 192.168.186.185:8081.
- Cần bổ sung: Phân loại độ nhạy của nội dung được gửi.
- Cần bổ sung: Telemetry tiến trình chứng minh tiến trình nào đọc EX-007.txt và tạo request.

## Severity đề xuất

insufficient_evidence

Có bằng chứng về HTTP POST và nội dung body khớp hash với file FIM EX-007.txt. Tuy nhiên, chưa xác minh được quyền gửi, độ nhạy dữ liệu, hoạt động đọc file của tiến trình hay việc máy nhận lưu dữ liệu bền vững; vì vậy chưa đủ căn cứ xác định mức độ của một vụ exfiltration trái phép.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- Hash trùng xác nhận nội dung được so khớp trong dữ liệu quan sát, không chứng minh process causality hoặc quyền gửi.
- Status 200 không xác nhận máy nhận đã lưu dữ liệu bền vững.
- Body 89 byte không cho biết độ nhạy hay tính trái phép của dữ liệu.
- Alert ET INFO Python BaseHTTP ServerBanner được phân loại informational.
- Thời gian FIM được liên kết theo host và khoảng cách thời gian; đồng bộ clock chưa được xác minh.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
