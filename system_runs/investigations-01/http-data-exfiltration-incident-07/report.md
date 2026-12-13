# Điều tra INC-EX-9dcc25b2056b00ac

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:02:17.297423+00:00
Source events: 10

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-002:alerts.json:1, EX-004:suricata_eve.json:3
- content_mismatch: EX-002:archives.json:1, EX-004:suricata_eve.json:3
- content_mismatch: EX-003:alerts.json:1, EX-004:suricata_eve.json:3
- content_mismatch: EX-003:archives.json:1, EX-004:suricata_eve.json:3
- content_match: EX-004:alerts.json:1, EX-004:suricata_eve.json:3
- content_match: EX-004:archives.json:1, EX-004:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 7

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EX-002:alerts.json:1, EX-002:archives.json:1
- 2026-10-09T22:01:59.092000+00:00 — file_created — EX-003:alerts.json:1, EX-003:archives.json:1
- 2026-10-09T22:02:17.029000+00:00 — file_created — EX-004:alerts.json:1, EX-004:archives.json:1
- 2026-10-09T22:02:17.297098+00:00 — http_file_transfer — EX-004:suricata_eve.json:1
- 2026-10-09T22:02:17.297423+00:00 — http_file_transfer — EX-004:suricata_eve.json:4
- 2026-10-09T22:02:17.297423+00:00 — http_post — EX-004:suricata_eve.json:3
- 2026-10-09T22:02:17.297423+00:00 — http_post_context_alert — EX-004:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Đề xuất LLM — cần Analyst xem xét

Các findings cho thấy Suricata ghi nhận một HTTP POST và một bản ghi http_file_transfer cùng flow_id tới /upload, đồng thời Wazuh ghi nhận file EX-004.txt được thêm. Tuy nhiên, các bản ghi hiện có chưa đủ để xác nhận đây là exfiltration thành công hoặc là truyền dữ liệu trái phép.

### F001

Suricata ghi nhận security_event_type = http_post trên flow_id 1868722627771304 từ 192.168.186.186 sang 192.168.186.185 qua cổng 8081 với URL /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:suricata_eve.json:3 / security_event_type: http_post
- EX-004:suricata_eve.json:3 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-004:suricata_eve.json:3 / dst_ip: 192.168.186.185
- EX-004:suricata_eve.json:3 / src_port: 40362
- EX-004:suricata_eve.json:3 / dst_port: 8081
- EX-004:suricata_eve.json:3 / http_url: /upload

### F002

Wazuh ghi nhận security_event_type = file_created cho file &#x27;/home/kali/exfil-lab/EX-004.txt&#x27;.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:alerts.json:1 / security_event_type: file_created
- EX-004:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-004.txt&#x27; added
Mode: realtime

- EX-004:alerts.json:1 / host: Linux-01
- EX-004:alerts.json:1 / agent_ip: 192.168.186.186

### F003

Sự kiện http_post và http_file_transfer cùng thuộc flow_id 1868722627771304 trên /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-004:suricata_eve.json:1 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:1 / http_url: /upload
- EX-004:suricata_eve.json:3 / security_event_type: http_post
- EX-004:suricata_eve.json:3 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:3 / http_url: /upload

### F004

Từ các bản ghi hiện có chưa thể xác nhận rằng dữ liệu đã được exfiltrate thành công hoặc được phép qua /upload.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-004:suricata_eve.json:3 / security_event_type: http_post
- EX-004:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-004:alerts.json:1 / security_event_type: file_created
- Cần bổ sung: Bản ghi phía máy chủ/ứng dụng đích xác nhận đã nhận và lưu dữ liệu từ /upload.
- Cần bổ sung: Dấu vết xác thực hoặc ủy quyền cho việc truyền dữ liệu này.
- Cần bổ sung: Bằng chứng độc lập cho thấy nội dung đã truyền tương ứng với dữ liệu nguồn và đã được nhận bền vững ở đích.

## Severity đề xuất

medium

Có chuỗi truyền dữ liệu đáng ngờ gồm http_post và http_file_transfer cùng flow_id 1868722627771304 tới /upload, đồng thời Wazuh ghi nhận file_created gần cùng thời điểm. Tuy nhiên, chưa có bằng chứng xác nhận exfiltration thành công hoặc tính trái phép, nên chưa đủ điều kiện để nâng lên high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Các bản ghi HTTP cho thấy một POST tới /upload và một bản ghi http_file_transfer trên cùng flow_id, nên đây là ứng viên phù hợp cho Exfiltration Over Unencrypted Non-C2 Protocol. Tuy nhiên, chưa có bằng chứng về việc dữ liệu đã được nhận bền vững ở đích, tính trái phép của hành vi, hoặc xác nhận exfiltration thành công.

## Recommendations

- Xác minh phía máy chủ 192.168.186.185:8081 có log ứng dụng và log lưu file cho endpoint /upload để xác định liệu upload có được chấp thuận và đã được ghi nhận bền vững hay không.
- Thu thập và bảo toàn pcap/HTTP logs của flow_id 1868722627771304 để đối chiếu nội dung truyền với artifact trên máy nguồn và tách bạch giữa quan sát truyền tải với bằng chứng exfiltration thành công.
- Rà soát ngữ cảnh nghiệp vụ của lưu lượng curl/8.17.0 tới /upload để xác định đây có phải hoạt động hợp lệ được cho phép hay không.

## Giới hạn của báo cáo

- Không có bằng chứng trực tiếp từ phía đích về việc dữ liệu đã được lưu bền hoặc được phép truyền.
- Wazuh file_created chỉ xác nhận file được thêm trên host nguồn, không tự chứng minh file đó đã được truyền thành công.
- Các bản ghi hiện có chỉ đủ để đánh giá hoạt động truyền dữ liệu đáng ngờ; chưa đủ để kết luận exfiltration thành công.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
