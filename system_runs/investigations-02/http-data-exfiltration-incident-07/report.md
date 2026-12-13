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

Các findings ghi nhận một sự kiện http_post và một sự kiện http_file_transfer trên cùng flow 1868722627771304. Tuy nhiên, dữ liệu hiện có chưa đủ để kết luận đây là exfiltration thành công hoặc trái phép.

### F001

Quan sát sự kiện có security_event_type = http_post và sự kiện này thuộc cùng flow với các sự kiện Suricata liên quan trong cùng luồng.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:suricata_eve.json:3 / security_event_type: http_post
- EX-004:suricata_eve.json:3 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:1 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:4 / flow_id: 1868722627771304

### F002

Quan sát sự kiện có security_event_type = http_file_transfer và sự kiện này thuộc cùng flow với các sự kiện Suricata liên quan trong cùng luồng.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-004:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-004:suricata_eve.json:1 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:3 / flow_id: 1868722627771304
- EX-004:suricata_eve.json:4 / flow_id: 1868722627771304

### F003

Chưa thể xác định từ dữ liệu hiện có rằng việc truyền dữ liệu qua HTTP đã là exfiltration thành công hoặc trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-004:suricata_eve.json:3 / security_event_type: http_post
- EX-004:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-004:suricata_eve.json:4 / security_event_type: http_file_transfer
- Cần bổ sung: Xác nhận phía đích đã lưu hoặc nhận file một cách bền vững.
- Cần bổ sung: Bằng chứng về tính hợp lệ hoặc ủy quyền của việc upload.
- Cần bổ sung: Dấu vết bổ sung cho thấy dữ liệu đã rời hệ thống nguồn và đến đúng đích mong đợi.

## Severity đề xuất

insufficient_evidence

Dữ liệu hiện có chỉ cho thấy một HTTP POST và các sự kiện http_file_transfer trên cùng flow, nhưng không xác nhận được việc truyền dữ liệu đã thành công, đã được nhận bền vững ở đích, hay có tính trái phép. Vì thiếu bằng chứng về authorization và durable receipt, chưa thể áp dụng rõ mức medium/high/critical theo rubric.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Hành vi quan sát được phù hợp với ứng viên Exfiltration Over Unencrypted Non-C2 Protocol vì có HTTP POST và http_file_transfer trên cùng flow, nhưng chưa có bằng chứng đủ để xác nhận exfiltration thành công hoặc trái phép.

## Recommendations

- Xác minh server-side logs hoặc lưu trữ phía đích để kiểm tra xem nội dung upload có được ghi nhận và lưu bền vững hay không.
- Đối chiếu lại tính hợp lệ của lưu lượng HTTP POST này với ngữ cảnh nghiệp vụ và quyền truy cập hợp lệ của nguồn phát sinh.
- Bảo toàn và rà soát thêm Suricata HTTP/fileinfo cùng pcap nếu có để xác định rõ chiều truyền, nội dung và mức độ thành công của chuyển dữ liệu.

## Giới hạn của báo cáo

- HTTP POST và các sự kiện Suricata liên quan không tự thân chứng minh exfiltration thành công.
- Liên kết FIM trong ngữ cảnh chỉ là liên kết theo host và thời gian; tính đồng nhất nội dung và thành công chuyển tệp chưa được xác minh độc lập.
- Timestamps trong nguồn là thời điểm ghi nhận của sensor, không phải bằng chứng đơn lẻ về quan hệ nhân quả.
- Chưa có bằng chứng riêng về authorization, receiver confirmation hoặc lưu bền ở đích để nâng mức severity lên medium hoặc cao hơn.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
