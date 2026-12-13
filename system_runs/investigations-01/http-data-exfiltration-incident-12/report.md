# Điều tra INC-EX-233f03c5dc147047

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:03:10.863000+00:00 → 2026-10-09T22:04:05.086675+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-007:alerts.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-007:archives.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-008:alerts.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-008:archives.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-009:alerts.json:1, EX-010:suricata_eve.json:3
- content_mismatch: EX-009:archives.json:1, EX-010:suricata_eve.json:3
- content_match: EX-010:alerts.json:1, EX-010:suricata_eve.json:3
- content_match: EX-010:archives.json:1, EX-010:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:03:10.863000+00:00 — file_created — EX-007:alerts.json:1, EX-007:archives.json:1
- 2026-10-09T22:03:28.851000+00:00 — file_created — EX-008:alerts.json:1, EX-008:archives.json:1
- 2026-10-09T22:03:46.839000+00:00 — file_created — EX-009:alerts.json:1, EX-009:archives.json:1
- 2026-10-09T22:04:04.794000+00:00 — file_created — EX-010:alerts.json:1, EX-010:archives.json:1
- 2026-10-09T22:04:05.086133+00:00 — http_file_transfer — EX-010:suricata_eve.json:1
- 2026-10-09T22:04:05.086675+00:00 — http_file_transfer — EX-010:suricata_eve.json:4
- 2026-10-09T22:04:05.086675+00:00 — http_post — EX-010:suricata_eve.json:3
- 2026-10-09T22:04:05.086675+00:00 — http_post_context_alert — EX-010:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Đề xuất LLM — cần Analyst xem xét

Các findings cho thấy có một `http_post` và một `http_file_transfer` cùng nằm trên flow_id 1272344950948545 tại `/upload` giữa 192.168.186.186 và 192.168.186.185. Tuy nhiên, bằng chứng hiện có mới cho thấy hoạt động truyền HTTP đáng ngờ; chưa đủ căn cứ để khẳng định exfiltration trái phép hoặc việc chuyển giao dữ liệu đã thành công ra ngoài.

### F001

Sự kiện `http_post` và `http_file_transfer` cùng xuất hiện trên flow_id 1272344950948545 giữa 192.168.186.186 và 192.168.186.185 tại URL `/upload`.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-010:suricata_eve.json:3 / security_event_type: http_post
- EX-010:suricata_eve.json:3 / flow_id: 1272344950948545
- EX-010:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-010:suricata_eve.json:3 / dst_ip: 192.168.186.185
- EX-010:suricata_eve.json:3 / http_url: /upload
- EX-010:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-010:suricata_eve.json:4 / flow_id: 1272344950948545
- EX-010:suricata_eve.json:4 / src_ip: 192.168.186.185
- EX-010:suricata_eve.json:4 / dst_ip: 192.168.186.186
- EX-010:suricata_eve.json:4 / http_url: /upload

### F002

Chưa đủ căn cứ để kết luận đây là exfiltration trái phép hoặc transfer thành công ra ngoài; bằng chứng hiện có mới cho thấy hoạt động truyền HTTP trên cùng flow.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-010:suricata_eve.json:3 / security_event_type: http_post
- EX-010:suricata_eve.json:3 / flow_id: 1272344950948545
- EX-010:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-010:suricata_eve.json:4 / flow_id: 1272344950948545
- Cần bổ sung: Log phía máy đích hoặc dịch vụ xác nhận đã nhận và lưu dữ liệu
- Cần bổ sung: Bằng chứng ủy quyền hoặc ngữ cảnh nghiệp vụ hợp lệ cho upload này
- Cần bổ sung: Bằng chứng độc lập cho transfer_completed hoặc receipt ở phía ngoài

## Severity đề xuất

medium

Mức medium vì có bằng chứng về hoạt động truyền dữ liệu đáng ngờ trên cùng flow_id 1272344950948545: `http_post` và `http_file_transfer` tại `/upload` giữa 192.168.186.186 và 192.168.186.185. Tuy nhiên, chưa có bằng chứng độc lập xác nhận tính trái phép hay việc nhận/lưu dữ liệu ở đích, nên chưa đạt ngưỡng high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Hành vi quan sát được phù hợp với khả năng exfiltration qua HTTP không mã hóa vì có `http_post` và `http_file_transfer` trên cùng flow /upload, nhưng thiếu bằng chứng độc lập về tính trái phép và việc nhận/lưu dữ liệu ở đích nên chỉ là ứng viên cần SOC Analyst review.

## Recommendations

- Xác minh log phía dịch vụ trên 192.168.186.185:8081 để kiểm tra xem POST `/upload` có tạo bản ghi nhận/lưu dữ liệu hay không.
- Đối chiếu pcap và metadata HTTP của flow_id 1272344950948545 với chính sách ủy quyền để xác định upload này có hợp lệ hay không.

## Giới hạn của báo cáo

- Chỉ có bằng chứng Suricata HTTP trên cùng flow; chưa có log phía đích để xác nhận nhận/lưu dữ liệu.
- Các timestamp là bản ghi cảm biến, không phải bằng chứng nhân quả tuyệt đối.
- Không có bằng chứng độc lập về ủy quyền hay tính trái phép của hành động upload.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
