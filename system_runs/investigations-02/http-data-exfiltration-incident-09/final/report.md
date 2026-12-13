# Điều tra INC-EX-4f92e456b8d111d1

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T13:52:57.232647+00:00.**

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

F001 cho thấy trên flow_id 168153952753815 có HTTP POST tới /upload và một bản ghi http_file_transfer cùng flow, nhưng dữ liệu hiện có chưa đủ để kết luận exfiltration thành công.

### F001

Trên flow_id 168153952753815 đã quan sát HTTP POST tới /upload và một bản ghi http_file_transfer cùng flow; các dữ liệu này chưa đủ để kết luận exfiltration thành công.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-007:suricata_eve.json:3 / security_event_type: http_post
- EX-007:suricata_eve.json:3 / http_url: /upload
- EX-007:suricata_eve.json:3 / flow_id: 168153952753815
- EX-007:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-007:suricata_eve.json:4 / flow_id: 168153952753815
- Cần bổ sung: Bằng chứng xác nhận nội dung được chuyển ra ngoài đã được nhận hoặc lưu thành công ở phía đích.
- Cần bổ sung: Nhật ký phía máy chủ hoặc ứng dụng đích cho /upload để xác minh yêu cầu POST có được ủy quyền hay không.
- Cần bổ sung: Bằng chứng độc lập về payload nội dung hoặc mối liên hệ với dữ liệu nhạy cảm.

## Severity đề xuất

insufficient_evidence

Dữ liệu hiện có chỉ cho thấy HTTP POST tới /upload và http_file_transfer trên cùng flow_id 168153952753815; chưa có bằng chứng xác minh nội dung, người nhận, quyền truy cập hay việc truyền đã thành công ra ngoài.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST tới /upload và http_file_transfer trên cùng flow_id 168153952753815 phù hợp với ứng viên Exfiltration Over Unencrypted Non-C2 Protocol, nhưng chưa có bằng chứng xác minh dữ liệu nhạy cảm, tính trái phép hay việc truyền thành công.

## Recommendations

- Đối chiếu server-side logs và ứng dụng đích cho /upload để xác minh yêu cầu POST từ phiên này có được phép, nhận và lưu thành công hay không.
- Giữ lại và rà soát PCAP, HTTP metadata và nhật ký liên quan để phân biệt quan sát giao thức với bằng chứng exfiltration thành công trước khi kết luận kỹ thuật MITRE.

## Giới hạn của báo cáo

- Không có xác minh độc lập về nội dung file, quyền thực hiện hay việc nhận/lưu ở đích.
- Liên kết cùng flow_id và sự gần thời gian chỉ hỗ trợ điều tra, không tự chứng minh nhân quả hay exfiltration thành công.
- Knowledge documents chỉ là gợi ý điều tra và không phải bằng chứng của incident.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
