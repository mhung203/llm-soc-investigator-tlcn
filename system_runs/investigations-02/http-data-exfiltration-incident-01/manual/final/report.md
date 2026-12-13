# Điều tra INC-EX-5dfc4cc4e7a1d247

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-04T04:38:08.145377+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T21:19:41.993218+00:00 → 2026-10-09T21:22:33.293645+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:19:41.993218+00:00 — http_file_transfer — EX-001:suricata_eve.json:1
- 2026-10-09T21:22:33.293645+00:00 — http_post — EX-001:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- No FIM activity satisfied the configured 60-second correlation rule.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Suricata ghi nhận một bản ghi http_file_transfer và một bản ghi http_post tới /upload trên cùng flow_id 469439295114597. Dữ liệu hiện có chưa xác minh hệ thống đích đã nhận hoặc lưu dữ liệu, nội dung có nhạy cảm hay việc truyền không được phép; chưa thể xác nhận exfiltration thành công.

### F001

Hai source events có cùng flow_id 469439295114597; event 1 được phân loại http_file_transfer và event 2 được phân loại http_post. Điều này xác nhận chúng thuộc cùng flow.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:1 / flow_id: 469439295114597
- EX-001:suricata_eve.json:2 / flow_id: 469439295114597
- EX-001:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-001:suricata_eve.json:2 / security_event_type: http_post

### F002

Chưa đủ căn cứ từ fileinfo và HTTP POST để kết luận dữ liệu đã được đích nhận hoặc lưu bền, dữ liệu có nhạy cảm hay việc truyền là trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-001:suricata_eve.json:2 / security_event_type: http_post
- EX-001:suricata_eve.json:2 / http_url: /upload
- Cần bổ sung: Phản hồi hoặc xác nhận từ phía nhận
- Cần bổ sung: Log server/ứng dụng chứng minh nhận và lưu
- Cần bổ sung: Bằng chứng về nội dung/độ nhạy cảm và căn cứ nghiệp vụ hoặc chính sách để đánh giá tính được phép.

## Severity đề xuất

insufficient_evidence

Hai event xác nhận fileinfo và HTTP POST trên cùng flow, nhưng chưa đủ xác minh receipt/lưu bền ở đích, nội dung dữ liệu hoặc việc truyền trái phép.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- Ghi rõ phạm vi chỉ gồm source events của incident
- HTTP POST không tự chứng minh exfiltration
- Không có FIM khớp cửa sổ correlation 60 giây trong context.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
