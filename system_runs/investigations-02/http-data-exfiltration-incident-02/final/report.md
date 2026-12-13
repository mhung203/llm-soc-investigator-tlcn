# Điều tra INC-EX-435713b2730c580a

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T03:36:59.606976+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T21:36:00.160887+00:00 → 2026-10-09T21:40:33.243364+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:36:00.160887+00:00 — http_file_transfer — EX-001:suricata_eve.json:4
- 2026-10-09T21:40:33.243364+00:00 — http_post — EX-001:suricata_eve.json:5

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- No FIM activity satisfied the configured 60-second correlation rule.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

F001 ghi nhận sự kiện http_file_transfer; F002 ghi nhận sự kiện http_post; F003 cho thấy hiện chưa đủ căn cứ để xác nhận HTTP transfer này là exfiltration thành công.

### F001

Sự kiện EX-001:suricata_eve.json:4 được phân loại là http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:4 / security_event_type: http_file_transfer

### F002

Sự kiện EX-001:suricata_eve.json:5 được phân loại là http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:5 / security_event_type: http_post

### F003

Chưa đủ căn cứ để kết luận chuỗi HTTP quan sát được là exfiltration thành công.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-001:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-001:suricata_eve.json:5 / security_event_type: http_post
- Cần bổ sung: Cần bằng chứng phía đích hoặc xác nhận nhận dữ liệu, ví dụ server-side/application logs, response/acknowledgement, lưu trữ file, hoặc bằng chứng nội dung transfer để xác nhận việc truyền đã hoàn tất và được nhận ở đích.

## Severity đề xuất

insufficient_evidence

Bằng chứng hiện có chỉ cho thấy một sự kiện http_file_transfer và một sự kiện http_post; theo rubric HTTP, các quan sát này tự thân chưa đủ để chứng minh exfiltration thành công. Thiếu bằng chứng về nội dung dữ liệu, đích nhận, hoặc tính trái phép để nâng lên medium/high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST/file transfer qua HTTP phù hợp với kỹ thuật Exfiltration Over Unencrypted Non-C2 Protocol, nhưng hiện chưa có bằng chứng xác nhận nội dung dữ liệu, bên nhận, hoặc việc truyền đã thành công.

## Recommendations

- Xác minh phía đích bằng server-side hoặc application logs, cùng phản hồi HTTP nếu có, để kiểm tra dữ liệu có được nhận và lưu hay không.
- Đối chiếu pcap và flow metadata với nội dung transfer, rồi kiểm tra tính hợp lệ của hoạt động trước khi xem xét mapping T1048.003.

## Giới hạn của báo cáo

- Chỉ có hai sự kiện Suricata HTTP trong source_events; không có server-side hoặc receiver evidence để xác nhận kết quả truyền.
- HTTP POST, fileinfo và byte count không tự chứng minh exfiltration thành công.
- Theo incident_metadata, không có FIM activity khớp quy tắc 60 giây.
- Kết quả này chỉ là đề xuất điều tra và cần SOC Analyst review.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
