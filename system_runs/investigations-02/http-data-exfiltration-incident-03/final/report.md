# Điều tra INC-EX-73c1c35577923de0

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T03:50:19.854033+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T21:41:50.724705+00:00 → 2026-10-09T21:41:50.725137+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:41:50.724705+00:00 — http_file_transfer — EX-001:suricata_eve.json:7
- 2026-10-09T21:41:50.725137+00:00 — http_post — EX-001:suricata_eve.json:8

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- No FIM activity satisfied the configured 60-second correlation rule.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Đã ghi nhận một sự kiện http_file_transfer và một sự kiện http_post, nhưng chưa đủ bằng chứng để kết luận exfiltration thành công. Dữ liệu hiện có mới cho thấy quan sát truyền tải HTTP; chưa có xác nhận phía nhận, tính được phép hay dữ liệu nhạy cảm bị chuyển ra ngoài.

### F001

Quan sát được sự kiện có security_event_type = http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:7 / security_event_type: http_file_transfer

### F002

Quan sát được sự kiện có security_event_type = http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:8 / security_event_type: http_post

### F003

Chưa thể xác nhận đây là exfiltration thành công qua HTTP.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-001:suricata_eve.json:7 / security_event_type: http_file_transfer
- EX-001:suricata_eve.json:8 / security_event_type: http_post
- Cần bổ sung: Cần log phía nhận hoặc xác nhận ứng dụng đích rằng payload đã được chấp nhận và lưu bền.
- Cần bổ sung: Cần bằng chứng nội dung hoặc phân loại dữ liệu để xác định phần dữ liệu nào đã được truyền và liệu có nhạy cảm hay không.
- Cần bổ sung: Cần dữ liệu bổ sung để xác minh tính được phép của hoạt động truyền tải này.

## Severity đề xuất

insufficient_evidence

Hiện chỉ có hai quan sát HTTP là http_file_transfer và http_post; chưa có bằng chứng phía nhận, nội dung dữ liệu, tính được phép hoặc xác nhận truyền tải thành công nên chưa đạt ngưỡng medium/high theo rubric cho http_data_exfiltration.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Các sự kiện http_post và http_file_transfer phù hợp với khả năng truyền dữ liệu qua HTTP, nhưng chưa có bằng chứng để xác nhận exfiltration thành công, dữ liệu nhạy cảm, hoặc xác nhận phía nhận.

## Recommendations

- Xác minh log phía đích và cơ chế ứng dụng để xác nhận payload của các sự kiện HTTP này có được chấp nhận và lưu bền hay không.
- Đối chiếu metadata file/flow và, nếu có, bằng chứng nội dung hoặc kiểm soát truy cập để phân biệt upload hợp lệ với exfiltration.

## Giới hạn của báo cáo

- Chỉ có hai sự kiện Suricata HTTP trong source_events; không có FIM hoạt động nào thỏa quy tắc 60 giây theo incident metadata.
- HTTP POST và http_file_transfer chưa đủ để xác nhận exfiltration thành công.
- Không có evidence phía nhận, xác minh nội dung, hoặc xác nhận được phép trong source_events.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
