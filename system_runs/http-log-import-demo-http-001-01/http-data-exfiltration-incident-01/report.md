# Điều tra INC-EX-f166bfd0df65ca38

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Kịch bản: http_data_exfiltration
Thời gian: 2026-12-16T10:02:00.100000+00:00 → 2026-12-16T10:02:00.350000+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-12-16T10:02:00.100000+00:00 — http_post — DEMO-HTTP-001:suricata_eve.json:1
- 2026-12-16T10:02:00.350000+00:00 — http_file_transfer — DEMO-HTTP-001:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- No FIM activity satisfied the configured 60-second correlation rule.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Đề xuất LLM — cần Analyst xem xét

Đã ghi nhận một HTTP POST và một bản ghi file transfer trên cùng flow, nhưng chưa đủ căn cứ để xác nhận việc truyền dữ liệu đã hoàn tất hoặc là exfiltration trái phép.

### F001

Sự kiện được phân loại là HTTP POST.

Trạng thái bằng chứng: supported; validator: requires_review

- DEMO-HTTP-001:suricata_eve.json:1 / security_event_type: http_post

### F002

Sự kiện được phân loại là HTTP file transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- DEMO-HTTP-001:suricata_eve.json:2 / security_event_type: http_file_transfer

### F003

Hai quan sát HTTP này thuộc cùng flow_id, nhưng chưa thể xác định đây là exfiltration thành công hoặc trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- DEMO-HTTP-001:suricata_eve.json:1 / flow_id: 880000001
- DEMO-HTTP-001:suricata_eve.json:2 / flow_id: 880000001
- Cần bổ sung: Xác nhận từ phía nhận/ứng dụng rằng dữ liệu đã được tiếp nhận và lưu.
- Cần bổ sung: Bằng chứng về tính ủy quyền hoặc mục đích hợp lệ của việc truyền dữ liệu.
- Cần bổ sung: Bằng chứng về nội dung hoặc độ nhạy của dữ liệu được truyền.

## Severity đề xuất

insufficient_evidence

Chỉ có quan sát HTTP POST và file transfer trên cùng flow_id 880000001; các dữ liệu này không đủ để xác nhận truyền dữ liệu đã hoàn tất, nội dung/độ nhạy của dữ liệu, hay tính trái phép của hành vi theo rubric HTTP.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Hai sự kiện HTTP POST và file transfer phù hợp với một candidate về exfiltration qua giao thức không mã hóa, nhưng chưa có bằng chứng xác nhận truyền dữ liệu thành công, đích nhận, hoặc tính trái phép; do đó chỉ nên xem là ứng viên cần review.

## Recommendations

- Xác minh với chủ hệ thống hoặc nghiệp vụ xem HTTP POST tới /upload trên flow_id 880000001 có phải lưu lượng hợp lệ hay không.
- Thu thập thêm bằng chứng phía nhận như log ứng dụng, log lưu trữ, hoặc phản hồi dịch vụ để xác nhận dữ liệu đã được tiếp nhận và lưu.
- Nếu cần, bảo toàn PCAP và metadata HTTP/fileinfo để đối chiếu nội dung và kích thước truyền đi nhằm xác định có dữ liệu nhạy cảm hay không.

## Giới hạn của báo cáo

- HTTP POST và các bản ghi Suricata liên quan không tự chứng minh exfiltration.
- Không có hoạt động FIM nào thỏa quy tắc tương quan 60 giây.
- Không có bằng chứng xác nhận nội dung, đích nhận, hoặc tính ủy quyền của dữ liệu truyền đi trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
