# Điều tra INC-EX-5dfc4cc4e7a1d247

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T03:08:10.736538+00:00.**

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

Có hai quan sát HTTP trong cùng một luồng mạng: một sự kiện được phân loại là http_file_transfer và một sự kiện được phân loại là http_post. Quan hệ cùng flow được hỗ trợ bởi flow_id trùng khớp, nhưng dữ liệu hiện có vẫn chưa đủ để xác nhận exfiltration thành công.

### F001

Hai sự kiện nguồn này có cùng flow_id 469439295114597, nên thuộc cùng một luồng mạng.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:1 / flow_id: 469439295114597
- EX-001:suricata_eve.json:2 / flow_id: 469439295114597

### F002

Sự kiện nguồn EX-001:suricata_eve.json:1 được phân loại là http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:1 / security_event_type: http_file_transfer

### F003

Sự kiện nguồn EX-001:suricata_eve.json:2 được phân loại là http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:2 / security_event_type: http_post

## Severity đề xuất

insufficient_evidence

Các bằng chứng hiện có chỉ hỗ trợ quan sát một http_file_transfer và một http_post trong cùng một flow; chưa có dữ liệu bổ sung về nội dung dữ liệu, đích nhận, tính trái phép hoặc xác nhận truyền thành công để nâng lên medium hay high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Quan sát http_post và http_file_transfer trong cùng flow phù hợp với ứng viên Exfiltration Over Unencrypted Non-C2 Protocol, nhưng chưa có bằng chứng về nội dung dữ liệu, quyền/ủy quyền, đích nhận, hoặc xác nhận truyền thành công.

## Recommendations

- Đối chiếu payload gốc, dấu hiệu phản hồi/biên nhận phía nhận và ngữ cảnh nghiệp vụ trước khi kết luận có exfiltration.
- Nếu cần xác nhận kỹ thuật T1048.003, hãy kiểm tra liệu luồng HTTP này có thực sự truyền dữ liệu ra ngoài một cách không mã hóa và có bằng chứng nhận thành công ở phía đích hay không.

## Giới hạn của báo cáo

- HTTP POST và http_file_transfer liên quan không tự chứng minh exfiltration thành công hoặc dữ liệu nhạy cảm đã bị nhận ở phía ngoài.
- Không có hoạt động FIM nào thỏa quy tắc tương quan 60 giây.
- Kết luận hiện tại chỉ là đề xuất điều tra; SOC Analyst cần review thủ công trước khi xác nhận bất kỳ hành vi trái phép nào.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
