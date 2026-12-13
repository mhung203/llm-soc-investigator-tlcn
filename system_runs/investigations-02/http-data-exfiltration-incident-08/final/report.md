# Điều tra INC-EX-f8039324c5f475a1

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T05:49:47.142769+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:59.092000+00:00 → 2026-10-09T22:02:53.119920+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-003:alerts.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-003:archives.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-004:alerts.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-004:archives.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-005:alerts.json:1, EX-006:suricata_eve.json:3
- content_mismatch: EX-005:archives.json:1, EX-006:suricata_eve.json:3
- content_match: EX-006:alerts.json:1, EX-006:suricata_eve.json:3
- content_match: EX-006:archives.json:1, EX-006:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:01:59.092000+00:00 — file_created — EX-003:alerts.json:1, EX-003:archives.json:1
- 2026-10-09T22:02:17.029000+00:00 — file_created — EX-004:alerts.json:1, EX-004:archives.json:1
- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:52.843000+00:00 — file_created — EX-006:alerts.json:1, EX-006:archives.json:1
- 2026-10-09T22:02:53.119340+00:00 — http_file_transfer — EX-006:suricata_eve.json:1
- 2026-10-09T22:02:53.119920+00:00 — http_file_transfer — EX-006:suricata_eve.json:4
- 2026-10-09T22:02:53.119920+00:00 — http_post — EX-006:suricata_eve.json:3
- 2026-10-09T22:02:53.119920+00:00 — http_post_context_alert — EX-006:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Các findings cho thấy Wazuh ghi nhận file_created của EX-006.txt, đồng thời Suricata ghi nhận HTTP POST và http_file_transfer trong cùng flow_id 851141798510889. Tuy nhiên, bằng chứng hiện có vẫn chưa đủ để kết luận exfiltration đã thành công hoặc dữ liệu đã được nhận/lưu bền vững ở đích.

### F001

Wazuh ghi nhận sự kiện file_created đối với file /home/kali/exfil-lab/EX-006.txt trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:alerts.json:1 / security_event_type: file_created
- EX-006:alerts.json:1 / host: Linux-01
- EX-006:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-006.txt&#x27; added
Mode: realtime


### F002

Suricata ghi nhận một HTTP POST tới /upload trong flow_id 851141798510889 từ 192.168.186.186 đến 192.168.186.185.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:suricata_eve.json:3 / security_event_type: http_post
- EX-006:suricata_eve.json:3 / flow_id: 851141798510889
- EX-006:suricata_eve.json:3 / http_url: /upload
- EX-006:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-006:suricata_eve.json:3 / dst_ip: 192.168.186.185

### F003

Bằng chứng hiện có chưa đủ để kết luận HTTP POST và http_file_transfer trong flow_id 851141798510889 đã dẫn đến exfiltration thành công hoặc dữ liệu đã được nhận/lưu bền vững ở đích.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-006:suricata_eve.json:1 / flow_id: 851141798510889
- EX-006:suricata_eve.json:3 / flow_id: 851141798510889
- EX-006:suricata_eve.json:4 / flow_id: 851141798510889
- EX-006:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-006:suricata_eve.json:3 / security_event_type: http_post
- EX-006:suricata_eve.json:4 / security_event_type: http_file_transfer
- Cần bổ sung: Chưa có xác nhận phía đích về việc nhận và lưu bền vững dữ liệu.
- Cần bổ sung: Chưa có bằng chứng độc lập chứng minh tính trái phép hoặc ủy quyền của giao dịch.
- Cần bổ sung: Chưa có dữ liệu bổ sung ngoài POST/file transfer để xác định exfiltration thành công.

## Severity đề xuất

insufficient_evidence

Mức medium phù hợp vì có bằng chứng về hoạt động truyền dữ liệu đáng ngờ: HTTP POST và http_file_transfer trong cùng flow_id 851141798510889, kèm file_created gần thời điểm đó. Tuy nhiên, chưa có bằng chứng về việc dữ liệu đã được nhận/lưu bền vững ở đích hoặc về tính trái phép, nên chưa đủ điều kiện high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Hoạt động HTTP POST /upload và http_file_transfer trên cùng flow_id phù hợp với một ứng viên exfiltration qua HTTP không mã hóa, nhưng chưa có bằng chứng xác nhận dữ liệu đã rời khỏi hệ thống hoặc được nhận/lưu bền vững ở đích, nên chưa đủ để khẳng định technique này đã xảy ra.

## Recommendations

- Xác minh log phía đích và mọi dấu hiệu xác nhận nhận/lưu dữ liệu để kiểm tra liệu transfer có hoàn tất hay không.
- Đối chiếu thêm metadata của file và lưu lượng HTTP để xác định mức độ phù hợp giữa file_created và nội dung POST, đồng thời xác minh tính ủy quyền của giao dịch.

## Giới hạn của báo cáo

- HTTP POST và http_file_transfer không tự chứng minh exfiltration thành công.
- FIM/file_created được liên kết theo host và thời gian, không tự chứng minh quan hệ nhân quả hay quyền truy cập.
- Không có bằng chứng độc lập trong context này về việc dữ liệu đã được nhận hoặc lưu bền vững ở đích.
- Không dùng thêm nguồn ngoài Investigation Context hiện tại; SOC Analyst cần review cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
