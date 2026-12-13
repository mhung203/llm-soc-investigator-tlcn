# Điều tra INC-EX-6163ff6e423f544b

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T06:20:51.410344+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:01:59.372963+00:00
Source events: 8

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-002:alerts.json:1, EX-003:suricata_eve.json:3
- content_mismatch: EX-002:archives.json:1, EX-003:suricata_eve.json:3
- content_match: EX-003:alerts.json:1, EX-003:suricata_eve.json:3
- content_match: EX-003:archives.json:1, EX-003:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 6

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EX-002:alerts.json:1, EX-002:archives.json:1
- 2026-10-09T22:01:59.092000+00:00 — file_created — EX-003:alerts.json:1, EX-003:archives.json:1
- 2026-10-09T22:01:59.372768+00:00 — http_file_transfer — EX-003:suricata_eve.json:1
- 2026-10-09T22:01:59.372963+00:00 — http_file_transfer — EX-003:suricata_eve.json:4
- 2026-10-09T22:01:59.372963+00:00 — http_post — EX-003:suricata_eve.json:3
- 2026-10-09T22:01:59.372963+00:00 — http_post_context_alert — EX-003:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Có các quan sát file_created cho EX-003.txt, HTTP POST tới /upload và http_file_transfer trên cùng flow_id 1016371334322607. Tuy nhiên, các dữ liệu hiện có vẫn chưa đủ để kết luận đây là exfiltration thành công hoặc trái phép.

### F001

Quan sát được sự kiện file_created cho tệp EX-003.txt.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-003:alerts.json:1 / security_event_type: file_created
- EX-003:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-003.txt&#x27; added
Mode: realtime


### F002

Quan sát được HTTP POST tới /upload từ 192.168.186.186 đến 192.168.186.185 trên flow_id 1016371334322607.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-003:suricata_eve.json:3 / security_event_type: http_post
- EX-003:suricata_eve.json:3 / flow_id: 1016371334322607
- EX-003:suricata_eve.json:3 / http_url: /upload
- EX-003:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-003:suricata_eve.json:3 / dst_ip: 192.168.186.185

### F003

Quan sát được sự kiện http_file_transfer giữa 192.168.186.185 và 192.168.186.186 trên flow_id 1016371334322607.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-003:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-003:suricata_eve.json:4 / flow_id: 1016371334322607
- EX-003:suricata_eve.json:4 / src_ip: 192.168.186.185
- EX-003:suricata_eve.json:4 / dst_ip: 192.168.186.186

### F004

Bản ghi http_post và http_file_transfer thuộc cùng flow_id 1016371334322607.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-003:suricata_eve.json:3 / flow_id: 1016371334322607
- EX-003:suricata_eve.json:4 / flow_id: 1016371334322607

### F005

Chưa thể kết luận đây là exfiltration thành công hoặc trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-003:alerts.json:1 / security_event_type: file_created
- EX-003:suricata_eve.json:3 / security_event_type: http_post
- EX-003:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-003:suricata_eve.json:3 / flow_id: 1016371334322607
- EX-003:suricata_eve.json:4 / flow_id: 1016371334322607
- Cần bổ sung: Cần bằng chứng phía máy nhận xác nhận đã lưu/nhận dữ liệu hoặc log ứng dụng tương ứng với /upload.
- Cần bổ sung: Cần dữ liệu xác thực/ủy quyền cho việc gửi tệp và bằng chứng bổ sung về việc truyền đã hoàn tất ở đích.

## Severity đề xuất

medium

Có chuỗi quan sát file_created, HTTP POST /upload và http_file_transfer trên cùng flow_id 1016371334322607, nên đây là hoạt động truyền dữ liệu đáng ngờ. Tuy nhiên, chưa có bằng chứng về ủy quyền, danh tính người nhận hoặc xác nhận lưu bền ở đích nên chưa đạt mức high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Quan sát HTTP POST /upload và http_file_transfer trên cùng flow_id 1016371334322607 phù hợp với ứng viên Exfiltration Over Unencrypted Non-C2 Protocol. Tuy nhiên chưa có bằng chứng về ủy quyền, receiver confirmation hoặc lưu bền ở đích, nên chưa đủ để xác nhận kỹ thuật đã được thực hiện thành công.

## Recommendations

- Xác minh phía đích có log ứng dụng hoặc bằng chứng lưu/nhận dữ liệu liên quan đến /upload.
- Đối chiếu tệp EX-003.txt với quy trình nghiệp vụ để xác định việc gửi tệp có được phép hay không.
- Bảo toàn PCAP và metadata luồng để SOC Analyst review, đồng thời tìm thêm chứng cứ host-side về nguồn gốc và đích nhận.

## Giới hạn của báo cáo

- HTTP POST, file_created và http_file_transfer chỉ là quan sát truyền dữ liệu; không tự xác nhận exfiltration thành công hoặc trái phép.
- FIM liên kết theo host và khoảng thời gian gần kề; file-content identity và durable receipt ở đích không được xác minh độc lập.
- Chưa có bằng chứng phía nhận, ủy quyền người gửi hoặc xác nhận lưu trữ ở đích để kết luận chắc chắn.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
