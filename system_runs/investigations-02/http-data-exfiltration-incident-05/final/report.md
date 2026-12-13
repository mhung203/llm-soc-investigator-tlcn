# Điều tra INC-EX-4a1f771b53fb3928

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-08T04:39:09.799171+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:02:35.205188+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-002:alerts.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-002:archives.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-003:alerts.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-003:archives.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-004:alerts.json:1, EX-005:suricata_eve.json:3
- content_mismatch: EX-004:archives.json:1, EX-005:suricata_eve.json:3
- content_match: EX-005:alerts.json:1, EX-005:suricata_eve.json:3
- content_match: EX-005:archives.json:1, EX-005:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EX-002:alerts.json:1, EX-002:archives.json:1
- 2026-10-09T22:01:59.092000+00:00 — file_created — EX-003:alerts.json:1, EX-003:archives.json:1
- 2026-10-09T22:02:17.029000+00:00 — file_created — EX-004:alerts.json:1, EX-004:archives.json:1
- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:35.205018+00:00 — http_file_transfer — EX-005:suricata_eve.json:1
- 2026-10-09T22:02:35.205188+00:00 — http_file_transfer — EX-005:suricata_eve.json:4
- 2026-10-09T22:02:35.205188+00:00 — http_post — EX-005:suricata_eve.json:3
- 2026-10-09T22:02:35.205188+00:00 — http_post_context_alert — EX-005:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Đã quan sát một HTTP POST và một HTTP file transfer trên cùng flow, đồng thời có file_created liên quan cho EX-005.txt. Tuy nhiên, dữ liệu hiện có chưa đủ để kết luận exfiltration thành công hoặc trái phép.

### F001

Quan sát thấy sự kiện http_post từ 192.168.186.186 đến 192.168.186.185 trên flow 1184517158803135 với URL /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-005:suricata_eve.json:3 / security_event_type: http_post
- EX-005:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-005:suricata_eve.json:3 / dst_ip: 192.168.186.185
- EX-005:suricata_eve.json:3 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:3 / http_url: /upload

### F002

Trên cùng flow 1184517158803135, quan sát thấy cả http_post và http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-005:suricata_eve.json:1 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-005:suricata_eve.json:3 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:3 / security_event_type: http_post
- EX-005:suricata_eve.json:4 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:4 / security_event_type: http_file_transfer

### F003

Không đủ bằng chứng để kết luận exfiltration thành công hoặc trái phép; dữ liệu hiện có chỉ cho thấy file_created liên quan và luồng HTTP POST/http_file_transfer, nhưng chưa có xác nhận server-side về việc dữ liệu được nhận hoặc lưu bền vững.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-005:alerts.json:1 / security_event_type: file_created
- EX-005:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-005.txt&#x27; added
Mode: realtime

- EX-005:suricata_eve.json:3 / security_event_type: http_post
- EX-005:suricata_eve.json:4 / security_event_type: http_file_transfer
- Cần bổ sung: Bằng chứng phía máy chủ đích xác nhận dữ liệu đã được nhận hoặc lưu bền vững.
- Cần bổ sung: Bằng chứng xác thực/ủy quyền cho thao tác POST /upload.
- Cần bổ sung: Đối chiếu nội dung file nguồn và dữ liệu POST ở mức file-content từ source_events cấp đầu tiên.

## Severity đề xuất

insufficient_evidence

Dữ liệu hiện có cho thấy HTTP POST và HTTP file transfer trên cùng flow, kèm file_created liên quan, nhưng chưa có bằng chứng độc lập về tính trái phép, dữ liệu nhạy cảm, hoặc việc nhận/lưu bền vững ở đích; vì vậy chưa đủ căn cứ áp dụng rõ mức medium hoặc cao hơn theo rubric.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Có quan sát HTTP POST /upload và http_file_transfer trên cùng flow, phù hợp với hướng điều tra Exfiltration Over Unencrypted Non-C2 Protocol, nhưng  chưa có bằng chứng đủ để xác nhận dữ liệu đã bị exfiltrate trái phép hoặc đã được nhận/lưu bền vững ở đích.

## Recommendations

- Xác minh phía máy chủ đích có ghi nhận nội dung tương ứng với POST /upload và đối chiếu với EX-005.txt để kiểm tra transfer_completed hoặc lưu bền vững.
- Rà soát ngữ cảnh nghiệp vụ và quyền/ủy quyền cho luồng HTTP POST này trước khi kết luận về exfiltration trái phép.

## Giới hạn của báo cáo

- HTTP POST và HTTP file transfer không tự chứng minh exfiltration thành công.
- FIM/file_created chỉ được liên kết theo host và thời gian gần nhau; file-content identity và successful transfer không được xác minh độc lập.
- Timestamps và quan hệ thời gian trong nguồn dữ liệu là record time của sensor, không phải bằng chứng nhân quả tuyệt đối.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
