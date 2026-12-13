# Điều tra INC-EX-4a1f771b53fb3928

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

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

## Đề xuất LLM — cần Analyst xem xét

Đã quan sát HTTP POST /upload và http_file_transfer trên cùng flow, cùng với một sự kiện file_created cho EX-005.txt; tuy nhiên chưa có đủ bằng chứng để xác nhận exfiltration thành công hoặc tính trái phép của việc truyền dữ liệu.

### F001

Quan sát thấy sự kiện http_post trên cùng flow_id 1184517158803135 với yêu cầu POST /upload.

Trạng thái bằng chứng: supported; validator: invalid

- EX-005:suricata_eve.json:3 / security_event_type: http_post
- EX-005:suricata_eve.json:3 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:3 / http_url: /upload
- EX-005:suricata_eve.json:3 / http_method: POST

### F002

Quan sát thấy sự kiện file_created cho &#x27;/home/kali/exfil-lab/EX-005.txt&#x27; trên host Linux-01.

Trạng thái bằng chứng: supported; validator: invalid

- EX-005:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-005.txt&#x27; added
Mode: realtime

- EX-005:alerts.json:1 / host: Linux-01

### F003

Chưa thể xác nhận việc truyền dữ liệu qua HTTP này là exfiltration thành công; các bản ghi hiện có cho thấy http_post và http_file_transfer cùng flow_id 1184517158803135 trên /upload, cùng một file_created cho EX-005.txt, nhưng chưa có bằng chứng trong source events về ủy quyền, việc nhận/lưu dữ liệu ở đích, hoặc tính trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-005:suricata_eve.json:2 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:3 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:4 / flow_id: 1184517158803135
- EX-005:suricata_eve.json:3 / http_url: /upload
- EX-005:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-005.txt&#x27; added
Mode: realtime

- Cần bổ sung: Bản ghi phía đích hoặc ứng dụng xác nhận file đã được lưu/nhận thành công.
- Cần bổ sung: Bằng chứng về ủy quyền hoặc mục đích hợp lệ của lần upload.
- Cần bổ sung: Bằng chứng bổ sung cho thấy dữ liệu đã rời khỏi biên kiểm soát và được tiếp nhận bền vững ở đích.

## Severity đề xuất

medium

Mức medium vì có dấu hiệu truyền dữ liệu đáng ngờ qua HTTP: HTTP POST /upload và http_file_transfer trên cùng flow_id 1184517158803135, kèm file_created cho EX-005.txt. Tuy nhiên chưa có bằng chứng đủ để xác nhận exfiltration thành công hoặc tính trái phép, nên chưa thể nâng lên high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST /upload và http_file_transfer trên cùng flow_id 1184517158803135 cho thấy khả năng truyền dữ liệu qua HTTP không mã hóa, nhưng source events chưa xác nhận việc nhận/lưu dữ liệu ở đích hoặc tính trái phép của việc truyền.

## Recommendations

- Rà soát log phía máy đích và ứng dụng upload để xác minh file có được lưu/nhận thành công và có ủy quyền hợp lệ hay không.
- Đối chiếu metadata HTTP/flow với file_created EX-005.txt để xác nhận phạm vi dữ liệu liên quan trước khi kết luận exfiltration.

## Giới hạn của báo cáo

- HTTP POST và file transfer liên quan không tự thân chứng minh exfiltration thành công hoặc tính trái phép.
- FIM chỉ được liên kết theo host và độ gần thời gian; file-content identity và transfer success chưa được xác minh độc lập.
- Dữ liệu log là nguồn quan sát, không phải ground truth; cần SOC Analyst review trước khi kết luận cuối cùng.
- Độ lệch đồng hồ và độ trễ cảm biến chưa được xác nhận.

## Kết quả validator

Trạng thái: invalid

- source_field_missing tại /findings/0/evidence/3/field: Exact top-level field does not exist.
- claim_citation_missing tại /findings/1/claim: Observation claim requires an identical valid evidence citation.
- relationship_claim_required tại /findings/0/relationship_claim: Potential relationship assertion needs an explicit structured claim or insufficient_evidence.

Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
