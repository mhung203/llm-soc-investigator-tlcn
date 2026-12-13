# Điều tra INC-EX-1a78e93d876a986d

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:02:52.843000+00:00 → 2026-10-09T22:03:47.116813+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-006:alerts.json:1, EX-009:suricata_eve.json:3
- content_mismatch: EX-006:archives.json:1, EX-009:suricata_eve.json:3
- content_mismatch: EX-007:alerts.json:1, EX-009:suricata_eve.json:3
- content_mismatch: EX-007:archives.json:1, EX-009:suricata_eve.json:3
- content_mismatch: EX-008:alerts.json:1, EX-009:suricata_eve.json:3
- content_mismatch: EX-008:archives.json:1, EX-009:suricata_eve.json:3
- content_match: EX-009:alerts.json:1, EX-009:suricata_eve.json:3
- content_match: EX-009:archives.json:1, EX-009:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:02:52.843000+00:00 — file_created — EX-006:alerts.json:1, EX-006:archives.json:1
- 2026-10-09T22:03:10.863000+00:00 — file_created — EX-007:alerts.json:1, EX-007:archives.json:1
- 2026-10-09T22:03:28.851000+00:00 — file_created — EX-008:alerts.json:1, EX-008:archives.json:1
- 2026-10-09T22:03:46.839000+00:00 — file_created — EX-009:alerts.json:1, EX-009:archives.json:1
- 2026-10-09T22:03:47.115999+00:00 — http_file_transfer — EX-009:suricata_eve.json:1
- 2026-10-09T22:03:47.116813+00:00 — http_file_transfer — EX-009:suricata_eve.json:4
- 2026-10-09T22:03:47.116813+00:00 — http_post — EX-009:suricata_eve.json:3
- 2026-10-09T22:03:47.116813+00:00 — http_post_context_alert — EX-009:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Đề xuất LLM — cần Analyst xem xét

Các finding cho thấy một HTTP POST và một ghi nhận http_file_transfer trên cùng flow_id 1534597800376920, cùng với file_created cho EX-009.txt. Dữ liệu hiện có cho thấy một hoạt động truyền dữ liệu đáng ngờ qua HTTP nhưng chưa xác minh được exfiltration trái phép hoặc việc nhận bền vững ở đích.

### F001

Đã quan sát một HTTP POST tới /upload trên flow_id 1534597800376920 từ 192.168.186.186 sang 192.168.186.185, với HTTP status 200 và length 9.

Trạng thái bằng chứng: supported; validator: invalid

- EX-009:suricata_eve.json:3 / flow_id: 1534597800376920
- EX-009:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-009:suricata_eve.json:3 / dst_ip: 192.168.186.185
- EX-009:suricata_eve.json:3 / http_url: /upload
- EX-009:suricata_eve.json:3 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9

### F002

Suricata fileinfo trên cùng flow_id 1534597800376920 ghi nhận http_file_transfer cho /upload với fileinfo.size 89, state CLOSED và stored false.

Trạng thái bằng chứng: supported; validator: invalid

- EX-009:suricata_eve.json:1 / flow_id: 1534597800376920
- EX-009:suricata_eve.json:1 / security_event_type: http_file_transfer
- EX-009:suricata_eve.json:1 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}

### F003

Wazuh ghi nhận file_created cho /home/kali/exfil-lab/EX-009.txt trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-009:alerts.json:1 / security_event_type: file_created
- EX-009:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-009.txt&#x27; added

### F004

Không thể xác minh từ dữ liệu hiện có rằng việc truyền qua HTTP này là exfiltration trái phép hoặc đã được nhận bền vững ở phía đích.

Trạng thái bằng chứng: insufficient_evidence; validator: invalid

- EX-009:suricata_eve.json:1 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}
- EX-009:suricata_eve.json:3 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9
- Cần bổ sung: Cần log phía đích hoặc ứng dụng /upload để xác nhận dữ liệu đã được lưu bền vững.
- Cần bổ sung: Cần bằng chứng về ủy quyền hoặc quy trình nghiệp vụ hợp lệ cho thao tác POST này.
- Cần bổ sung: Cần PCAP hoặc log server đủ để xác định rõ request/response và việc lưu trữ tại đích.

## Severity đề xuất

medium

Có HTTP POST và http_file_transfer trên cùng flow_id 1534597800376920, cùng với file_created cho EX-009.txt gần thời điểm đó, nên đây là hoạt động truyền dữ liệu đáng ngờ. Tuy nhiên, dữ liệu hiện có chưa xác minh được tính trái phép hoặc việc nhận bền vững ở đích, nên chưa đạt high/critical.

## MITRE mapping ứng viên

- T1048.003 (supported): Quan sát HTTP POST và fileinfo HTTP trên cùng flow_id 1534597800376920, kèm file_created cho EX-009.txt, phù hợp với chuyển dữ liệu qua HTTP không mã hóa trong một kênh không phải C2. Tuy nhiên, tính trái phép và việc nhận bền vững ở đích vẫn chưa được xác minh.

## Recommendations

- Xác minh log phía đích /upload để kiểm tra dữ liệu đã được lưu bền vững và có đúng là EX-009.txt hay không.
- Đối chiếu chính sách nghiệp vụ và dấu vết xác thực/ủy quyền cho phiên HTTP này trước khi kết luận exfiltration trái phép.

## Giới hạn của báo cáo

- HTTP POST, http_file_transfer và file_created chỉ cho thấy hoạt động truyền dữ liệu và tạo file, không tự chứng minh exfiltration thành công.
- Quan hệ giữa các sự kiện phụ thuộc vào cùng flow_id và liên kết thời gian; file-content identity, ủy quyền và nhận bền vững ở đích chưa được xác minh độc lập.
- Timestamps là thời điểm ghi nhận của sensor và có thể không phản ánh chính xác thứ tự nhân quả.
- Kết luận cuối cùng cần SOC Analyst review; dữ liệu hiện tại chưa đủ để khẳng định tác động hoặc mức độ trái phép cao hơn.

## Kết quả validator

Trạng thái: invalid

- raw_log_excerpt_mismatch tại /findings/0/evidence/4/observed_value: Expected a nonempty verbatim raw_log excerpt.
- raw_log_excerpt_mismatch tại /findings/3/evidence/1/observed_value: Expected a nonempty verbatim raw_log excerpt.
- relationship_membership tại /findings/1/relationship_claim: Relationship IDs must be cited and belong to context.

Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
