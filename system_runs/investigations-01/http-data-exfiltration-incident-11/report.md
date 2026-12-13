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

Các findings cho thấy có một HTTP POST/fileinfo cùng flow tới /upload và một file_created cho EX-009.txt, nhưng chưa đủ căn cứ để xác nhận dữ liệu đã được chuyển thành công hoặc là exfiltration trái phép.

### F001

Trong cùng flow_id 1534597800376920, Suricata ghi nhận một HTTP POST từ 192.168.186.186 đến 192.168.186.185 tới /upload, kèm HTTP 200 và một bản ghi fileinfo cho cùng flow.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-009:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:47.116813+0700&quot;, &quot;flow_id&quot;: 1534597800376920, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 38740, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EX-009:suricata_eve.json:4 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:47.116813+0700&quot;, &quot;flow_id&quot;: 1534597800376920, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.185&quot;, &quot;src_port&quot;: 8081, &quot;dest_ip&quot;: &quot;192.168.186.186&quot;, &quot;dest_port&quot;: 38740, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}}

### F002

Wazuh ghi nhận file &#x27;/home/kali/exfil-lab/EX-009.txt&#x27; được thêm trên Linux-01, nhưng các sự kiện hiện có không đủ để kết luận đây là exfiltration thành công hay được ủy quyền.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-009:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-009.txt&#x27; added
Mode: realtime

- EX-009:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:47.116813+0700&quot;, &quot;flow_id&quot;: 1534597800376920, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 38740, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- Cần bổ sung: Log phía máy nhận hoặc ứng dụng /upload để xác minh dữ liệu đã được lưu nhận hay chưa
- Cần bổ sung: Bằng chứng xác thực hoặc ủy quyền cho thao tác upload
- Cần bổ sung: Bản sao hoặc hash đối chiếu phía đích để xác nhận kết quả chuyển

## Severity đề xuất

insufficient_evidence

Context hiện có cho thấy một HTTP POST/fileinfo trong cùng flow và một file_created gần thời điểm tương ứng, nhưng không có bằng chứng phía nhận, ủy quyền, hoặc xác nhận chuyển giao bền vững để kết luận exfiltration thành công hay áp dụng rõ mức medium/high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST /upload và fileinfo cho cùng flow cho thấy một ứng viên truyền dữ liệu qua HTTP không mã hóa, nhưng các sự kiện hiện có chưa xác minh được phía nhận, tính ủy quyền, hoặc việc chuyển giao thành công nên chưa đủ để xác nhận kỹ thuật này đã xảy ra.

## Recommendations

- Thu thập và đối chiếu log phía 192.168.186.185, đặc biệt là dịch vụ xử lý /upload, để xác minh dữ liệu đã được nhận và lưu hay chưa.
- Đối chiếu bối cảnh người dùng/quyền truy cập và hiện vật file nguồn trước khi kết luận đây là upload hợp lệ hay exfiltration trái phép.
- Bảo toàn flow, HTTP và FIM metadata để SOC Analyst kiểm tra bổ sung tính hợp lệ của mối liên hệ giữa file_created và HTTP POST.

## Giới hạn của báo cáo

- HTTP POST, http_file_transfer và file_created chỉ là quan sát rời rạc; không tự chứng minh exfiltration thành công hoặc trái phép.
- FIM trong context này chỉ được liên kết theo host và khoảng thời gian; không xác minh độc lập nội dung tệp hay quyền truy cập.
- Độ đồng bộ đồng hồ và độ trễ cảm biến không được xác minh.
- Không có log phía máy nhận hoặc xác nhận lưu nhận trong source_events hiện có.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
