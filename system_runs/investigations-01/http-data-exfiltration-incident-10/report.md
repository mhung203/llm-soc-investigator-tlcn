# Điều tra INC-EX-6f7240b4ca97411a

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:02:34.932000+00:00 → 2026-10-09T22:03:29.139433+00:00
Source events: 12

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_mismatch: EX-005:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-005:archives.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-006:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-006:archives.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-007:alerts.json:1, EX-008:suricata_eve.json:3
- content_mismatch: EX-007:archives.json:1, EX-008:suricata_eve.json:3
- content_match: EX-008:alerts.json:1, EX-008:suricata_eve.json:3
- content_match: EX-008:archives.json:1, EX-008:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 8

## Timeline

- 2026-10-09T22:02:34.932000+00:00 — file_created — EX-005:alerts.json:1, EX-005:archives.json:1
- 2026-10-09T22:02:52.843000+00:00 — file_created — EX-006:alerts.json:1, EX-006:archives.json:1
- 2026-10-09T22:03:10.863000+00:00 — file_created — EX-007:alerts.json:1, EX-007:archives.json:1
- 2026-10-09T22:03:28.851000+00:00 — file_created — EX-008:alerts.json:1, EX-008:archives.json:1
- 2026-10-09T22:03:29.138404+00:00 — http_file_transfer — EX-008:suricata_eve.json:1
- 2026-10-09T22:03:29.139433+00:00 — http_file_transfer — EX-008:suricata_eve.json:4
- 2026-10-09T22:03:29.139433+00:00 — http_post — EX-008:suricata_eve.json:3
- 2026-10-09T22:03:29.139433+00:00 — http_post_context_alert — EX-008:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Đề xuất LLM — cần Analyst xem xét

Các findings cho thấy một tệp /home/kali/exfil-lab/EX-008.txt được ghi nhận tạo mới và cùng một flow Suricata có cả http_post lẫn http_file_transfer tới /upload. Tuy nhiên, dữ liệu hiện có chưa đủ để xác nhận việc chuyển tệp đã hoàn tất hoặc đây là exfiltration thành công.

### F001

Wazuh ghi nhận sự kiện file_created cho tệp /home/kali/exfil-lab/EX-008.txt trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:alerts.json:1 / security_event_type: file_created
- EX-008:alerts.json:1 / host: Linux-01
- EX-008:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-008.txt&#x27; added
Mode: realtime


### F002

Suricata ghi nhận http_post và http_file_transfer trên cùng flow_id 689311728079274 cho URL /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-008:suricata_eve.json:3 / flow_id: 689311728079274
- EX-008:suricata_eve.json:3 / security_event_type: http_post
- EX-008:suricata_eve.json:3 / http_url: /upload
- EX-008:suricata_eve.json:4 / flow_id: 689311728079274
- EX-008:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-008:suricata_eve.json:4 / http_url: /upload

### F003

Chưa thể xác định từ dữ liệu hiện có rằng HTTP POST này đã hoàn tất chuyển tệp hoặc dẫn tới exfiltration thành công.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-008:suricata_eve.json:3 / raw_log: &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}
- EX-008:suricata_eve.json:4 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}
- Cần bổ sung: Bản ghi phía máy đích hoặc server-side xác nhận đã nhận và lưu nội dung /upload.
- Cần bổ sung: Nhật ký ứng dụng/dịch vụ trên 192.168.186.185 để xác minh việc nhận tệp.
- Cần bổ sung: Bằng chứng về quyền/ủy quyền hoặc ngữ cảnh để kết luận hành vi là hợp lệ hay trái phép.

## Severity đề xuất

insufficient_evidence

Dữ liệu hiện có chỉ hỗ trợ việc quan sát file_created và một luồng HTTP POST/http_file_transfer, nhưng không có bằng chứng xác nhận transfer_completed, receiver confirmation hoặc tính trái phép. Fileinfo còn ghi stored=false, nên chưa đủ căn cứ áp dụng mức medium/high theo rubric.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Có quan sát HTTP POST /upload và http_file_transfer trên cùng flow, nhưng dữ liệu hiện có chưa xác nhận chuyển tệp hoàn tất, bên nhận lưu bền dữ liệu, hay tính trái phép; do đó chỉ xem là ứng viên cần review.

## Recommendations

- Xác minh log phía máy đích và trạng thái lưu trữ trên 192.168.186.185 để kiểm tra việc nhận nội dung của POST /upload.
- Đối chiếu thêm bằng chứng endpoint trên Linux-01 để xác định cách tạo ra /home/kali/exfil-lab/EX-008.txt và liệu file này có liên quan đến hoạt động truyền tải hay không.
- Lưu giữ pcap và các bản ghi Suricata/Wazuh để SOC Analyst xác nhận quan hệ giữa file_created và luồng HTTP trước khi kết luận exfiltration.

## Giới hạn của báo cáo

- Các source events không xác nhận transfer_completed, receiver confirmation hoặc quyền/ủy quyền.
- Wazuh FIM linkage chỉ dựa trên host và độ gần thời gian; không xác minh độc lập danh tính nội dung hay quan hệ nhân quả.
- Đồng hồ nguồn chưa được xác minh đồng bộ; timestamp chỉ là quan sát cảm biến.
- Bằng chứng hiện có chưa đủ để khẳng định exfiltration thành công.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
