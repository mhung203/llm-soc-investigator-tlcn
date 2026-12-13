# Điều tra INC-EX-126a741cd41ae18b

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T10:06:05.400701+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T22:01:41.154000+00:00 → 2026-10-09T22:01:41.412016+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EX-002:alerts.json:1, EX-002:suricata_eve.json:3
- content_match: EX-002:archives.json:1, EX-002:suricata_eve.json:3

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:01:41.154000+00:00 — file_created — EX-002:alerts.json:1, EX-002:archives.json:1
- 2026-10-09T22:01:41.411825+00:00 — http_file_transfer — EX-002:suricata_eve.json:1
- 2026-10-09T22:01:41.412016+00:00 — http_file_transfer — EX-002:suricata_eve.json:4
- 2026-10-09T22:01:41.412016+00:00 — http_post — EX-002:suricata_eve.json:3
- 2026-10-09T22:01:41.412016+00:00 — http_post_context_alert — EX-002:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- FIM is linked by host and temporal proximity; file-content identity and successful transfer are not independently verified.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Các finding cho thấy có file_created đối với EX-002.txt và các quan sát http_post/http_file_transfer trên lưu lượng HTTP liên quan, nhưng chưa đủ căn cứ để xác nhận exfiltration thành công hay được ủy quyền hợp lệ.

### F001

Quan sát được sự kiện http_post trên flow 587510258676591 từ 192.168.186.186:49286 đến 192.168.186.185:8081 tại URL /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-002:suricata_eve.json:3 / security_event_type: http_post
- EX-002:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-002:suricata_eve.json:3 / dst_ip: 192.168.186.185
- EX-002:suricata_eve.json:3 / src_port: 49286
- EX-002:suricata_eve.json:3 / dst_port: 8081
- EX-002:suricata_eve.json:3 / http_url: /upload
- EX-002:suricata_eve.json:3 / flow_id: 587510258676591

### F002

Quan sát được sự kiện http_file_transfer trên flow 587510258676591 từ 192.168.186.185:8081 đến 192.168.186.186:49286 tại URL /upload.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-002:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-002:suricata_eve.json:4 / src_ip: 192.168.186.185
- EX-002:suricata_eve.json:4 / dst_ip: 192.168.186.186
- EX-002:suricata_eve.json:4 / src_port: 8081
- EX-002:suricata_eve.json:4 / dst_port: 49286
- EX-002:suricata_eve.json:4 / http_url: /upload
- EX-002:suricata_eve.json:4 / flow_id: 587510258676591

### F003

Quan sát được sự kiện file_created cho file &#x27;/home/kali/exfil-lab/EX-002.txt&#x27; trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-002:alerts.json:1 / security_event_type: file_created
- EX-002:alerts.json:1 / host: Linux-01
- EX-002:alerts.json:1 / agent_ip: 192.168.186.186
- EX-002:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-002.txt&#x27; added
Mode: realtime


### F004

Trên cùng flow 587510258676591, có quan sát http_post và http_file_transfer, nhưng dữ liệu hiện có chưa đủ để xác nhận chuyển giao đã thành công hoặc được lưu bền tại đích.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-002:suricata_eve.json:3 / security_event_type: http_post
- EX-002:suricata_eve.json:3 / flow_id: 587510258676591
- EX-002:suricata_eve.json:3 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9
- EX-002:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-002:suricata_eve.json:4 / flow_id: 587510258676591
- EX-002:suricata_eve.json:4 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}
- Cần bổ sung: Bản ghi phía máy chủ/ứng dụng đích xác nhận đã nhận và lưu bền nội dung POST.
- Cần bổ sung: Bằng chứng xác minh quyền hợp lệ cho hành vi upload.
- Cần bổ sung: Dấu hiệu bổ sung cho thấy nội dung truyền đi là dữ liệu nhạy cảm hoặc trái phép.

## Severity đề xuất

insufficient_evidence

Dữ liệu hiện có xác nhận file_created và các quan sát HTTP POST/http_file_transfer, nhưng chưa có bằng chứng độc lập về quyền hợp lệ, đích nhận, hoặc việc lưu bền/nhận thành công ở phía đích; vì vậy chưa đủ căn cứ áp dụng rõ low/medium/high/critical theo rubric.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Quan sát được HTTP POST và HTTP file transfer trên cùng flow, phù hợp với khả năng exfiltration qua HTTP không mã hóa; tuy nhiên chưa có bằng chứng độc lập về ủy quyền, dữ liệu nhạy cảm, hoặc việc chuyển giao đã được lưu bền/tạo thành công ở phía đích.

## Recommendations

- Xác minh log phía máy chủ/ứng dụng đích để tìm bản ghi tương ứng với POST /upload và xác nhận có nhận hoặc lưu bền nội dung hay không.
- Đối chiếu quy trình nghiệp vụ và quyền hợp lệ cho việc tạo file EX-002.txt rồi gửi qua HTTP để phân biệt hoạt động hợp pháp với chuyển giao dữ liệu đáng ngờ.
- Bảo toàn và rà soát thêm artefact mạng/host liên quan nếu cần kết luận rõ hơn về T1048.003.

## Giới hạn của báo cáo

- Dữ liệu hiện có chỉ cho phép xác nhận các quan sát file_created và HTTP; chưa xác minh được exfiltration thành công.
- FIM được liên kết theo host và thời gian; file-content identity và transfer outcome không được xác minh độc lập.
- Severity được đề xuất ở mức insufficient_evidence vì chưa đủ căn cứ áp dụng rõ một mức cao hơn.
- Kết quả này cần SOC Analyst review trước khi kết luận cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
