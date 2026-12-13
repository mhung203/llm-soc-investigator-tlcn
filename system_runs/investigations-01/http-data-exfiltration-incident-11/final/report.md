# Điều tra INC-EX-1a78e93d876a986d

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:11:07.796646+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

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

## Nội dung sau quyết định Analyst

Suricata ghi nhận POST /upload và fileinfo trên cùng flow, với body request hoàn chỉnh 89 byte; SHA-256 body khớp với hash FIM của EX-009.txt. Có phản hồi HTTP 200, nhưng chưa có log máy nhận xác nhận lưu nhận hoặc bằng chứng authorization. Đây là hoạt động truyền dữ liệu đáng ngờ, chưa đủ căn cứ kết luận exfiltration thành công hay trái phép.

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

### F003

SHA-256 được ghi nhận cho EX-009.txt trong Wazuh FIM trùng với SHA-256 của body POST hoàn chỉnh 89 byte mà Suricata quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-009:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-009.txt&#x27; added
Mode: realtime

- EX-009:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:03:47.116813+0700&quot;, &quot;flow_id&quot;: 1534597800376920, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 38740, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

medium

Medium phù hợp với hoạt động truyền dữ liệu đáng ngờ: EX-009:suricata_eve.json:3 ghi nhận body POST hoàn chỉnh 89 byte và HTTP 200; EX-009:alerts.json:1 có SHA-256 content_match với body; EX-009:suricata_eve.json:3 và :4 cho thấy POST/fileinfo trên cùng flow. Hash match không xác minh file-read/process causality, authorization hoặc receiver-side durable receipt; chưa đủ căn cứ kết luận exfiltration thành công hoặc nâng lên high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST /upload, fileinfo cùng flow và content_match giữa EX-009.txt với body POST là hành vi ứng viên để tiếp tục review. Context chưa xác minh đây là non-C2 channel, transfer không được phép hoặc receiver-side durable receipt; technique chưa được xác nhận.

## Recommendations

- Thu thập và đối chiếu log phía 192.168.186.185, đặc biệt là dịch vụ xử lý /upload, để xác minh dữ liệu đã được nhận và lưu hay chưa.
- Đối chiếu bối cảnh người dùng/quyền truy cập và hiện vật file nguồn trước khi kết luận đây là upload hợp lệ hay exfiltration trái phép.
- Bảo toàn flow, HTTP và FIM metadata để SOC Analyst kiểm tra bổ sung tính hợp lệ của mối liên hệ giữa file_created và HTTP POST.

## Giới hạn của báo cáo

- Suricata ghi nhận body POST hoàn chỉnh và HTTP 200, nhưng source_events không có xác nhận độc lập từ dịch vụ/máy nhận về lưu bền nội dung.
- SHA-256 equality xác nhận cùng bytes trong FIM và body POST; không chứng minh file-read/process causality, authorization hoặc hành vi trái phép.
- Các FIM candidates EX-006, EX-007 và EX-008 có hash khác body POST; clock synchronization và sensor latency chưa được xác minh.
- Dữ liệu hiện có chưa đủ để kết luận exfiltration thành công hoặc trái phép.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
