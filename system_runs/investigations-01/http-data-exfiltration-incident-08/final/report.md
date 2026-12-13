# Điều tra INC-EX-f8039324c5f475a1

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T20:53:15.644561+00:00.**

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

Wazuh ghi nhận tạo EX-006.txt; hash của file khớp với body HTTP POST hoàn chỉnh 89 byte tới /upload, có phản hồi HTTP 200. Đây là content match trong các record và hoạt động truyền đáng ngờ, nhưng không chứng minh file-read/quan hệ nhân quả, ủy quyền hoặc lưu bền phía nhận; exfiltration thành công chưa được xác nhận.

### F001

Suricata ghi nhận sự kiện http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:suricata_eve.json:3 / security_event_type: http_post
- EX-006:suricata_eve.json:3 / flow_id: 851141798510889
- EX-006:suricata_eve.json:3 / src_ip: 192.168.186.186
- EX-006:suricata_eve.json:3 / dst_ip: 192.168.186.185
- EX-006:suricata_eve.json:3 / http_url: /upload

### F002

EX-006:suricata_eve.json:1, EX-006:suricata_eve.json:3 và EX-006:suricata_eve.json:4 cùng có flow_id 851141798510889, nên thuộc cùng một flow.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:suricata_eve.json:1 / flow_id: 851141798510889
- EX-006:suricata_eve.json:3 / flow_id: 851141798510889
- EX-006:suricata_eve.json:4 / flow_id: 851141798510889

### F003

Suricata ghi nhận sự kiện http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:suricata_eve.json:4 / security_event_type: http_file_transfer
- EX-006:suricata_eve.json:4 / flow_id: 851141798510889
- EX-006:suricata_eve.json:4 / src_ip: 192.168.186.185
- EX-006:suricata_eve.json:4 / dst_ip: 192.168.186.186

### F004

Wazuh ghi nhận sự kiện file_created đối với EX-006.txt.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:alerts.json:1 / security_event_type: file_created
- EX-006:alerts.json:1 / host: Linux-01
- EX-006:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-006.txt&#x27; added
Mode: realtime


### F005

SHA-256 của file EX-006.txt được ghi nhận trong FIM trùng với SHA-256 của HTTP POST body hoàn chỉnh được Suricata quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-006:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-006.txt&#x27; added
Mode: realtime

- EX-006:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:53.119920+0700&quot;, &quot;flow_id&quot;: 851141798510889, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 37594, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

medium

Medium phù hợp rubric cho hoạt động truyền dữ liệu đáng ngờ: EX-006:alerts.json:1 ghi nhận tạo EX-006.txt; EX-006:suricata_eve.json:3 ghi body POST hoàn chỉnh 89 byte, HTTP 200 và SHA-256 trùng FIM; EX-006:suricata_eve.json:1 và :4 ghi fileinfo trên cùng flow. Hash match không chứng minh file-read/process causality, authorization hoặc lưu bền phía nhận; chưa đủ căn cứ cho high hoặc kết luận exfiltration thành công.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): EX-006:suricata_eve.json:1, :3 và :4 ghi HTTP POST/fileinfo cùng flow; EX-006:alerts.json:1 và EX-006:suricata_eve.json:3 có content hash match. Đây là cơ sở xem T1048.003 như ứng viên, nhưng context chưa xác minh non-C2, file-read/process causality, authorization hoặc receiver persistence; status giữ insufficient_evidence.

## Recommendations

- Xác minh log phía máy chủ/ứng dụng đích về việc tiếp nhận và lưu bền; đối chiếu kết quả với FIM–POST hash match và PCAP.
- Rà soát nguồn gốc và tính được phép của EX-006.txt, bao gồm ngữ cảnh tạo file và kỳ vọng nghiệp vụ, trước khi kết luận về exfiltration.

## Giới hạn của báo cáo

- EX-006:suricata_eve.json:1, :3 và :4 ghi nhận POST/fileinfo cùng HTTP 200; các sự kiện này không tự xác nhận exfiltration thành công hoặc trái phép.
- EX-006:alerts.json:1 và EX-006:suricata_eve.json:3 có SHA-256 khớp; content match không chứng minh file-read/process causality, authorization hoặc receiver-side durable receipt.
- Các FIM candidates EX-003:alerts.json:1, EX-004:alerts.json:1 và EX-005:alerts.json:1 có hash khác body POST tại EX-006:suricata_eve.json:3; host/time proximity không xác nhận quan hệ nhân quả.
- Provenance của EX-006:alerts.json:1 và EX-006:suricata_eve.json:3 đánh dấu clock synchronization chưa được xác minh; sensor latency cũng chưa rõ.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
