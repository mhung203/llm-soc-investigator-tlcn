# Điều tra INC-EX-f8039324c5f475a1

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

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

## Đề xuất LLM — cần Analyst xem xét

Các findings ghi nhận một file_created cho EX-006.txt và các sự kiện Suricata http_post/http_file_transfer trên cùng flow_id 851141798510889. Tuy nhiên, bằng chứng hiện có chưa đủ để xác nhận chuyển dữ liệu trái phép hoặc exfiltration thành công.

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


## Severity đề xuất

medium

Mức medium phù hợp vì có chuỗi quan sát đáng ngờ gồm http_post và http_file_transfer trên cùng flow_id 851141798510889, kèm file_created cho EX-006.txt. Tuy nhiên, bằng chứng hiện có chưa xác minh được ủy quyền, đích nhận, hay việc dữ liệu đã được nhận/lưu bền ở phía ngoài, nên chưa đủ điều kiện high hoặc critical.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST và http_file_transfer trên cùng flow phù hợp với khả năng exfiltration qua HTTP, nhưng bằng chứng hiện có chưa đủ để khẳng định việc truyền dữ liệu là trái phép hoặc đã hoàn tất. File_created cho EX-006.txt chỉ cho thấy có tệp trên máy nguồn, không chứng minh việc gửi thành công ra ngoài.

## Recommendations

- Xác minh với log phía máy chủ/ứng dụng đích xem yêu cầu POST /upload có được tiếp nhận và lưu bền hay không, đồng thời đối chiếu với PCAP để xác nhận kết quả truyền.
- Rà soát nguồn gốc và tính được phép của EX-006.txt, bao gồm ngữ cảnh tạo file và kỳ vọng nghiệp vụ, trước khi kết luận về exfiltration.

## Giới hạn của báo cáo

- HTTP POST, http_file_transfer và file_created là các quan sát riêng lẻ; chúng không tự chứng minh exfiltration thành công hoặc trái phép.
- Liên kết FIM theo host và thời gian chỉ là ghép cặp điều tra; đồng bộ clock và độ trễ sensor chưa được xác minh.
- Không có bằng chứng độc lập về ủy quyền, đích nhận, hoặc lưu bền ở phía server.
- Knowledge documents và retrieval score chỉ là hướng dẫn điều tra, không phải bằng chứng của incident.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
