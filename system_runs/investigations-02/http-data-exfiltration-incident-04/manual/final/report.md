# Điều tra INC-EX-126a741cd41ae18b

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-05T15:27:53.999463+00:00.**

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

Wazuh ghi nhận file /home/kali/exfil-lab/EX-002.txt được thêm trên Linux-01. Suricata ghi nhận HTTP POST và fileinfo trên flow_id 587510258676591; context cho biết hash của file FIM và POST body khớp. Log cũng có alert ET INFO Python BaseHTTP ServerBanner. Các bằng chứng này chưa xác minh quan hệ nhân quả từ tiến trình đọc file đến giao dịch, tính trái phép hoặc việc dữ liệu được lưu bền ở đích; chưa đủ căn cứ xác nhận exfiltration độc hại.

### F001

Wazuh ghi nhận một sự kiện file_created trên Linux-01 cho file /home/kali/exfil-lab/EX-002.txt.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-002:alerts.json:1 / security_event_type: file_created
- EX-002:alerts.json:1 / host: Linux-01
- EX-002:alerts.json:1 / raw_log: File &#x27;/home/kali/exfil-lab/EX-002.txt&#x27; added
Mode: realtime


### F002

Context liên kết file FIM ở EX-002:alerts.json:1 với POST body ở EX-002:suricata_eve.json:3 và ghi nhận hash SHA-256 khớp. Điều này xác nhận content match trong context, không tự chứng minh file-read/process causality hoặc việc truyền được cho phép.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-002:alerts.json:1 / security_event_type: file_created
- EX-002:suricata_eve.json:3 / security_event_type: http_post

### F003

Dù các log Suricata ghi nhận HTTP status 200 và có alert ET INFO Python BaseHTTP ServerBanner, dữ liệu hiện có chưa xác minh giao dịch là trái phép, dữ liệu nhạy cảm hoặc được lưu bền tại đích.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-002:suricata_eve.json:2 / signature: ET INFO Python BaseHTTP ServerBanner
- EX-002:suricata_eve.json:3 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:01:41.412016+0700&quot;, &quot;flow_id&quot;: 587510258676591, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 49286, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- EX-002:suricata_eve.json:4 / security_event_type: http_file_transfer
- Cần bổ sung: Process/file-read telemetry liên kết tiến trình nguồn với giao dịch POST.
- Cần bổ sung: Log ứng dụng hoặc lưu trữ phía nhận xác nhận dữ liệu được lưu bền.
- Cần bổ sung: Bằng chứng xác định nội dung và độ nhạy cảm của file.
- Cần bổ sung: Chính sách/ngữ cảnh nghiệp vụ xác định việc truyền có được phép hay không.
- Cần bổ sung: Bằng chứng xác nhận kênh truyền là non-C2 nếu muốn xác nhận T1048.003.

## Severity đề xuất

insufficient_evidence

Có quan sát file FIM, POST và hash nội dung khớp trong context, nhưng chưa xác minh file-read/process causality, quyền truyền, độ nhạy cảm của dữ liệu hoặc lưu bền tại đích.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- FIM được liên kết theo host và thời gian; chưa xác minh tiến trình đọc file gây ra giao dịch.
- Hash khớp cho thấy nội dung quan sát được trùng, không tự chứng minh tính nhân quả hoặc việc truyền được cho phép.
- HTTP status 200 không tự chứng minh dữ liệu đã được lưu bền ở phía nhận.
- Alert ET INFO Python BaseHTTP ServerBanner là alert thông tin, không đặc hiệu cho exfiltration.
- Đồng bộ clock chưa được xác minh.
- Knowledge Base là hướng dẫn điều tra, không phải bằng chứng incident.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
