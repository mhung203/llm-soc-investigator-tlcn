# Điều tra INC-EX-435713b2730c580a

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-05T14:27:45.027719+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T21:36:00.160887+00:00 → 2026-10-09T21:40:33.243364+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:36:00.160887+00:00 — http_file_transfer — EX-001:suricata_eve.json:4
- 2026-10-09T21:40:33.243364+00:00 — http_post — EX-001:suricata_eve.json:5

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- No FIM activity satisfied the configured 60-second correlation rule.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Suricata ghi nhận fileinfo và HTTP POST tới /upload trên cùng flow_id 1384299605536744. Dữ liệu hiện có chưa xác minh hệ thống đích đã nhận hoặc lưu dữ liệu, nội dung có nhạy cảm hay việc truyền không được phép; chưa thể xác nhận exfiltration thành công.

### F001

Hai source events EX-001:suricata_eve.json:4 và :5 cùng có flow_id 1384299605536744, xác nhận chúng thuộc cùng flow.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:4 / flow_id: 1384299605536744
- EX-001:suricata_eve.json:5 / flow_id: 1384299605536744

### F002

Fileinfo và HTTP POST trong context chưa đủ chứng minh dữ liệu đã được hệ thống đích nhận hoặc lưu bền, nội dung dữ liệu có nhạy cảm, hay việc truyền là trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-001:suricata_eve.json:4 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:36:00.160887+0700&quot;, &quot;flow_id&quot;: 1384299605536744, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 50674, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}
- EX-001:suricata_eve.json:5 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:40:33.243364+0700&quot;, &quot;flow_id&quot;: 1384299605536744, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 50674, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}}
- Cần bổ sung: HTTP response hoặc xác nhận độc lập từ hệ thống nhận cho flow này.
- Cần bổ sung: Log server/ứng dụng chứng minh dữ liệu được nhận và lưu bền.
- Cần bổ sung: Bằng chứng phía nguồn xác định nội dung và độ nhạy cảm của dữ liệu.
- Cần bổ sung: Chính sách hoặc ngữ cảnh nghiệp vụ về việc truyền có được phép hay không.

## Severity đề xuất

insufficient_evidence

Hai event xác nhận fileinfo và HTTP POST trên cùng flow, nhưng chưa đủ xác minh receipt/lưu bền ở đích, nội dung dữ liệu hoặc việc truyền trái phép.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Giữ làm mapping ứng viên; chưa xác minh exfiltration đã xảy ra hoặc kênh truyền là non-C2.

## Recommendations

- Đối chiếu PCAP/flow gốc để tìm response và xác nhận giao dịch ở phía nhận.
Kiểm tra log web server/ứng dụng và trạng thái lưu trữ tại máy nhận cho /upload.
Xác minh nội dung, độ nhạy cảm, tính hợp lệ nghiệp vụ và việc kênh truyền có phải non-C2.

## Giới hạn của báo cáo

- Phạm vi nhận định chỉ gồm hai source events Suricata trong context.
- Không có FIM activity nào khớp cửa sổ correlation 60 giây.
- Đồng bộ clock chưa được xác minh; không dùng riêng thứ tự thời gian để khẳng định nhân quả.
- Knowledge Base là hướng dẫn điều tra, không phải bằng chứng incident.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
