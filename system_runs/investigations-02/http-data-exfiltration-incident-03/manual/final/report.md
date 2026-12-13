# Điều tra INC-EX-73c1c35577923de0

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-05T15:01:32.602999+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T21:41:50.724705+00:00 → 2026-10-09T21:41:50.725137+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:41:50.724705+00:00 — http_file_transfer — EX-001:suricata_eve.json:7
- 2026-10-09T21:41:50.725137+00:00 — http_post — EX-001:suricata_eve.json:8

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- No FIM activity satisfied the configured 60-second correlation rule.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Hai source events Suricata :7 và :8 có cùng flow_id 995804804214369. Raw log của cả hai ghi nhận HTTP status 200 cho /upload; tuy vậy, các bản ghi này chưa xác minh dữ liệu đã được đích lưu bền, nội dung có nhạy cảm hay việc truyền không được phép. Chưa thể xác nhận exfiltration thành công.

### F001

Hai source events EX-001:suricata_eve.json:7 và :8 cùng có flow_id 995804804214369, xác nhận chúng thuộc cùng flow.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:7 / flow_id: 995804804214369
- EX-001:suricata_eve.json:8 / flow_id: 995804804214369

### F002

Raw log của event :7 và :8 ghi nhận status 200 cho giao dịch /upload, nhưng dữ liệu này chưa đủ chứng minh dữ liệu được lưu bền ở đích, có nội dung nhạy cảm hoặc việc truyền trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-001:suricata_eve.json:7 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:41:50.724705+0700&quot;, &quot;flow_id&quot;: 995804804214369, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 36528, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}
- EX-001:suricata_eve.json:8 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:41:50.725137+0700&quot;, &quot;flow_id&quot;: 995804804214369, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 36528, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}
- Cần bổ sung: Log server/ứng dụng xác nhận dữ liệu được nhận và lưu bền.
- Cần bổ sung: Bằng chứng xác định nội dung và độ nhạy cảm của dữ liệu.
- Cần bổ sung: Chính sách hoặc ngữ cảnh nghiệp vụ xác định việc truyền có được phép hay không.
- Cần bổ sung: Bằng chứng xác nhận kênh truyền là non-C2 nếu muốn xác nhận mapping T1048.003.

## Severity đề xuất

insufficient_evidence

Hai event ghi nhận cùng flow và status 200, nhưng không xác minh dữ liệu được lưu bền ở phía nhận, nội dung dữ liệu hoặc tính trái phép của việc truyền.

## MITRE mapping ứng viên


## Recommendations

- Đối chiếu PCAP/flow để xác minh giao dịch và phản hồi phía nhận.
Kiểm tra log server/ứng dụng và trạng thái lưu trữ phía nhận cho /upload.
Xác minh nội dung, độ nhạy cảm, mục đích nghiệp vụ và kênh truyền có phải non-C2.

## Giới hạn của báo cáo

- Phạm vi nhận định chỉ gồm hai source events Suricata trong context.
- Status 200 trong log không tự chứng minh dữ liệu được lưu bền hoặc việc truyền được cho phép.
- Không có FIM activity nào khớp cửa sổ correlation 60 giây.
- Đồng bộ clock chưa được xác minh; không dùng riêng thứ tự thời gian để khẳng định nhân quả.
- Knowledge Base là hướng dẫn điều tra, không phải bằng chứng incident.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
