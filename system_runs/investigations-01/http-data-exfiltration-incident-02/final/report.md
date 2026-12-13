# Điều tra INC-EX-435713b2730c580a

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T20:14:12.726553+00:00.**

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

Đã ghi nhận một sự kiện http_post và một sự kiện http_file_transfer trên cùng flow; tuy nhiên chưa đủ căn cứ để xác nhận exfiltration dữ liệu thành công qua HTTP.

### F001

Sự kiện EX-001:suricata_eve.json:5 được gán security_event_type là http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:5 / security_event_type: http_post

### F002

Sự kiện EX-001:suricata_eve.json:4 được gán security_event_type là http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:4 / security_event_type: http_file_transfer

### F003

Hai sự kiện EX-001:suricata_eve.json:4 và EX-001:suricata_eve.json:5 cùng có flow_id 1384299605536744.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:4 / flow_id: 1384299605536744
- EX-001:suricata_eve.json:5 / flow_id: 1384299605536744

### F004

Chưa thể xác nhận exfiltration dữ liệu thành công qua HTTP từ các sự kiện hiện có.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-001:suricata_eve.json:4 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}
- EX-001:suricata_eve.json:5 / raw_log: &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}}
- Cần bổ sung: Log máy chủ đích hoặc phản hồi ứng dụng xác nhận dữ liệu đã được nhận và lưu bền vững.
- Cần bổ sung: Bằng chứng đối chiếu để xác định thao tác upload là hợp lệ hay trái phép.
- Cần bổ sung: Thông tin phía nhận cho thấy nội dung đã được xử lý/ghi nhận thành công ở đích.

## Severity đề xuất

insufficient_evidence

Có quan sát http_post, http_file_transfer và mối liên hệ cùng flow_id 1384299605536744, nhưng chưa có bằng chứng xác nhận dữ liệu đã được nhận/lưu bền vững ở đích hoặc chứng cứ cho thấy chuyển dữ liệu là trái phép; vì vậy chưa thể áp dụng rõ mức medium hay high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Quan sát http_post, http_file_transfer và cùng flow_id phù hợp với khả năng truyền dữ liệu qua HTTP, nhưng còn thiếu xác nhận về kết quả truyền ở phía nhận và tính trái phép của hành vi.

## Recommendations

- Đối chiếu log máy chủ đích và phản hồi ứng dụng cho endpoint /upload để xác nhận dữ liệu có được nhận và lưu bền vững hay không.
- Xác minh với chủ dịch vụ/ứng dụng xem lưu lượng HTTP POST quan sát được có thuộc hoạt động hợp lệ hay không.
- Giữ nguyên PCAP và metadata HTTP để SOC Analyst đối chiếu thủ công với hồ sơ tài sản, ngữ cảnh nghiệp vụ và dấu hiệu trái phép nếu có.

## Giới hạn của báo cáo

- Dữ liệu hiện có chỉ cho thấy HTTP POST và fileinfo Suricata; bản thân chúng không chứng minh exfiltration thành công hoặc dữ liệu nhạy cảm đã bị chuyển ra ngoài.
- Không có FIM activity nào thỏa quy tắc tương quan 60 giây, nên không có đối chiếu host-side trong incident này.
- Các bản ghi mạng là quan sát sensor và chưa xác nhận quyền truy cập, tính hợp lệ của thao tác upload hay việc nhận bền vững ở phía đích.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
