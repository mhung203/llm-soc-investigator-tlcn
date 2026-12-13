# Điều tra INC-EX-73c1c35577923de0

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T20:17:08.427580+00:00.**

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

Các finding ghi nhận một sự kiện http_file_transfer và một sự kiện http_post trong cùng flow. Tuy nhiên, bằng chứng hiện có chưa xác nhận exfiltration thành công hoặc dữ liệu được nhận và lưu bền vững ở đích.

### F001

Sự kiện EX-001:suricata_eve.json:7 được phân loại là http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:7 / security_event_type: http_file_transfer

### F002

Sự kiện EX-001:suricata_eve.json:8 được phân loại là http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:8 / security_event_type: http_post

### F003

Hai sự kiện EX-001:suricata_eve.json:7 và EX-001:suricata_eve.json:8 có cùng flow_id 995804804214369.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:7 / flow_id: 995804804214369
- EX-001:suricata_eve.json:8 / flow_id: 995804804214369

### F004

Hiện chưa thể xác nhận từ dữ liệu này rằng transfer HTTP đã thành công như một hoạt động exfiltration hoặc dữ liệu đã được nhận bền vững ở đích.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-001:suricata_eve.json:7 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89
- EX-001:suricata_eve.json:8 / raw_log: &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}
- Cần bổ sung: Bằng chứng xác nhận phía nhận đã lưu hoặc nhận dữ liệu
- Cần bổ sung: Bằng chứng về nội dung hoặc file digest để đối chiếu giữa nguồn và đích
- Cần bổ sung: Dữ liệu về ủy quyền hoặc tính hợp lệ nghiệp vụ của transfer

## Severity đề xuất

insufficient_evidence

Dữ liệu hiện có chỉ cho thấy một http_file_transfer và một http_post trong cùng flow, kèm phản hồi HTTP 200; chưa có bằng chứng phía nhận, nội dung tệp, tính trái phép hoặc xác nhận lưu bền vững để nâng lên medium hoặc high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): HTTP POST và fileinfo trong cùng flow phù hợp với ứng viên Exfiltration Over Unencrypted Non-C2 Protocol, nhưng còn thiếu bằng chứng về dữ liệu nhạy cảm, đích nhận, ủy quyền và việc truyền thành công.

## Recommendations

- Xác minh phía nhận, nhật ký ứng dụng và bằng chứng lưu bền vững của transfer này trước khi kết luận exfiltration.
- Đối chiếu flow_id và metadata HTTP để đảm bảo hai bản ghi thực sự thuộc cùng một luồng và không thiếu sự kiện liên quan.
- Nếu cần gắn nhãn MITRE, giữ T1048.003 ở mức ứng viên cho đến khi có xác nhận từ phía nhận hoặc đối chiếu file integrity.

## Giới hạn của báo cáo

- Chỉ có hai sự kiện Suricata HTTP liên quan; không có FIM nào thỏa quy tắc 60 giây.
- HTTP POST/fileinfo và mã phản hồi 200 không tự xác nhận exfiltration thành công.
- Không có bằng chứng về nội dung tệp, xác nhận phía nhận hoặc ủy quyền nghiệp vụ trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
