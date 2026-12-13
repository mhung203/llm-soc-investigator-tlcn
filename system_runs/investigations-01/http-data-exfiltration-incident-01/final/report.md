# Điều tra INC-EX-5dfc4cc4e7a1d247

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T20:09:49.256539+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: http_data_exfiltration
Thời gian: 2026-10-09T21:19:41.993218+00:00 → 2026-10-09T21:22:33.293645+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:19:41.993218+00:00 — http_file_transfer — EX-001:suricata_eve.json:1
- 2026-10-09T21:22:33.293645+00:00 — http_post — EX-001:suricata_eve.json:2

## Giới hạn dữ liệu

- HTTP POST and related Suricata evidence do not by themselves prove confidential data exfiltration.
- No FIM activity satisfied the configured 60-second correlation rule.

## Knowledge hướng dẫn

- MITRE-T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- PB-HTTP-01: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Có 2 quan sát được hỗ trợ: một sự kiện http_file_transfer và một sự kiện http_post trên cùng flow HTTP. Tuy nhiên, các bằng chứng hiện có chưa đủ để kết luận dữ liệu đã được exfiltration thành công.

### F001

Quan sát sự kiện có security_event_type là http_file_transfer.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:1 / security_event_type: http_file_transfer

### F002

Quan sát sự kiện có security_event_type là http_post.

Trạng thái bằng chứng: supported; validator: requires_review

- EX-001:suricata_eve.json:2 / security_event_type: http_post

### F003

Chưa thể xác định rằng dữ liệu đã được exfiltration thành công qua luồng HTTP này.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- EX-001:suricata_eve.json:1 / flow_id: 469439295114597
- EX-001:suricata_eve.json:2 / flow_id: 469439295114597
- EX-001:suricata_eve.json:1 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:19:41.993218+0700&quot;, &quot;flow_id&quot;: 469439295114597, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59522, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}
- EX-001:suricata_eve.json:2 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:22:33.293645+0700&quot;, &quot;flow_id&quot;: 469439295114597, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59522, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}}
- Cần bổ sung: Bằng chứng xác nhận phía nhận đã nhận và lưu dữ liệu.
- Cần bổ sung: Bằng chứng về nội dung hoặc tính nhạy cảm của payload.
- Cần bổ sung: Bằng chứng cho thấy phiên POST là hành vi được ủy quyền hoặc hợp lệ.
- Cần bổ sung: Bằng chứng host-side hoặc FIM khớp quy tắc 60 giây để liên kết thêm ngữ cảnh.

## Severity đề xuất

insufficient_evidence

Hai sự kiện HTTP cùng flow cho thấy một POST và một bản ghi fileinfo, nhưng không có bằng chứng xác nhận việc nhận dữ liệu ở đích, tính nhạy cảm của dữ liệu, tính trái phép, hoặc việc exfiltration đã hoàn tất. Vì vậy chưa đủ căn cứ để áp dụng rõ mức medium, high hoặc critical.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Các sự kiện cho thấy lưu lượng HTTP POST và fileinfo trên cùng flow_id, phù hợp với một ứng viên kiểm tra cho Exfiltration Over Unencrypted Non-C2 Protocol; tuy nhiên chưa có bằng chứng về việc truyền dữ liệu đã hoàn tất, phía nhận đã lưu dữ liệu, hoặc tính trái phép của hành vi.

## Recommendations

- Xác minh với chủ sở hữu dịch vụ/ứng dụng xem POST /upload là lưu lượng hợp lệ hay không, và đối chiếu với ngữ cảnh nghiệp vụ.
- Rà soát PCAP và metadata HTTP/flow để tìm phản hồi, xác nhận phía nhận, hoặc dấu vết lưu trữ ở đích trước khi kết luận exfiltration.
- Thu thập thêm telemetry host-side hoặc FIM trong cùng khung thời gian nếu còn khả năng, nhưng chỉ dùng để bổ sung xác minh chứ không thay thế bằng chứng truyền dữ liệu.

## Giới hạn của báo cáo

- HTTP POST và fileinfo liên quan không tự chứng minh exfiltration thành công hoặc dữ liệu nhạy cảm.
- Không có FIM nào khớp quy tắc 60 giây theo mô tả correlation; vì vậy không thể dùng FIM để củng cố kết luận.
- Raw log và metadata mạng là dữ liệu điều tra, nhưng chưa đủ để khẳng định tính trái phép hoặc tác động.
- Kết quả này chỉ là đề xuất điều tra; SOC Analyst cần xem xét cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
