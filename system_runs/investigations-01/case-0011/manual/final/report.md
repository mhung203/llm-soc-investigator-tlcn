# Điều tra INC-BLIND-0011

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:29:31.176877+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T21:19:41.993218+00:00 → 2026-10-09T21:22:33.293645+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:19:41.993218+00:00 — http_file_transfer — EVT-BLIND-0011-000001
- 2026-10-09T21:22:33.293645+00:00 — http_post — EVT-BLIND-0011-000002

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0011-0002: General Incident Triage
- KB-BLIND-0011-0001: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Suricata ghi nhận một fileinfo event và một HTTP POST event riêng cho endpoint /upload; timestamp của hai source event cách nhau khoảng 171,3 giây. Các record hiện có chưa xác lập server nhận/lưu bền payload, file-read hoặc authorization.

### F001

Suricata ghi nhận fileinfo event lúc 2026-10-09 21:19:41.993218 UTC cho endpoint 192.168.186.186:59522 → 192.168.186.185:8080, URL /upload. Bản ghi nêu state=CLOSED, stored=false và size=89.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0011-000001 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:19:41.993218+0700&quot;, &quot;flow_id&quot;: 469439295114597, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59522, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}

### F002

Suricata ghi nhận HTTP POST tới /upload từ 192.168.186.186:59522 đến 192.168.186.185:8080 trong flow 469439295114597 lúc 2026-10-09 21:22:33.293645 UTC.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0011-000002 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:22:33.293645+0700&quot;, &quot;flow_id&quot;: 469439295114597, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 59522, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}}

## Severity đề xuất

insufficient_evidence

Hai observation chưa xác lập response được chấp nhận/lưu bền, file-read, authorization hoặc tác động; timestamp giữa hai record chưa đồng nhất.

## MITRE mapping ứng viên


## Recommendations

- Đối chiếu PCAP ex001.pcap và application/server access logs để giải quyết chênh lệch timestamp, xác minh response/receipt; kiểm tra audit tiến trình và authorization trên Linux-01.

## Giới hạn của báo cáo

- HTTP POST không tự chứng minh server đã lưu payload hoặc hành động là trái phép.
- Fileinfo state=CLOSED không tự chứng minh file đã được đọc hoặc nội dung đã được lưu tại đích.
- Hai source event có timestamp cách nhau khoảng 171,3 giây; cần đối chiếu nguồn thời gian và PCAP.
- Kết luận chỉ áp dụng cho các source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
