# Điều tra INC-BLIND-0012

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:52:46.012087+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T21:36:00.160887+00:00 → 2026-10-09T21:40:33.243364+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:36:00.160887+00:00 — http_file_transfer — EVT-BLIND-0012-000001
- 2026-10-09T21:40:33.243364+00:00 — http_post — EVT-BLIND-0012-000002

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0012-0002: General Incident Triage
- KB-BLIND-0012-0001: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Context có một fileinfo event và một HTTP POST event cho /upload; timestamp của hai source event cách nhau khoảng 4 phút 33 giây. Các record hiện có chưa xác lập server đã nhận/lưu bền payload, file-read hoặc authorization.

### F001

Suricata fileinfo event lúc 2026-10-09 21:36:00.160887 UTC ghi endpoint 192.168.186.186:50674 → 192.168.186.185:8080, URL /upload, flow ID 1384299605536744; fileinfo fields ghi state=CLOSED, stored=false và size=89.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0012-000001 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:36:00.160887+0700&quot;, &quot;flow_id&quot;: 1384299605536744, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;fileinfo&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 50674, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}, &quot;app_proto&quot;: &quot;http&quot;, &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 89, &quot;tx_id&quot;: 0}}

### F002

Suricata HTTP EVE event lúc 2026-10-09 21:40:33.243364 UTC ghi nhận HTTP POST tới /upload từ 192.168.186.186:50674 đến 192.168.186.185:8080, flow ID 1384299605536744.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0012-000002 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:40:33.243364+0700&quot;, &quot;flow_id&quot;: 1384299605536744, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 50674, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;length&quot;: 0}}

## Severity đề xuất

insufficient_evidence

Các record chưa xác lập server receipt, lưu trữ bền vững, file-read, authorization hoặc tác động; timestamp của hai source event cần được giải quyết.

## MITRE mapping ứng viên


## Recommendations

- Đối chiếu capture ex001.pcap, application/server logs và thời gian nguồn để giải quyết chênh lệch timestamp; xác minh response/receipt, việc đọc file và authorization.

## Giới hạn của báo cáo

- HTTP POST không tự chứng minh server đã lưu payload hoặc hành động là trái phép.
- Fileinfo state=CLOSED và stored=false không xác nhận server-side persistence hay file-read.
- Hai source event timestamps cách nhau khoảng 4 phút 33 giây; cần xác minh clock/packet timestamps trước khi liên hệ chúng.
- Kết luận chỉ áp dụng cho các source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
