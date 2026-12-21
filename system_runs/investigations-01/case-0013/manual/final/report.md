# Điều tra INC-BLIND-0013

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:44:17.282489+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T21:41:50.724705+00:00 → 2026-10-09T21:41:50.725137+00:00
Source events: 2

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 2

## Timeline

- 2026-10-09T21:41:50.724705+00:00 — http_file_transfer — EVT-BLIND-0013-000001
- 2026-10-09T21:41:50.725137+00:00 — http_post — EVT-BLIND-0013-000002

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0013-0002: General Incident Triage
- KB-BLIND-0013-0001: HTTP Data Exfiltration Investigation

## Nội dung sau quyết định Analyst

Suricata ghi nhận một HTTP POST tới /upload từ 192.168.186.186:36528 đến 192.168.186.185:8080 trong flow 995804804214369; bản ghi HTTP nêu status=200 và length=9 (EVT-BLIND-0013-000002). Quan sát này xác nhận HTTP transaction được ghi trong capture; nó không tự chứng minh nội dung được lưu bền ở đích, file-read hoặc hành động trái phép.

### F001

Suricata ghi nhận một HTTP POST tới /upload từ 192.168.186.186:36528 đến 192.168.186.185:8080 trong flow 995804804214369; bản ghi HTTP nêu status=200 và length=9 (EVT-BLIND-0013-000002). Quan sát này xác nhận HTTP transaction được ghi trong capture; nó không tự chứng minh nội dung được lưu bền ở đích, file-read hoặc hành động trái phép.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0013-000002 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T04:41:50.725137+0700&quot;, &quot;flow_id&quot;: 995804804214369, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 36528, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8080, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8080, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

insufficient_evidence

HTTP status 200 trong capture chưa xác lập durable receipt, authorization hoặc tác động.

## MITRE mapping ứng viên


## Recommendations

- Đối chiếu application/server logs để xác minh request được xử lý/lưu nhận thế nào; kiểm tra audit tiến trình và authorization trước khi kết luận exfiltration.

## Giới hạn của báo cáo

- HTTP POST và status 200 không tự chứng minh dữ liệu được lưu bền tại đích hoặc hành động là trái phép.
- Context hiện không cung cấp FIM event để xác lập file-read hoặc nguồn nội dung.
- Kết luận chỉ áp dụng cho các source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
