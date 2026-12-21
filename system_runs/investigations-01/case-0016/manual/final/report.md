# Điều tra INC-BLIND-0016

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:07:31.372450+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T22:02:17.029000+00:00 → 2026-10-09T22:02:17.297423+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0016-000001, EVT-BLIND-0016-000005
- content_match: EVT-BLIND-0016-000002, EVT-BLIND-0016-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:02:17.029000+00:00 — file_created — EVT-BLIND-0016-000001, EVT-BLIND-0016-000002
- 2026-10-09T22:02:17.297098+00:00 — http_file_transfer — EVT-BLIND-0016-000003
- 2026-10-09T22:02:17.297423+00:00 — http_file_transfer — EVT-BLIND-0016-000006
- 2026-10-09T22:02:17.297423+00:00 — http_post — EVT-BLIND-0016-000005
- 2026-10-09T22:02:17.297423+00:00 — http_post_context_alert — EVT-BLIND-0016-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0016-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0016-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Nội dung sau quyết định Analyst

Wazuh ghi nhận file /home/kali/exfil-lab/RUN-BLIND-0016-0001.txt được thêm trên Linux-01 (EVT-BLIND-0016-000001). Suricata ghi nhận HTTP POST tới /upload từ 192.168.186.186:40362 đến 192.168.186.185:8081 trong flow 1868722627771304; bản ghi có trường http.status=200 (EVT-BLIND-0016-000005). Hai quan sát cách nhau khoảng 0,268 giây. Chúng xác nhận file-added event và HTTP POST trong cùng cửa sổ thời gian, nhưng không tự chứng minh tiến trình đã đọc file, hành động là trái phép hoặc dữ liệu được lưu bền ở đích.

### F001

Wazuh ghi nhận file /home/kali/exfil-lab/RUN-BLIND-0016-0001.txt được thêm trên Linux-01 (EVT-BLIND-0016-000001). Suricata ghi nhận HTTP POST tới /upload từ 192.168.186.186:40362 đến 192.168.186.185:8081 trong flow 1868722627771304; bản ghi có trường http.status=200 (EVT-BLIND-0016-000005). Hai quan sát cách nhau khoảng 0,268 giây. Chúng xác nhận file-added event và HTTP POST trong cùng cửa sổ thời gian, nhưng không tự chứng minh tiến trình đã đọc file, hành động là trái phép hoặc dữ liệu được lưu bền ở đích.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0016-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0016-0001.txt&#x27; added
Mode: realtime

- EVT-BLIND-0016-000005 / raw_log: {&quot;timestamp&quot;: &quot;2026-10-10T05:02:17.297423+0700&quot;, &quot;flow_id&quot;: 1868722627771304, &quot;in_iface&quot;: &quot;vxlan100&quot;, &quot;event_type&quot;: &quot;http&quot;, &quot;src_ip&quot;: &quot;192.168.186.186&quot;, &quot;src_port&quot;: 40362, &quot;dest_ip&quot;: &quot;192.168.186.185&quot;, &quot;dest_port&quot;: 8081, &quot;proto&quot;: &quot;TCP&quot;, &quot;tx_id&quot;: 0, &quot;http&quot;: {&quot;hostname&quot;: &quot;192.168.186.185&quot;, &quot;http_port&quot;: 8081, &quot;url&quot;: &quot;/upload&quot;, &quot;http_user_agent&quot;: &quot;curl/8.17.0&quot;, &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9}}

## Severity đề xuất

insufficient_evidence

Chưa có căn cứ xác lập file-read, authorization, lưu trữ bền vững ở đích hoặc tác động của hành động.

## MITRE mapping ứng viên


## Recommendations

- Đối chiếu application/server access logs, audit tiến trình trên Linux-01 và hồ sơ authorization để xác minh nguồn gốc POST, việc đọc file và kết quả lưu nhận ở đích.

## Giới hạn của báo cáo

- POST cùng status 200 không tự chứng minh dữ liệu được lưu bền ở đích hoặc hành động là trái phép.
- Khớp thời gian hoặc nội dung không tự chứng minh tiến trình đã đọc file hay quan hệ nhân quả.
- Kết luận chỉ áp dụng cho các source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
