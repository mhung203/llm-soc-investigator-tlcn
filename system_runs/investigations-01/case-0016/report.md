# Điều tra INC-BLIND-0016

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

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

## Đề xuất LLM — cần Analyst xem xét

Các finding cho thấy một file_created trên host nguồn, một HTTP POST và một http_file_transfer cùng flow_id liên quan, nhưng bằng chứng hiện có vẫn chưa đủ để xác nhận exfiltration thành công.

### F001

Sự kiện EVT-BLIND-0016-000001 được phân loại là file_created.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0016-000001 / security_event_type: file_created

### F002

Sự kiện EVT-BLIND-0016-000005 được phân loại là http_post.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0016-000005 / security_event_type: http_post

### F003

Sự kiện EVT-BLIND-0016-000003 được phân loại là http_file_transfer.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0016-000003 / security_event_type: http_file_transfer

### F004

EVT-BLIND-0016-000003 và EVT-BLIND-0016-000005 cùng chia sẻ flow_id 1868722627771304.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0016-000003 / flow_id: 1868722627771304
- EVT-BLIND-0016-000005 / flow_id: 1868722627771304

### F005

Chưa thể xác nhận exfiltration thành công từ các bằng chứng hiện có.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0016-000005 / raw_log: &quot;http_method&quot;: &quot;POST&quot;, &quot;protocol&quot;: &quot;HTTP/1.1&quot;, &quot;status&quot;: 200, &quot;length&quot;: 9
- EVT-BLIND-0016-000006 / raw_log: &quot;fileinfo&quot;: {&quot;filename&quot;: &quot;/upload&quot;, &quot;sid&quot;: [], &quot;gaps&quot;: false, &quot;state&quot;: &quot;CLOSED&quot;, &quot;stored&quot;: false, &quot;size&quot;: 9, &quot;tx_id&quot;: 0}
- Cần bổ sung: Xác nhận phía nhận đích hoặc server-side receipt của nội dung đã gửi.
- Cần bổ sung: Ngữ cảnh nghiệp vụ/ủy quyền hợp lệ cho HTTP POST tới /upload.
- Cần bổ sung: Bằng chứng durable receipt hoặc kiểm tra toàn vẹn đầu-cuối để chứng minh chuyển dữ liệu thành công.

## Severity đề xuất

medium

Có bằng chứng về hoạt động truyền dữ liệu đáng ngờ: một file_created trên host nguồn, một HTTP POST và một http_file_transfer cùng flow_id; tuy nhiên chưa đủ để xác nhận exfiltration thành công hoặc tác động nghiêm trọng.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Các sự kiện HTTP POST và http_file_transfer cùng flow_id, kèm file_created trên host nguồn, khiến T1048.003 là ứng viên phù hợp để xem xét; tuy nhiên chưa có xác nhận phía nhận đích, ủy quyền hợp lệ hoặc bằng chứng chuyển dữ liệu thành công bền vững nên chưa thể khẳng định technique này đã xảy ra.

## Recommendations

- Đối chiếu flow_id 1868722627771304 với log ứng dụng/server để xác minh có nhận file hoặc nội dung nào ở phía đích hay không.
- Xác minh tính hợp lệ nghiệp vụ của HTTP POST tới /upload và nguồn gốc của file được ghi nhận trên host nguồn trước khi kết luận exfiltration.
- Bảo toàn PCAP, HTTP metadata và file metadata của các sự kiện liên quan để SOC Analyst review quan hệ truyền nhận và tính toàn vẹn dữ liệu.

## Giới hạn của báo cáo

- Bằng chứng hiện có chưa xác nhận receiver confirmation, lưu bền ở đích hoặc ủy quyền hợp lệ.
- Content match và cùng flow không tự chứng minh quan hệ nhân quả hoặc exfiltration thành công.
- Kết luận phải giới hạn trong các source event đã trích và cần SOC Analyst review.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
