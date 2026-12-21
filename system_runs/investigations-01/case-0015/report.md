# Điều tra INC-BLIND-0015

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T22:01:59.092000+00:00 → 2026-10-09T22:01:59.372963+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0015-000001, EVT-BLIND-0015-000005
- content_match: EVT-BLIND-0015-000002, EVT-BLIND-0015-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:01:59.092000+00:00 — file_created — EVT-BLIND-0015-000001, EVT-BLIND-0015-000002
- 2026-10-09T22:01:59.372768+00:00 — http_file_transfer — EVT-BLIND-0015-000003
- 2026-10-09T22:01:59.372963+00:00 — http_file_transfer — EVT-BLIND-0015-000006
- 2026-10-09T22:01:59.372963+00:00 — http_post — EVT-BLIND-0015-000005
- 2026-10-09T22:01:59.372963+00:00 — http_post_context_alert — EVT-BLIND-0015-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0015-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0015-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Đề xuất LLM — cần Analyst xem xét

Các findings cho thấy có sự kiện file_created và các sự kiện HTTP POST/http_file_transfer liên quan, nhưng dữ liệu hiện có chưa đủ để kết luận truyền tệp hoàn tất hay exfiltration thành công.

### F001

EVT-BLIND-0015-000001 có security_event_type là file_created.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0015-000001 / security_event_type: file_created

### F002

EVT-BLIND-0015-000005 có security_event_type là http_post.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0015-000005 / security_event_type: http_post

### F003

EVT-BLIND-0015-000006 có security_event_type là http_file_transfer.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0015-000006 / security_event_type: http_file_transfer

### F004

Chưa thể kết luận chuỗi quan sát hiện có đã chứng minh truyền tệp hoàn tất hoặc exfiltration thành công.

Trạng thái kiểm tra: Validator: invalid — LLM đề xuất: insufficient_evidence; finding chưa được xác nhận

- EVT-BLIND-0015-000001 / raw_log: File &#x27;/home/kali/exfil-lab/RUN-BLIND-0015-0001.txt&#x27; added
- EVT-BLIND-0015-000005 / raw_log: Plaintext bytes only; not proof of authorization, file read or durable receipt
- EVT-BLIND-0015-000006 / raw_log: &quot;stored&quot;: false
- Cần bổ sung: Bằng chứng phía đích xác nhận đã nhận và lưu bền nội dung truyền.
- Cần bổ sung: Log ứng dụng hoặc hệ thống phía nhận cho thấy quá trình nhận file đã hoàn tất.
- Cần bổ sung: Chứng cứ trực tiếp để nối HTTP POST với việc truyền tệp hoàn tất thay vì chỉ là quan sát tương quan.

## Severity đề xuất

insufficient_evidence

Nguồn chỉ chứng minh có file_created và các sự kiện HTTP POST/http_file_transfer; raw_log của HTTP body nêu rõ không phải bằng chứng về authorization, file read hoặc durable receipt, và fileinfo cho thấy stored=false. Vì vậy chưa đủ căn cứ để xác nhận exfiltration thành công hoặc áp dụng rõ mức medium/high.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Có quan sát HTTP POST và http_file_transfer cùng file_created nên phù hợp hướng điều tra exfiltration over HTTP, nhưng raw_log của HTTP body nêu rằng dữ liệu chỉ là plaintext bytes và không phải bằng chứng về authorization, file read hay durable receipt. Chưa đủ để khẳng định kỹ thuật đã xảy ra.

## Recommendations

- Thu thập và đối chiếu log phía đích để xác nhận nội dung đã được nhận và lưu bền trước khi kết luận exfiltration.
- Đối chiếu sự kiện file_created với các sự kiện HTTP đã quan sát để xác minh liệu việc truyền có phải là hành vi nghiệp vụ hợp lệ hay không.

## Giới hạn của báo cáo

- Chỉ dựa trên source_events của incident hiện tại; knowledge_context và evidence_relationships không phải bằng chứng incident.
- Temporal/content match không tự chứng minh quan hệ nhân quả hoặc truyền tệp hoàn tất.
- Chưa có bằng chứng phía đích về durable receipt hoặc lưu bền dữ liệu.
- Kết quả cần SOC Analyst review cuối cùng.

## Kết quả validator

Trạng thái: invalid

- raw_log_excerpt_mismatch tại /findings/3/evidence/1/observed_value: Expected a nonempty verbatim raw_log excerpt.

Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
