# Điều tra INC-BLIND-0020

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T22:12:25.959016+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T22:03:28.851000+00:00 → 2026-10-09T22:03:29.139433+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0020-000001, EVT-BLIND-0020-000005
- content_match: EVT-BLIND-0020-000002, EVT-BLIND-0020-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:03:28.851000+00:00 — file_created — EVT-BLIND-0020-000001, EVT-BLIND-0020-000002
- 2026-10-09T22:03:29.138404+00:00 — http_file_transfer — EVT-BLIND-0020-000003
- 2026-10-09T22:03:29.139433+00:00 — http_file_transfer — EVT-BLIND-0020-000006
- 2026-10-09T22:03:29.139433+00:00 — http_post — EVT-BLIND-0020-000005
- 2026-10-09T22:03:29.139433+00:00 — http_post_context_alert — EVT-BLIND-0020-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0020-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0020-0001: Exfiltration Over Unencrypted Non-C2 Protocol

## Nội dung sau quyết định Analyst

Các finding ghi nhận một sự kiện file_created và các sự kiện http_post/http_file_transfer trên cùng flow tới /upload; tuy nhiên evidence hiện có chưa đủ để xác nhận truyền dữ liệu đã hoàn tất hay exfiltration trái phép.

### F001

Sự kiện EVT-BLIND-0020-000001 có security_event_type là file_created.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0020-000001 / security_event_type: file_created

### F002

Sự kiện EVT-BLIND-0020-000005 có security_event_type là http_post.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0020-000005 / security_event_type: http_post

### F003

Sự kiện EVT-BLIND-0020-000003 có security_event_type là http_file_transfer.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0020-000003 / security_event_type: http_file_transfer

### F004

Sự kiện EVT-BLIND-0020-000006 có security_event_type là http_file_transfer.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0020-000006 / security_event_type: http_file_transfer

### F005

Cùng flow_id 689311728079274 có các sự kiện http_post và http_file_transfer tới /upload, nhưng từ evidence hiện có chưa thể xác nhận truyền dữ liệu đã hoàn tất hay exfiltration trái phép.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0020-000003 / flow_id: 689311728079274
- EVT-BLIND-0020-000003 / http_url: /upload
- EVT-BLIND-0020-000003 / security_event_type: http_file_transfer
- EVT-BLIND-0020-000005 / flow_id: 689311728079274
- EVT-BLIND-0020-000005 / http_url: /upload
- EVT-BLIND-0020-000005 / security_event_type: http_post
- EVT-BLIND-0020-000006 / flow_id: 689311728079274
- EVT-BLIND-0020-000006 / http_url: /upload
- EVT-BLIND-0020-000006 / security_event_type: http_file_transfer
- Cần bổ sung: Xác minh phía nhận hoặc server-side logs để biết dữ liệu có được nhận và lưu bền hay không.
- Cần bổ sung: Bối cảnh nghiệp vụ/ủy quyền để xác định HTTP POST này có phải lưu lượng hợp lệ hay không.
- Cần bổ sung: Bằng chứng bổ sung về tính trái phép hoặc kết quả truyền thành công nếu cần kết luận exfiltration.

## Severity đề xuất

insufficient_evidence

Có evidence cho HTTP POST và HTTP file transfer cùng flow tới /upload, nhưng chưa có xác minh phía nhận, quyền/ủy quyền, hoặc bằng chứng dữ liệu đã được nhận và lưu bền; vì vậy chưa đủ căn cứ để kết luận mức medium, high hoặc critical.

## MITRE mapping ứng viên

- T1048.003 (insufficient_evidence): Các sự kiện http_post và http_file_transfer trên cùng flow_id 689311728079274 tới /upload phù hợp với một ứng viên exfiltration over unencrypted non-C2 protocol, nhưng evidence hiện có không xác nhận tính trái phép, receiver confirmation, hay việc dữ liệu đã được nhận và lưu bền; do đó chưa đủ để khẳng định kỹ thuật này đã xảy ra.

## Recommendations

- Xác minh với chủ sở hữu hệ thống hoặc nhóm ứng dụng xem lưu lượng HTTP POST tới /upload có phải là hoạt động hợp lệ hay không.
- Thu thập và đối chiếu logs phía nhận hoặc metadata lưu trữ để xác nhận dữ liệu có được nhận và lưu bền hay không.
- Lưu giữ và rà soát pcap, HTTP metadata và file metadata liên quan để phục vụ xác minh tiếp theo.

## Giới hạn của báo cáo

- Chưa có bằng chứng phía nhận hoặc xác nhận nghiệp vụ để kết luận truyền dữ liệu đã hoàn tất.
- Cùng flow hoặc sự gần nhau về thời gian không đủ để suy ra quan hệ nhân quả hay exfiltration trái phép.
- Các quan sát hiện có chỉ hỗ trợ mức đánh giá chưa đủ bằng chứng; cần SOC Analyst review trước khi kết luận cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
