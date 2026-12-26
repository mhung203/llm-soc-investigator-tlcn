# Điều tra INC-BLIND-0019

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T22:03:10.863000+00:00 → 2026-10-09T22:03:11.141526+00:00
Source events: 6

## Quan hệ chứng cứ — phạm vi có giới hạn

- content_match: EVT-BLIND-0019-000001, EVT-BLIND-0019-000005
- content_match: EVT-BLIND-0019-000002, EVT-BLIND-0019-000005

Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 5

## Timeline

- 2026-10-09T22:03:10.863000+00:00 — file_created — EVT-BLIND-0019-000001, EVT-BLIND-0019-000002
- 2026-10-09T22:03:11.140813+00:00 — http_file_transfer — EVT-BLIND-0019-000003
- 2026-10-09T22:03:11.141526+00:00 — http_file_transfer — EVT-BLIND-0019-000006
- 2026-10-09T22:03:11.141526+00:00 — http_post — EVT-BLIND-0019-000005
- 2026-10-09T22:03:11.141526+00:00 — http_post_context_alert — EVT-BLIND-0019-000004

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0019-0002: HTTP Data Exfiltration Investigation
- KB-BLIND-0019-0001: Exfiltration Over Unencrypted Non-C2 Protocol

Chưa có kết quả LLM. Context đã sẵn sàng cho điều tra.
