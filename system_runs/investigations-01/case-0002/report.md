# Điều tra INC-BLIND-0002

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T19:16:37.112000+00:00 → 2026-10-09T19:17:05.079000+00:00
Source events: 26

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 14

## Timeline

- 2026-10-09T19:16:37.112000+00:00 — password_check_failure — EVT-BLIND-0002-000001, EVT-BLIND-0002-000013
- 2026-10-09T19:16:37.112000+00:00 — ssh_auth_failure — EVT-BLIND-0002-000005, EVT-BLIND-0002-000014
- 2026-10-09T19:16:39.070000+00:00 — ssh_auth_failure — EVT-BLIND-0002-000006, EVT-BLIND-0002-000015
- 2026-10-09T19:16:43.073000+00:00 — password_check_failure — EVT-BLIND-0002-000007, EVT-BLIND-0002-000016
- 2026-10-09T19:16:47.073000+00:00 — ssh_auth_failure — EVT-BLIND-0002-000008, EVT-BLIND-0002-000017
- 2026-10-09T19:16:49.073000+00:00 — password_check_failure — EVT-BLIND-0002-000009, EVT-BLIND-0002-000018
- 2026-10-09T19:16:51.074000+00:00 — ssh_auth_failure — EVT-BLIND-0002-000010, EVT-BLIND-0002-000019
- 2026-10-09T19:16:55.074000+00:00 — password_check_failure — EVT-BLIND-0002-000011, EVT-BLIND-0002-000020
- 2026-10-09T19:16:57.075000+00:00 — ssh_auth_failure — EVT-BLIND-0002-000012, EVT-BLIND-0002-000021
- 2026-10-09T19:17:01.075000+00:00 — password_check_failure — EVT-BLIND-0002-000002, EVT-BLIND-0002-000022
- 2026-10-09T19:17:03.080000+00:00 — ssh_auth_failure — EVT-BLIND-0002-000003, EVT-BLIND-0002-000023
- 2026-10-09T19:17:05.077000+00:00 — ssh_auth_failure_summary — EVT-BLIND-0002-000004, EVT-BLIND-0002-000025
- 2026-10-09T19:17:05.077000+00:00 — ssh_disconnect — EVT-BLIND-0002-000024
- 2026-10-09T19:17:05.079000+00:00 — ssh_max_retries_exceeded — EVT-BLIND-0002-000026

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0002-0002: SSH Brute Force Investigation
- KB-BLIND-0002-0001: Password Guessing

## Đề xuất LLM — cần Analyst xem xét

Có chuỗi nhiều sự kiện thất bại xác thực SSH và kiểm tra mật khẩu liên quan đến user kali, kèm sự kiện tổng hợp thất bại xác thực và sự kiện vượt số lần thử. Tuy nhiên, context chưa cung cấp bằng chứng xác thực thành công nên chưa thể kết luận compromise.

### F001

Có chuỗi nhiều sự kiện thất bại xác thực SSH và kiểm tra mật khẩu liên quan đến user kali, kèm sự kiện tổng hợp thất bại xác thực và sự kiện vượt số lần thử.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0002-000005 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000005 / user: kali
- EVT-BLIND-0002-000006 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000007 / security_event_type: password_check_failure
- EVT-BLIND-0002-000008 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000010 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000012 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000004 / security_event_type: ssh_auth_failure_summary
- EVT-BLIND-0002-000026 / security_event_type: ssh_max_retries_exceeded

### F002

Context chưa cung cấp bằng chứng xác thực thành công cho chuỗi sự kiện này; do đó chưa thể kết luận tài khoản kali bị compromise.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0002-000024 / raw_log: Connection closed by authenticating user kali 192.168.186.185 port 35754 [preauth]
- EVT-BLIND-0002-000026 / security_event_type: ssh_max_retries_exceeded
- Cần bổ sung: Sự kiện ssh_auth_success hoặc ssh_session_opened tương ứng với user kali trong cùng ngữ cảnh SSH.
- Cần bổ sung: Bằng chứng bổ sung cho thấy có phiên đăng nhập thành công sau các lần thất bại hiện có.

## Severity đề xuất

medium

Có chuỗi nhiều thất bại xác thực SSH và password check failure, kèm ssh_auth_failure_summary và ssh_max_retries_exceeded, phù hợp với hành vi password guessing theo rubric. Tuy nhiên chưa có bằng chứng thành công hay compromise nên chưa đạt high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure, password_check_failure, ssh_auth_failure_summary và ssh_max_retries_exceeded cho thấy nhiều lần thử xác thực SSH thất bại, phù hợp với password guessing.

## Recommendations

- Xác minh thêm nhật ký SSH để tìm sự kiện ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng cửa sổ thời gian và cùng ngữ cảnh kết nối.
- Rà soát chính sách giới hạn đăng nhập, khóa tạm thời và MFA sau khi SOC Analyst xác nhận hành vi thử mật khẩu.

## Giới hạn của báo cáo

- Chỉ có bằng chứng về nhiều lần thất bại xác thực và một kết nối bị đóng ở trạng thái [preauth]; không có sự kiện xác thực thành công trong source_events.
- PID/parent-child linkage của sshd session chưa được xác minh theo evidence_details.
- Kết luận hiện tại phải giới hạn trong các sự kiện được trích dẫn và cần SOC Analyst review trước khi xác nhận mức độ tác động.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
