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

Các finding cho thấy nhiều lần thất bại xác thực SSH đối với user kali từ 192.168.186.185 trên Linux-01, kèm sự kiện max retries exceeded. Context này chưa cung cấp bằng chứng xác thực thành công, nên chưa thể kết luận compromise.

### F001

Đã quan sát nhiều sự kiện thất bại xác thực SSH từ 192.168.186.185 vào host Linux-01 cho user kali.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0002-000005 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000005 / src_ip: 192.168.186.185
- EVT-BLIND-0002-000005 / user: kali
- EVT-BLIND-0002-000005 / host: Linux-01
- EVT-BLIND-0002-000006 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000008 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000010 / security_event_type: ssh_auth_failure
- EVT-BLIND-0002-000012 / security_event_type: ssh_auth_failure

### F002

Trong bằng chứng được cung cấp chỉ thấy thất bại xác thực, disconnect và max retries exceeded; không có bằng chứng xác thực SSH thành công để kết luận account compromise.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0002-000004 / security_event_type: ssh_auth_failure_summary
- EVT-BLIND-0002-000024 / security_event_type: ssh_disconnect
- EVT-BLIND-0002-000026 / security_event_type: ssh_max_retries_exceeded
- Cần bổ sung: Sự kiện ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng cửa sổ thời gian của incident.
- Cần bổ sung: Bằng chứng độc lập khác cho thấy một phiên SSH đã được xác thực thành công.
- Cần bổ sung: Nếu có, cần sự kiện liên kết trực tiếp giữa các lần thất bại và một lần đăng nhập thành công để đánh giá compromise.

## Severity đề xuất

medium

Có chuỗi thất bại xác thực SSH lặp lại cho cùng user và nguồn, kèm sự kiện ssh_max_retries_exceeded, phù hợp với hành vi password guessing. Tuy nhiên không có bằng chứng xác thực thành công hoặc compromise nên chưa đủ điều kiện high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure, password_check_failure, ssh_auth_failure_summary và ssh_max_retries_exceeded cho thấy nhiều lần thử mật khẩu lặp lại đối với SSH, phù hợp với Password Guessing.

## Recommendations

- Rà soát tài khoản kali, chính sách truy cập SSH và nguồn 192.168.186.185; cân nhắc giới hạn tốc độ hoặc kiểm soát truy cập sau khi SOC Analyst xác minh.
- Tìm riêng bằng chứng ssh_auth_success hoặc ssh_session_opened trong cùng khoảng thời gian để xác minh có hay không có đăng nhập thành công.

## Giới hạn của báo cáo

- Trong context này chỉ có thất bại xác thực, disconnect và max retries exceeded; không có source event ssh_auth_success hoặc ssh_session_opened.
- PID/parent-child linkage của sshd-session và unix_chkpwd chưa được xác minh.
- Temporal proximity hoặc content match không tự chứng minh quan hệ nhân quả; kết luận chỉ giới hạn ở bằng chứng đã trích dẫn.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
