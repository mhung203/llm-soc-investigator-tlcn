# Điều tra INC-BLIND-0008

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T19:55:41.763000+00:00 → 2026-10-09T19:55:55.725000+00:00
Source events: 22

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 11

## Timeline

- 2026-10-09T19:55:41.763000+00:00 — password_check_failure — EVT-BLIND-0008-000001, EVT-BLIND-0008-000016
- 2026-10-09T19:55:41.763000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000004, EVT-BLIND-0008-000017
- 2026-10-09T19:55:43.722000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000005, EVT-BLIND-0008-000018
- 2026-10-09T19:55:43.724000+00:00 — password_check_failure — EVT-BLIND-0008-000006, EVT-BLIND-0008-000019
- 2026-10-09T19:55:45.722000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000007, EVT-BLIND-0008-000020
- 2026-10-09T19:55:45.723000+00:00 — password_check_failure — EVT-BLIND-0008-000008, EVT-BLIND-0008-000021
- 2026-10-09T19:55:47.723000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000009, EVT-BLIND-0008-000022
- 2026-10-09T19:55:49.724000+00:00 — password_check_failure — EVT-BLIND-0008-000010, EVT-BLIND-0008-000012
- 2026-10-09T19:55:51.723000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000011, EVT-BLIND-0008-000013
- 2026-10-09T19:55:53.724000+00:00 — password_check_failure — EVT-BLIND-0008-000002, EVT-BLIND-0008-000014
- 2026-10-09T19:55:55.725000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000003, EVT-BLIND-0008-000015

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0008-0001: SSH Brute Force Investigation
- KB-BLIND-0008-0002: General Incident Triage

## Đề xuất LLM — cần Analyst xem xét

Các findings cho thấy một sự kiện ssh_auth_failure được ghi nhận trực tiếp và một chuỗi nhiều thất bại xác thực SSH/kiểm tra mật khẩu liên tiếp cho user kali trên host liên quan, phù hợp với hành vi thử đoán mật khẩu lặp lại. Tuy vậy, dữ liệu hiện có chưa đủ để kết luận account compromise hoặc đăng nhập thành công.

### F001

Sự kiện EVT-BLIND-0008-000004 có security_event_type là ssh_auth_failure.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0008-000004 / security_event_type: ssh_auth_failure

### F002

Có chuỗi nhiều sự kiện ssh_auth_failure và password_check_failure liên tiếp liên quan đến user kali trong khoảng thời gian incident; mô hình này phù hợp với thử đoán mật khẩu lặp lại nhưng chưa đủ để kết luận compromise.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0008-000004 / raw_log: Oct 09 19:55:41 linux-01 sshd-session[259080]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0008-000005 / raw_log: Oct 09 19:55:43 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- EVT-BLIND-0008-000006 / raw_log: Oct 09 19:55:43 linux-01 unix_chkpwd[259099]: password check failed for user (kali)
- EVT-BLIND-0008-000007 / raw_log: Oct 09 19:55:45 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- EVT-BLIND-0008-000008 / raw_log: Oct 09 19:55:45 linux-01 unix_chkpwd[259116]: password check failed for user (kali)
- EVT-BLIND-0008-000011 / raw_log: Oct 09 19:55:50 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2

## Severity đề xuất

medium

Có bằng chứng về chuỗi thất bại xác thực SSH và password_check_failure lặp lại trong cùng cửa sổ thời gian cho user kali, phù hợp với hành vi password guessing. Chưa có chứng cứ ssh_auth_success hoặc ssh_session_opened để nâng lên high hay xác nhận compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure và password_check_failure lặp lại cho cùng user kali trong cửa sổ thời gian ngắn phù hợp với password guessing qua SSH.

## Recommendations

- Rà soát tài khoản kali, chính sách truy cập SSH và nguồn IP liên quan; đối chiếu với chuỗi thất bại xác thực đã ghi nhận.
- Tìm kiếm riêng các sự kiện ssh_auth_success hoặc ssh_session_opened trong cùng khoảng thời gian để xác nhận hay loại trừ đăng nhập thành công.
- Sau khi Analyst xác minh, cân nhắc rate limiting, MFA hoặc các biện pháp hạn chế truy cập SSH phù hợp.

## Giới hạn của báo cáo

- Dữ liệu hiện có chỉ xác nhận các thất bại xác thực; không có bằng chứng ssh_auth_success hoặc ssh_session_opened trong source evidence này.
- A temporal or content match does not by itself establish causation.
- PID reuse/parent-child linkage is unverified for the referenced sshd and unix_chkpwd processes.
- Kết luận phải giới hạn trong các source events đã trích và vẫn cần SOC Analyst review.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
