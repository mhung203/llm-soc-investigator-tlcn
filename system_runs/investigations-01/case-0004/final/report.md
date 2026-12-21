# Điều tra INC-BLIND-0004

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:47:50.833020+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:53:37.686000+00:00 → 2026-10-09T19:53:51.689000+00:00
Source events: 21

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 11

## Timeline

- 2026-10-09T19:53:37.686000+00:00 — password_check_failure — EVT-BLIND-0004-000001, EVT-BLIND-0004-000018
- 2026-10-09T19:53:37.688000+00:00 — ssh_auth_failure — EVT-BLIND-0004-000003, EVT-BLIND-0004-000019
- 2026-10-09T19:53:39.684000+00:00 — ssh_auth_failure — EVT-BLIND-0004-000004, EVT-BLIND-0004-000020
- 2026-10-09T19:53:39.685000+00:00 — password_check_failure — EVT-BLIND-0004-000005, EVT-BLIND-0004-000021
- 2026-10-09T19:53:43.685000+00:00 — ssh_auth_failure — EVT-BLIND-0004-000006, EVT-BLIND-0004-000011
- 2026-10-09T19:53:43.690000+00:00 — password_check_failure — EVT-BLIND-0004-000007, EVT-BLIND-0004-000012
- 2026-10-09T19:53:45.686000+00:00 — ssh_auth_failure — EVT-BLIND-0004-000013
- 2026-10-09T19:53:47.686000+00:00 — password_check_failure — EVT-BLIND-0004-000008, EVT-BLIND-0004-000014
- 2026-10-09T19:53:49.687000+00:00 — ssh_auth_failure — EVT-BLIND-0004-000009, EVT-BLIND-0004-000015
- 2026-10-09T19:53:49.688000+00:00 — password_check_failure — EVT-BLIND-0004-000010, EVT-BLIND-0004-000016
- 2026-10-09T19:53:51.689000+00:00 — ssh_auth_failure — EVT-BLIND-0004-000002, EVT-BLIND-0004-000017

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0004-0001: SSH Brute Force Investigation
- KB-BLIND-0004-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Trong tập source_events có 6 sự kiện ssh_auth_failure cho user kali từ 192.168.186.185 trên sshd-session PID 257996 và 5 sự kiện password_check_failure cho user kali trên Linux-01. Đây đều là bằng chứng thất bại xác thực; chưa có ssh_auth_success hoặc ssh_session_opened trong tập dữ liệu để kết luận đăng nhập thành công hay compromise.

### F001

Có 6 sự kiện ssh_auth_failure liên quan đến user kali từ src_ip 192.168.186.185 trên sshd-session pid 257996.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0004-000003 / raw_log: Oct 09 19:53:35 linux-01 sshd-session[257996]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0004-000004 / raw_log: Oct 09 19:53:37 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- EVT-BLIND-0004-000006 / raw_log: Oct 09 19:53:41 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- EVT-BLIND-0004-000013 / raw_log: Oct 09 19:53:45 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- EVT-BLIND-0004-000009 / raw_log: Oct 09 19:53:48 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- EVT-BLIND-0004-000002 / raw_log: Oct 09 19:53:51 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2

### F002

Có 5 sự kiện password_check_failure liên quan đến user kali trên host Linux-01.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0004-000001 / raw_log: Oct 09 19:53:35 linux-01 unix_chkpwd[257998]: password check failed for user (kali)
- EVT-BLIND-0004-000005 / raw_log: Oct 09 19:53:39 linux-01 unix_chkpwd[258031]: password check failed for user (kali)
- EVT-BLIND-0004-000007 / raw_log: Oct 09 19:53:43 linux-01 unix_chkpwd[258099]: password check failed for user (kali)
- EVT-BLIND-0004-000008 / raw_log: Oct 09 19:53:46 linux-01 unix_chkpwd[258132]: password check failed for user (kali)
- EVT-BLIND-0004-000010 / raw_log: Oct 09 19:53:48 linux-01 unix_chkpwd[258149]: password check failed for user (kali)

## Severity đề xuất

medium

Bằng chứng hỗ trợ chuỗi thất bại xác thực SSH lặp lại trong thời gian ngắn, gồm 6 sự kiện ssh_auth_failure và 5 sự kiện password_check_failure liên quan đến cùng user kali và cùng nguồn 192.168.186.185; điều này phù hợp mức medium cho hoạt động thử xác thực đáng ngờ. Chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi ssh_auth_failure lặp lại cùng user kali, src_ip 192.168.186.185 và sshd-session pid 257996, kèm các password_check_failure cùng user, phù hợp với nỗ lực password guessing qua SSH.

## Recommendations

- Xác minh với SOC/administrator liệu tài khoản kali và nguồn 192.168.186.185 có hoạt động hợp lệ hay không; rà soát chính sách SSH, khóa tài khoản và kiểm soát truy cập nếu cần.
- Tìm riêng bằng chứng ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng khung thời gian để xác định có đăng nhập thành công hay không.
- Sau khi Analyst xác nhận hoạt động không hợp lệ, cân nhắc biện pháp giảm thiểu như giới hạn tốc độ, MFA hoặc hạn chế truy cập SSH cho tài khoản/nguồn liên quan.

## Giới hạn của báo cáo

- Source_events ghi nhận các lần ssh_auth_failure và password_check_failure nhưng không có ssh_auth_success hoặc ssh_session_opened để xác minh đăng nhập thành công.
- Source IP được ghi nhận trong các sự kiện ssh_auth_failure được trích dẫn; các password_check_failure không cung cấp source IP.
- Liên kết PID reuse hoặc quan hệ parent-child giữa sshd-session và unix_chkpwd chưa được xác minh; tương quan thời gian không tự chứng minh quan hệ nhân quả.
- Kết luận chỉ giới hạn trong các source Event ID được trích dẫn.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
