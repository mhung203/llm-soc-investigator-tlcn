# Điều tra INC-BLIND-0004

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:34:02.210206+00:00.**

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

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185 trên sshd-session PID 257996; các Failed password logs nêu source port 55518 từ 19:53:37 đến 19:53:51 UTC, cùng với PAM authentication failure lúc 19:53:35. Các log xác nhận xác thực thất bại lặp lại; chúng không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

### F001

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185 trên sshd-session PID 257996; các Failed password logs nêu source port 55518 từ 19:53:37 đến 19:53:51 UTC, cùng với PAM authentication failure lúc 19:53:35. Các log xác nhận xác thực thất bại lặp lại; chúng không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0004-000003 / raw_log: Oct 09 19:53:35 linux-01 sshd-session[257996]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0004-000004 / raw_log: Oct 09 19:53:37 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- EVT-BLIND-0004-000006 / raw_log: Oct 09 19:53:41 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- EVT-BLIND-0004-000013 / raw_log: Oct 09 19:53:45 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- EVT-BLIND-0004-000009 / raw_log: Oct 09 19:53:48 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- EVT-BLIND-0004-000017 / raw_log: Oct 09 19:53:51 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2

## Severity đề xuất

insufficient_evidence

Bằng chứng hiện có xác nhận các lần xác thực thất bại nhưng chưa xác lập successful login, account compromise hoặc tác động.

## MITRE mapping ứng viên


## Recommendations

- Kiểm tra log successful authentication/session tiếp theo và xác nhận với chủ tài khoản việc thử đăng nhập; đánh giá source IP theo quy trình SOC.

## Giới hạn của báo cáo

- Các SSH/PAM authentication failures không chứng minh tài khoản bị chiếm quyền.
- Một số source event IDs là bản ghi trùng; không cộng chúng thành lần thử độc lập.
- Kết luận chỉ áp dụng cho source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
