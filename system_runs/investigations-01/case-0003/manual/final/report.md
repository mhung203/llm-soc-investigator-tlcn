# Điều tra INC-BLIND-0003

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:20:21.354190+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:53:05.718000+00:00 → 2026-10-09T19:53:19.679000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:53:05.718000+00:00 — password_check_failure — EVT-BLIND-0003-000003, EVT-BLIND-0003-000015
- 2026-10-09T19:53:05.718000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000001, EVT-BLIND-0003-000014
- 2026-10-09T19:53:07.676000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000004, EVT-BLIND-0003-000016
- 2026-10-09T19:53:09.678000+00:00 — password_check_failure — EVT-BLIND-0003-000005, EVT-BLIND-0003-000017
- 2026-10-09T19:53:11.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000006, EVT-BLIND-0003-000018
- 2026-10-09T19:53:13.677000+00:00 — password_check_failure — EVT-BLIND-0003-000007, EVT-BLIND-0003-000019
- 2026-10-09T19:53:15.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000008, EVT-BLIND-0003-000020
- 2026-10-09T19:53:15.721000+00:00 — password_check_failure — EVT-BLIND-0003-000009, EVT-BLIND-0003-000011
- 2026-10-09T19:53:17.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000010, EVT-BLIND-0003-000012
- 2026-10-09T19:53:19.679000+00:00 — password_check_failure — EVT-BLIND-0003-000002, EVT-BLIND-0003-000013

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0003-0001: SSH Brute Force Investigation
- KB-BLIND-0003-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185; các log Failed password nêu source port 34700 và sshd-session PID 257739 tại 19:53:07, 19:53:11, 19:53:14 và 19:53:16 UTC. Có PAM authentication failure lúc 19:53:05 và unix_chkpwd failure cho kali lúc 19:53:18. Các bản ghi xác nhận nhiều lần xác thực thất bại; chúng không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

### F001

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185; các log Failed password nêu source port 34700 và sshd-session PID 257739 tại 19:53:07, 19:53:11, 19:53:14 và 19:53:16 UTC. Có PAM authentication failure lúc 19:53:05 và unix_chkpwd failure cho kali lúc 19:53:18. Các bản ghi xác nhận nhiều lần xác thực thất bại; chúng không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0003-000001 / raw_log: Oct 09 19:53:05 linux-01 sshd-session[257739]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0003-000004 / raw_log: Oct 09 19:53:07 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000006 / raw_log: Oct 09 19:53:11 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000008 / raw_log: Oct 09 19:53:14 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000010 / raw_log: Oct 09 19:53:16 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000002 / raw_log: Oct 09 19:53:18 linux-01 unix_chkpwd[257857]: password check failed for user (kali)

## Severity đề xuất

insufficient_evidence

Bằng chứng xác nhận các lần xác thực thất bại nhưng chưa xác lập successful login, account compromise hoặc tác động.

## MITRE mapping ứng viên


## Recommendations

- Kiểm tra log successful authentication/session kế tiếp và xác nhận với chủ tài khoản việc thử đăng nhập; đánh giá source IP theo quy trình SOC.

## Giới hạn của báo cáo

- Các SSH/PAM authentication failures không chứng minh tài khoản bị chiếm quyền.
- Một số source event IDs là bản ghi trùng; không cộng chúng thành số lần thử độc lập.
- Kết luận chỉ áp dụng cho source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
