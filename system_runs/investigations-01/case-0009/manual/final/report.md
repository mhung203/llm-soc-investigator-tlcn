# Điều tra INC-BLIND-0009

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:55:18.973497+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:56:13.729000+00:00 → 2026-10-09T19:56:27.732000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:56:13.729000+00:00 — password_check_failure — EVT-BLIND-0009-000001, EVT-BLIND-0009-000015
- 2026-10-09T19:56:13.729000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000003, EVT-BLIND-0009-000014
- 2026-10-09T19:56:15.729000+00:00 — password_check_failure — EVT-BLIND-0009-000005, EVT-BLIND-0009-000017
- 2026-10-09T19:56:15.729000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000004, EVT-BLIND-0009-000016
- 2026-10-09T19:56:17.730000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000006, EVT-BLIND-0009-000018
- 2026-10-09T19:56:19.730000+00:00 — password_check_failure — EVT-BLIND-0009-000007, EVT-BLIND-0009-000019
- 2026-10-09T19:56:21.730000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000008, EVT-BLIND-0009-000020
- 2026-10-09T19:56:23.731000+00:00 — password_check_failure — EVT-BLIND-0009-000009, EVT-BLIND-0009-000011
- 2026-10-09T19:56:25.731000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000010, EVT-BLIND-0009-000012
- 2026-10-09T19:56:27.732000+00:00 — password_check_failure — EVT-BLIND-0009-000002, EVT-BLIND-0009-000013

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0009-0001: SSH Brute Force Investigation
- KB-BLIND-0009-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185 trên sshd-session PID 259338; các Failed password logs nêu source port 39406 tại 19:56:13, 19:56:17, 19:56:21 và 19:56:25 UTC. Có PAM authentication failure lúc 19:56:11 và unix_chkpwd failure cho kali lúc 19:56:26. Các log xác nhận xác thực thất bại lặp lại; chúng không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

### F001

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185 trên sshd-session PID 259338; các Failed password logs nêu source port 39406 tại 19:56:13, 19:56:17, 19:56:21 và 19:56:25 UTC. Có PAM authentication failure lúc 19:56:11 và unix_chkpwd failure cho kali lúc 19:56:26. Các log xác nhận xác thực thất bại lặp lại; chúng không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0009-000003 / raw_log: Oct 09 19:56:11 linux-01 sshd-session[259338]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0009-000004 / raw_log: Oct 09 19:56:13 linux-01 sshd-session[259338]: Failed password for kali from 192.168.186.185 port 39406 ssh2
- EVT-BLIND-0009-000006 / raw_log: Oct 09 19:56:17 linux-01 sshd-session[259338]: Failed password for kali from 192.168.186.185 port 39406 ssh2
- EVT-BLIND-0009-000008 / raw_log: Oct 09 19:56:21 linux-01 sshd-session[259338]: Failed password for kali from 192.168.186.185 port 39406 ssh2
- EVT-BLIND-0009-000010 / raw_log: Oct 09 19:56:25 linux-01 sshd-session[259338]: Failed password for kali from 192.168.186.185 port 39406 ssh2
- EVT-BLIND-0009-000002 / raw_log: Oct 09 19:56:26 linux-01 unix_chkpwd[259464]: password check failed for user (kali)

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
