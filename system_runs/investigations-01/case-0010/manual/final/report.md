# Điều tra INC-BLIND-0010

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T01:33:57.953445+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:56:45.739000+00:00 → 2026-10-09T19:56:57.741000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:56:45.739000+00:00 — password_check_failure — EVT-BLIND-0010-000001, EVT-BLIND-0010-000014
- 2026-10-09T19:56:45.741000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000003, EVT-BLIND-0010-000015
- 2026-10-09T19:56:47.737000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000004, EVT-BLIND-0010-000016
- 2026-10-09T19:56:49.739000+00:00 — password_check_failure — EVT-BLIND-0010-000005, EVT-BLIND-0010-000017
- 2026-10-09T19:56:51.740000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000006, EVT-BLIND-0010-000018
- 2026-10-09T19:56:51.741000+00:00 — password_check_failure — EVT-BLIND-0010-000007, EVT-BLIND-0010-000019
- 2026-10-09T19:56:53.741000+00:00 — password_check_failure — EVT-BLIND-0010-000008, EVT-BLIND-0010-000020
- 2026-10-09T19:56:53.741000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000009, EVT-BLIND-0010-000011
- 2026-10-09T19:56:57.741000+00:00 — password_check_failure — EVT-BLIND-0010-000002, EVT-BLIND-0010-000013
- 2026-10-09T19:56:57.741000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000010, EVT-BLIND-0010-000012

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0010-0001: SSH Brute Force Investigation
- KB-BLIND-0010-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185 trên sshd-session PID 259613; các Failed password logs nêu source port 35630 tại 19:56:46, 19:56:49, 19:56:52 và 19:56:55 UTC, cùng với PAM authentication failure lúc 19:56:44. Có unix_chkpwd failure cho kali lúc 19:56:57. Các log xác nhận xác thực thất bại lặp lại; chúng không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

### F001

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185 trên sshd-session PID 259613; các Failed password logs nêu source port 35630 tại 19:56:46, 19:56:49, 19:56:52 và 19:56:55 UTC, cùng với PAM authentication failure lúc 19:56:44. Có unix_chkpwd failure cho kali lúc 19:56:57. Các log xác nhận xác thực thất bại lặp lại; chúng không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0010-000003 / raw_log: Oct 09 19:56:44 linux-01 sshd-session[259613]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0010-000004 / raw_log: Oct 09 19:56:46 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000006 / raw_log: Oct 09 19:56:49 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000009 / raw_log: Oct 09 19:56:52 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000010 / raw_log: Oct 09 19:56:55 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000002 / raw_log: Oct 09 19:56:57 linux-01 unix_chkpwd[259723]: password check failed for user (kali)

## Severity đề xuất

insufficient_evidence

Bằng chứng hiện có xác nhận các lần xác thực thất bại nhưng chưa xác lập successful login, account compromise hoặc tác động.

## MITRE mapping ứng viên


## Recommendations

- Kiểm tra log successful authentication/session sau cửa sổ sự kiện và xác nhận với chủ tài khoản việc thử đăng nhập; đánh giá source IP theo quy trình SOC.

## Giới hạn của báo cáo

- Các SSH/PAM authentication failures không chứng minh tài khoản bị chiếm quyền.
- Một số source event IDs là bản ghi trùng; không cộng chúng thành lần thử độc lập.
- Kết luận chỉ áp dụng cho source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
