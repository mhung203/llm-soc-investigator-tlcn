# Điều tra INC-BLIND-0002

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T01:14:36.290562+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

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

## Nội dung sau quyết định Analyst

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185 trên sshd-session PID 240100; các Failed password logs nêu source port 35754 từ 19:16:38 đến 19:17:01 UTC, cùng với PAM authentication failure lúc 19:16:36. PAM summary ghi nhận “4 more authentication failures”; sau đó connection đóng ở trạng thái preauth và log ghi “5 &gt; 3” max retries exceeded. Các bản ghi xác nhận xác thực thất bại lặp lại, không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

### F001

Linux-01 ghi nhận SSH/PAM authentication failures cho tài khoản kali từ 192.168.186.185 trên sshd-session PID 240100; các Failed password logs nêu source port 35754 từ 19:16:38 đến 19:17:01 UTC, cùng với PAM authentication failure lúc 19:16:36. PAM summary ghi nhận “4 more authentication failures”; sau đó connection đóng ở trạng thái preauth và log ghi “5 &gt; 3” max retries exceeded. Các bản ghi xác nhận xác thực thất bại lặp lại, không chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0002-000005 / raw_log: Oct 09 19:16:36 linux-01 sshd-session[240100]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0002-000006 / raw_log: Oct 09 19:16:38 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000008 / raw_log: Oct 09 19:16:45 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000010 / raw_log: Oct 09 19:16:50 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000012 / raw_log: Oct 09 19:16:56 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000023 / raw_log: Oct 09 19:17:01 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000024 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: Connection closed by authenticating user kali 192.168.186.185 port 35754 [preauth]
- EVT-BLIND-0002-000025 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0002-000026 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM service(sshd) ignoring max retries; 5 &gt; 3

## Severity đề xuất

insufficient_evidence

Bằng chứng hiện có xác nhận các lần xác thực thất bại và kết thúc preauth; chưa xác lập successful login, account compromise hoặc tác động.

## MITRE mapping ứng viên


## Recommendations

- Kiểm tra log successful authentication/session sau cửa sổ sự kiện và xác nhận với chủ tài khoản việc thử đăng nhập; đánh giá source IP theo quy trình SOC.

## Giới hạn của báo cáo

- Các SSH/PAM authentication failures không chứng minh tài khoản bị chiếm quyền.
- PAM max retries exceeded và preauth disconnect không xác lập đăng nhập thành công.
- Một số source event IDs là bản ghi trùng; không cộng chúng thành lần thử độc lập.
- Kết luận chỉ áp dụng cho source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
