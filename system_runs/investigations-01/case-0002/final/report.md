# Điều tra INC-BLIND-0002

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:23:41.582969+00:00.**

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

Source events ghi nhận nhiều ssh_auth_failure cho user kali từ 192.168.186.185 và nhiều password_check_failure cho user kali (các password-check records không có source IP), cùng một aggregated PAM failure report và sự kiện ssh_max_retries_exceeded. Một số Wazuh alert/archive có raw_log trùng nhau, nên không tính các bản ghi trùng là lần thử độc lập. Có một kết nối đóng ở trạng thái [preauth]; không có ssh_auth_success hoặc ssh_session_opened để kết luận đăng nhập thành công hay compromise.

### F001

Source events show repeated ssh_auth_failure for user kali from 192.168.186.185 and multiple password_check_failure records for kali; the password-check records do not contain a source IP. The context also contains an aggregated PAM failure report and an ssh_max_retries_exceeded record. At least one alert/archive pair has identical raw_log and is not an additional independent attempt.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0002-000005 / raw_log: Oct 09 19:16:36 linux-01 sshd-session[240100]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0002-000006 / raw_log: Oct 09 19:16:38 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000008 / raw_log: Oct 09 19:16:45 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000010 / raw_log: Oct 09 19:16:50 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000012 / raw_log: Oct 09 19:16:56 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- EVT-BLIND-0002-000001 / raw_log: Oct 09 19:16:36 linux-01 unix_chkpwd[240102]: password check failed for user (kali)
- EVT-BLIND-0002-000007 / raw_log: Oct 09 19:16:42 linux-01 unix_chkpwd[240151]: password check failed for user (kali)
- EVT-BLIND-0002-000009 / raw_log: Oct 09 19:16:48 linux-01 unix_chkpwd[240200]: password check failed for user (kali)
- EVT-BLIND-0002-000011 / raw_log: Oct 09 19:16:53 linux-01 unix_chkpwd[240241]: password check failed for user (kali)
- EVT-BLIND-0002-000004 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0002-000026 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- EVT-BLIND-0002-000014 / raw_log: Oct 09 19:16:36 linux-01 sshd-session[240100]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali

### F002

Context chưa cung cấp bằng chứng xác thực thành công cho chuỗi sự kiện này; do đó chưa thể kết luận tài khoản kali bị compromise.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0002-000024 / raw_log: Connection closed by authenticating user kali 192.168.186.185 port 35754 [preauth]
- EVT-BLIND-0002-000026 / security_event_type: ssh_max_retries_exceeded
- Cần bổ sung: Sự kiện ssh_auth_success hoặc ssh_session_opened tương ứng với user kali trong cùng ngữ cảnh SSH.
- Cần bổ sung: Bằng chứng bổ sung cho thấy có phiên đăng nhập thành công sau các lần thất bại hiện có.

## Severity đề xuất

medium

Chuỗi SSH failures từ 192.168.186.185, password_check_failure cho user kali, aggregated PAM failure report và ssh_max_retries_exceeded phù hợp hoạt động thử xác thực đáng ngờ. Password-check records không mang source IP; alert/archive có một số raw_log trùng và không được tính thêm. Không có success/session evidence, nên medium chỉ phản ánh hoạt động xác thực đáng ngờ, không xác nhận compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Các SSH authentication failures lặp lại cùng các password-check failures và báo cáo PAM về nhiều lần thất bại phù hợp với password guessing. Source IP được quan sát trên SSH events; password-check events không cung cấp IP, và mapping này không khẳng định credential đã thành công.

## Recommendations

- Xác minh thêm nhật ký SSH để tìm sự kiện ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng cửa sổ thời gian và cùng ngữ cảnh kết nối.
- Rà soát chính sách giới hạn đăng nhập, khóa tạm thời và MFA sau khi SOC Analyst xác nhận hành vi thử mật khẩu.

## Giới hạn của báo cáo

- Source events chỉ chứng minh các lần xác thực thất bại, báo cáo số lần thất bại và một kết nối đóng ở trạng thái [preauth]; không có ssh_auth_success hoặc ssh_session_opened trong context.
- Source IP 192.168.186.185 có trên các ssh_auth_failure được trích; password_check_failure records không có source IP và không thể tự gắn với IP đó.
- Một số Wazuh alert/archive records có raw_log giống nhau; bản archive trùng không được tính như một lần xác thực độc lập.
- PID reuse hoặc quan hệ parent-child của sshd-session và unix_chkpwd chưa được xác minh; tương quan thời gian không tự chứng minh quan hệ nhân quả.
- Kết luận chỉ giới hạn trong source Event ID hiện có; thất bại xác thực không chứng minh account compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
