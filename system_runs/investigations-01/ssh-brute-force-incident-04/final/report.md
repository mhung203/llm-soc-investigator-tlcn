# Điều tra INC-BF-237c5aebca190fdc

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:36:49.536041+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:53:37.686000+00:00 → 2026-10-09T19:53:51.689000+00:00
Source events: 21

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 11

## Timeline

- 2026-10-09T19:53:37.686000+00:00 — password_check_failure — BF-004:alerts.json:1, BF-004:archives.json:3
- 2026-10-09T19:53:37.688000+00:00 — ssh_auth_failure — BF-004:alerts.json:2, BF-004:archives.json:4
- 2026-10-09T19:53:39.684000+00:00 — ssh_auth_failure — BF-004:alerts.json:3, BF-004:archives.json:5
- 2026-10-09T19:53:39.685000+00:00 — password_check_failure — BF-004:alerts.json:4, BF-004:archives.json:6
- 2026-10-09T19:53:43.685000+00:00 — ssh_auth_failure — BF-004:alerts.json:5, BF-004:archives.json:11
- 2026-10-09T19:53:43.690000+00:00 — password_check_failure — BF-004:alerts.json:6, BF-004:archives.json:14
- 2026-10-09T19:53:45.686000+00:00 — ssh_auth_failure — BF-004:archives.json:15
- 2026-10-09T19:53:47.686000+00:00 — password_check_failure — BF-004:alerts.json:7, BF-004:archives.json:16
- 2026-10-09T19:53:49.687000+00:00 — ssh_auth_failure — BF-004:alerts.json:8, BF-004:archives.json:17
- 2026-10-09T19:53:49.688000+00:00 — password_check_failure — BF-004:alerts.json:9, BF-004:archives.json:18
- 2026-10-09T19:53:51.689000+00:00 — ssh_auth_failure — BF-004:alerts.json:10, BF-004:archives.json:19

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

F001 cho thấy có chuỗi nhiều lần thất bại xác thực liên tiếp đối với user kali trên host Linux-01; các bản ghi sshd-session cho thấy rhost=192.168.186.185 và các bản ghi unix_chkpwd đều báo lỗi kiểm tra mật khẩu cho cùng user. F002 cho biết chưa thể xác định tài khoản kali đã bị compromise vì context hiện có không có bằng chứng ssh_auth_success hoặc ssh_session_opened cho cùng user/host.

### F001

Có chuỗi nhiều lần thất bại xác thực liên tiếp đối với user kali trên host Linux-01; các bản ghi sshd-session cho thấy rhost=192.168.186.185 và các bản ghi unix_chkpwd đều báo &#x27;password check failed&#x27; cho cùng user.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-004:alerts.json:2 / raw_log: Oct 09 19:53:35 linux-01 sshd-session[257996]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-004:alerts.json:4 / raw_log: Oct 09 19:53:39 linux-01 unix_chkpwd[258031]: password check failed for user (kali)
- BF-004:alerts.json:5 / raw_log: Oct 09 19:53:41 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:6 / raw_log: Oct 09 19:53:43 linux-01 unix_chkpwd[258099]: password check failed for user (kali)
- BF-004:alerts.json:8 / raw_log: Oct 09 19:53:48 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:9 / raw_log: Oct 09 19:53:48 linux-01 unix_chkpwd[258149]: password check failed for user (kali)
- BF-004:alerts.json:10 / raw_log: Oct 09 19:53:51 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2

### F002

Chưa thể xác định tài khoản kali đã bị compromise từ dữ liệu này, vì context hiện có không có bằng chứng ssh_auth_success hoặc ssh_session_opened cho cùng user/host.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-004:alerts.json:2 / raw_log: Oct 09 19:53:35 linux-01 sshd-session[257996]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-004:alerts.json:5 / raw_log: Oct 09 19:53:41 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:8 / raw_log: Oct 09 19:53:48 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:10 / raw_log: Oct 09 19:53:51 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- Cần bổ sung: Successful SSH authentication records for user kali on Linux-01.
- Cần bổ sung: SSH session opened or session establishment logs for the same user/host.
- Cần bổ sung: Any post-login account activity that would confirm access beyond failed attempts.

## Severity đề xuất

medium

Có nhiều lần thất bại xác thực liên tiếp đối với cùng tài khoản trên cùng host, với các bản ghi sshd-session và unix_chkpwd lặp lại trong cửa sổ sự cố, phù hợp với chuỗi thử mật khẩu. Tuy nhiên, context không có bằng chứng ssh_auth_success hoặc ssh_session_opened nên chưa đủ điều kiện để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện thất bại xác thực SSH lặp lại đối với user kali, cùng nguồn 192.168.186.185 và cùng host Linux-01, phù hợp với hành vi password guessing / brute force qua SSH.

## Recommendations

- Xác minh bổ sung xem có bản ghi ssh_auth_success hoặc ssh_session_opened cho user kali trên Linux-01 trong cùng cửa sổ thời gian hay không.
- Rà soát chính sách truy cập SSH của tài khoản liên quan và cân nhắc rate limiting hoặc MFA sau khi SOC Analyst review.
- Nếu còn log bổ sung, kiểm tra hoạt động sau đăng nhập để xác định có xảy ra compromise hay không.

## Giới hạn của báo cáo

- Nguồn log là dữ liệu không tin cậy; sự kiện thất bại không nhất thiết tương ứng một-một với từng lần thử xác thực.
- Liên kết PAM/Unix_chkpwd chỉ cho thấy gần thời gian, không chứng minh đồng nhất nhân quả hay một phiên xác thực duy nhất.
- Context hiện tại không cung cấp bằng chứng ssh_auth_success hoặc ssh_session_opened; do đó kết luận compromise chưa thể xác minh.
- Kết luận và mức severity là đề xuất điều tra, cần SOC Analyst review trước khi ra quyết định cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
