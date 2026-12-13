# Điều tra INC-BF-237c5aebca190fdc

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T06:44:34.353159+00:00.**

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

Các finding cho thấy có nhiều quan sát thất bại xác thực SSH liên quan user kali từ src_ip 192.168.186.185 trên sshd-session pid 257996, đồng thời có nhiều quan sát password_check_failure do unix_chkpwd ghi nhận cho cùng user. Tuy nhiên, context được cung cấp chưa có bằng chứng xác nhận ssh_auth_success hoặc ssh_session_opened nên chưa thể kết luận compromise.

### F001

Có nhiều quan sát thất bại xác thực SSH liên quan user kali từ src_ip 192.168.186.185 trên sshd-session pid 257996.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-004:alerts.json:2 / raw_log: Oct 09 19:53:35 linux-01 sshd-session[257996]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-004:alerts.json:3 / raw_log: Oct 09 19:53:37 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:5 / raw_log: Oct 09 19:53:41 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:8 / raw_log: Oct 09 19:53:48 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:10 / raw_log: Oct 09 19:53:51 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2

### F002

Có nhiều quan sát password_check_failure liên quan user kali do unix_chkpwd ghi nhận trong cùng cửa sổ sự cố.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-004:alerts.json:1 / raw_log: Oct 09 19:53:35 linux-01 unix_chkpwd[257998]: password check failed for user (kali)
- BF-004:alerts.json:4 / raw_log: Oct 09 19:53:39 linux-01 unix_chkpwd[258031]: password check failed for user (kali)
- BF-004:alerts.json:6 / raw_log: Oct 09 19:53:43 linux-01 unix_chkpwd[258099]: password check failed for user (kali)
- BF-004:alerts.json:7 / raw_log: Oct 09 19:53:46 linux-01 unix_chkpwd[258132]: password check failed for user (kali)
- BF-004:alerts.json:9 / raw_log: Oct 09 19:53:48 linux-01 unix_chkpwd[258149]: password check failed for user (kali)

### F003

Chưa thể xác định từ context này rằng user kali đã đăng nhập thành công hoặc bị compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- Cần bổ sung: Sự kiện ssh_auth_success cho user kali trên host đích.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc log phiên xác nhận đăng nhập thành công.
- Cần bổ sung: Log hoạt động tài khoản sau thời điểm xác thực để xác định truy cập trái phép.

## Severity đề xuất

medium

Có chuỗi quan sát thất bại xác thực SSH và password check failure lặp lại, phù hợp mẫu brute force/password guessing. Tuy nhiên chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened để xác nhận compromise hoặc truy cập trái phép thành công.

## MITRE mapping ứng viên

- T1110.001 (supported): Các quan sát ssh_auth_failure và password_check_failure lặp lại cho user kali từ cùng src_ip 192.168.186.185, cùng sshd-session pid 257996, phù hợp hành vi password guessing/brute force qua SSH.

## Recommendations

- Tìm kiếm và xác minh thêm ssh_auth_success hoặc ssh_session_opened cho user kali trên hệ thống đích trước khi kết luận compromise.
- Rà soát log phiên, hoạt động tài khoản và các dấu hiệu sau đăng nhập để xác nhận có truy cập trái phép hay không.
- Sau khi SOC Analyst review, cân nhắc tăng cường giới hạn đăng nhập SSH như rate limiting hoặc MFA nếu phù hợp chính sách.

## Giới hạn của báo cáo

- Nguồn chỉ cung cấp quan sát thất bại xác thực; không có ssh_auth_success hoặc ssh_session_opened trong source_events được cung cấp.
- alerts.json và archives.json có thể phản ánh cùng một quan sát, không nên đếm như các lần tấn công độc lập nếu chưa có căn cứ bổ sung.
- PID reuse/parent-child linkage trong evidence_details chưa được xác minh.
- Clock synchronization không được xác minh; timestamp là thời điểm ghi nhận cảm biến, không phải bằng chứng đơn lẻ về thứ tự nhân quả.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
