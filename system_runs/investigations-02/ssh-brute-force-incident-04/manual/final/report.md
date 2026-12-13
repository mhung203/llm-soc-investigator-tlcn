# Điều tra INC-BF-237c5aebca190fdc

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-06T16:58:29.593005+00:00.**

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

Có sáu source event ssh_auth_failure cho user kali từ IP 192.168.186.185, liên quan sshd-session PID 257996; các dòng Failed password ghi nhận source port 55518. Một sự kiện có Wazuh rule 5763, level 10, mô tả brute force nhưng xác thực vẫn thất bại. Năm password_check_failure cho user kali xuất hiện gần cùng khoảng thời gian; context chỉ liên kết chúng theo temporal proximity, không chứng minh quan hệ nhân quả hoặc một-một với các lần thử mạng. Chưa có ssh_auth_success hoặc ssh_session_opened để kết luận tài khoản bị compromise.

### F001

Có sáu source event ssh_auth_failure cho user kali từ 192.168.186.185, liên quan sshd-session PID 257996. Các dòng Failed password ghi nhận source port 55518. BF-004:archives.json:15 được Wazuh gán rule 5763, level 10, mô tả brute force nhưng ghi nhận xác thực thất bại. Mẫu này hỗ trợ nhận định về brute-force/password-guessing attempts, không chứng minh đăng nhập thành công.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-004:alerts.json:2 / raw_log: Oct 09 19:53:35 linux-01 sshd-session[257996]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-004:alerts.json:3 / raw_log: Oct 09 19:53:37 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:5 / raw_log: Oct 09 19:53:41 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:archives.json:15 / raw_log: Oct 09 19:53:45 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:8 / raw_log: Oct 09 19:53:48 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:10 / raw_log: Oct 09 19:53:51 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2

### F002

Có năm source event password_check_failure cho user kali gần cùng khoảng thời gian. Context liên kết chúng theo host, user và temporal proximity; đây là chứng cứ hỗ trợ về thời điểm, không chứng minh quan hệ nhân quả với sshd-session PID 257996 và không nên tính như năm lần thử mạng bổ sung.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-004:alerts.json:1 / raw_log: Oct 09 19:53:35 linux-01 unix_chkpwd[257998]: password check failed for user (kali)
- BF-004:alerts.json:4 / raw_log: Oct 09 19:53:39 linux-01 unix_chkpwd[258031]: password check failed for user (kali)
- BF-004:alerts.json:6 / raw_log: Oct 09 19:53:43 linux-01 unix_chkpwd[258099]: password check failed for user (kali)
- BF-004:alerts.json:7 / raw_log: Oct 09 19:53:46 linux-01 unix_chkpwd[258132]: password check failed for user (kali)
- BF-004:alerts.json:9 / raw_log: Oct 09 19:53:48 linux-01 unix_chkpwd[258149]: password check failed for user (kali)

### F003

Rule 5763 và các ssh_auth_failure hỗ trợ nhận định có hoạt động brute-force/password-guessing attempts thất bại. Context này không có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công; chưa đủ căn cứ kết luận tài khoản kali bị compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-004:archives.json:15 / raw_log: Oct 09 19:53:45 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- BF-004:alerts.json:10 / raw_log: Oct 09 19:53:51 linux-01 sshd-session[257996]: Failed password for kali from 192.168.186.185 port 55518 ssh2
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali từ 192.168.186.185 trong hoặc ngay sau cửa sổ sự cố.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc audit session tương ứng với user, IP nguồn và sshd-session.
- Cần bổ sung: Telemetry sau xác thực để xác định có hoạt động nào diễn ra trong phiên đăng nhập hay không.

## Severity đề xuất

medium

Có nhiều lần xác thực SSH thất bại trong thời gian ngắn và một sự kiện được Wazuh đánh rule level 10 với mô tả brute force. Chưa có bằng chứng đăng nhập thành công, session được mở hoặc tác động lên tài khoản; medium phản ánh hoạt động tấn công thất bại quan sát được, không phải compromise đã xác nhận.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- password_check_failure không nhất thiết tương ứng một-một với từng lần thử xác thực.
- Các unix_chkpwd events được liên kết theo temporal proximity; không xác nhận quan hệ nhân quả với SSH session.
- Process PID và quan hệ cha-con chưa được xác minh đầy đủ.
- Context không có ssh_auth_success hoặc ssh_session_opened; thiếu dữ liệu này không chứng minh chắc chắn rằng không có compromise.
- Rule level của Wazuh là mức của alert, không tự xác định mức tác động lên tài khoản hoặc hệ thống.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
