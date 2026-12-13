# Điều tra INC-BF-f1c3efe44c59fc5d

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-06T17:25:05.282407+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:54:41.744000+00:00 → 2026-10-09T19:55:23.714000+00:00
Source events: 39

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 20

## Timeline

- 2026-10-09T19:54:41.744000+00:00 — password_check_failure — BF-006:alerts.json:1, BF-006:archives.json:2
- 2026-10-09T19:54:41.744000+00:00 — ssh_auth_failure — BF-006:alerts.json:2, BF-006:archives.json:4
- 2026-10-09T19:54:43.701000+00:00 — ssh_auth_failure — BF-006:alerts.json:3, BF-006:archives.json:5
- 2026-10-09T19:54:45.702000+00:00 — password_check_failure — BF-006:alerts.json:4, BF-006:archives.json:6
- 2026-10-09T19:54:47.702000+00:00 — ssh_auth_failure — BF-006:alerts.json:5, BF-006:archives.json:7
- 2026-10-09T19:54:47.703000+00:00 — password_check_failure — BF-006:alerts.json:6, BF-006:archives.json:8
- 2026-10-09T19:54:47.705000+00:00 — ssh_auth_failure — BF-006:alerts.json:7, BF-006:archives.json:9
- 2026-10-09T19:54:49.704000+00:00 — password_check_failure — BF-006:alerts.json:8, BF-006:archives.json:10
- 2026-10-09T19:54:51.703000+00:00 — ssh_auth_failure — BF-006:alerts.json:9, BF-006:archives.json:11
- 2026-10-09T19:54:51.704000+00:00 — password_check_failure — BF-006:alerts.json:10, BF-006:archives.json:12
- 2026-10-09T19:55:09.711000+00:00 — password_check_failure — BF-007:alerts.json:1, BF-007:archives.json:3
- 2026-10-09T19:55:09.713000+00:00 — ssh_auth_failure — BF-007:alerts.json:2, BF-007:archives.json:4
- 2026-10-09T19:55:11.709000+00:00 — ssh_auth_failure — BF-007:alerts.json:3, BF-007:archives.json:5
- 2026-10-09T19:55:11.711000+00:00 — password_check_failure — BF-007:alerts.json:4, BF-007:archives.json:6
- 2026-10-09T19:55:13.710000+00:00 — ssh_auth_failure — BF-007:alerts.json:5, BF-007:archives.json:7
- 2026-10-09T19:55:15.711000+00:00 — password_check_failure — BF-007:alerts.json:6, BF-007:archives.json:8
- 2026-10-09T19:55:17.712000+00:00 — ssh_auth_failure — BF-007:alerts.json:7, BF-007:archives.json:9
- 2026-10-09T19:55:19.713000+00:00 — password_check_failure — BF-007:alerts.json:8, BF-007:archives.json:10
- 2026-10-09T19:55:21.714000+00:00 — ssh_auth_failure — BF-007:archives.json:11
- 2026-10-09T19:55:23.714000+00:00 — password_check_failure — BF-007:alerts.json:9, BF-007:archives.json:12

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.
- Multiple SSH processes share this activity group; they may represent separate real-world incidents.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

Context gom các SSH authentication failures trong một activity group nhưng ghi nhận hai sshd-session PID riêng. PID 258577 có năm ssh_auth_failure từ 192.168.186.185, source port 47824; PID 258815 có năm ssh_auth_failure từ cùng IP, source port 36222. Nhóm PID 258815 có Wazuh rule 5763, level 10, mô tả brute-force attempt nhưng xác thực thất bại. Context lưu ý hai PID có thể đại diện cho các hoạt động riêng. Không có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công; chưa đủ căn cứ kết luận account compromise.

### F001

Có năm source event ssh_auth_failure liên quan user kali, IP 192.168.186.185 và sshd-session PID 258577. Các dòng Failed password ghi nhận source port 47824. Đây là một nhóm xác thực thất bại; context cũng lưu ý activity group có nhiều SSH process nên không gộp nhóm này với PID khác thành một session liên tục.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-006:alerts.json:2 / raw_log: Oct 09 19:54:40 linux-01 sshd-session[258577]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-006:alerts.json:3 / raw_log: Oct 09 19:54:42 linux-01 sshd-session[258577]: Failed password for kali from 192.168.186.185 port 47824 ssh2
- BF-006:alerts.json:5 / raw_log: Oct 09 19:54:45 linux-01 sshd-session[258577]: Failed password for kali from 192.168.186.185 port 47824 ssh2
- BF-006:alerts.json:7 / raw_log: Oct 09 19:54:47 linux-01 sshd-session[258577]: Failed password for kali from 192.168.186.185 port 47824 ssh2
- BF-006:alerts.json:9 / raw_log: Oct 09 19:54:49 linux-01 sshd-session[258577]: Failed password for kali from 192.168.186.185 port 47824 ssh2

### F002

Có năm source event ssh_auth_failure liên quan user kali, IP 192.168.186.185 và sshd-session PID 258815. Các dòng Failed password ghi nhận source port 36222. BF-007:archives.json:11 được Wazuh gán rule 5763, level 10, mô tả brute-force attempt nhưng xác thực thất bại. Nhóm này tách biệt với PID 258577.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-007:alerts.json:2 / raw_log: Oct 09 19:55:09 linux-01 sshd-session[258815]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-007:alerts.json:3 / raw_log: Oct 09 19:55:10 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- BF-007:alerts.json:5 / raw_log: Oct 09 19:55:13 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- BF-007:alerts.json:7 / raw_log: Oct 09 19:55:16 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- BF-007:archives.json:11 / raw_log: Oct 09 19:55:20 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2

### F003

Các source events ghi nhận xác thực thất bại, kể cả sự kiện Wazuh rule 5763; context này không có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công. Chưa đủ căn cứ kết luận tài khoản kali bị compromise. Hai PID trong activity group cũng có thể đại diện cho các hoạt động riêng.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-006:alerts.json:9 / raw_log: Oct 09 19:54:49 linux-01 sshd-session[258577]: Failed password for kali from 192.168.186.185 port 47824 ssh2
- BF-007:archives.json:11 / raw_log: Oct 09 19:55:20 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali từ 192.168.186.185 trong hoặc sau các cửa sổ hoạt động.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc audit session tương ứng với từng sshd-session PID.
- Cần bổ sung: Telemetry sau xác thực để xác định có hoạt động nào diễn ra sau khi đăng nhập hay không.

## Severity đề xuất

medium

Có hai nhóm SSH authentication failures và một nhóm được Wazuh gán rule level 10 với mô tả brute force. Medium phản ánh hoạt động thử truy cập quan sát được; chưa có bằng chứng đăng nhập thành công, session được mở hoặc tác động lên tài khoản để kết luận compromise.

## MITRE mapping ứng viên


## Recommendations

- Tìm ssh_auth_success, ssh_session_opened và hoạt động sau xác thực cho user kali ở cả hai khoảng thời gian; xác minh riêng hai sshd-session PID.
- Xác minh nguồn truy cập và chủ tài khoản; rà soát SSH policy, rate limiting và MFA theo quy trình SOC.

## Giới hạn của báo cáo

- Activity group có hai sshd-session PID; context lưu ý chúng có thể là các hoạt động riêng.
- password_check_failure được liên kết theo temporal proximity, không chứng minh quan hệ nhân quả với SSH session.
- Failure logs không nhất thiết ánh xạ một-một với từng lần thử xác thực.
- PID reuse và quan hệ cha-con chưa được xác minh đầy đủ.
- Không có success/session event trong context không chứng minh chắc chắn rằng compromise không xảy ra ngoài phạm vi dữ liệu.
- Rule level của Wazuh không tự xác định mức tác động lên tài khoản hoặc hệ thống.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
