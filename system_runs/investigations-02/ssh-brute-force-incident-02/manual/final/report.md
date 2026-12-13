# Điều tra INC-BF-ff731aa58d633d46

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-06T16:33:04.311004+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:16:37.112000+00:00 → 2026-10-09T19:17:05.079000+00:00
Source events: 26

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 14

## Timeline

- 2026-10-09T19:16:37.112000+00:00 — password_check_failure — BF-002:alerts.json:1, BF-002:archives.json:11
- 2026-10-09T19:16:37.112000+00:00 — ssh_auth_failure — BF-002:alerts.json:2, BF-002:archives.json:12
- 2026-10-09T19:16:39.070000+00:00 — ssh_auth_failure — BF-002:alerts.json:3, BF-002:archives.json:14
- 2026-10-09T19:16:43.073000+00:00 — password_check_failure — BF-002:alerts.json:4, BF-002:archives.json:15
- 2026-10-09T19:16:47.073000+00:00 — ssh_auth_failure — BF-002:alerts.json:5, BF-002:archives.json:16
- 2026-10-09T19:16:49.073000+00:00 — password_check_failure — BF-002:alerts.json:6, BF-002:archives.json:17
- 2026-10-09T19:16:51.074000+00:00 — ssh_auth_failure — BF-002:alerts.json:7, BF-002:archives.json:18
- 2026-10-09T19:16:55.074000+00:00 — password_check_failure — BF-002:alerts.json:8, BF-002:archives.json:19
- 2026-10-09T19:16:57.075000+00:00 — ssh_auth_failure — BF-002:alerts.json:9, BF-002:archives.json:20
- 2026-10-09T19:17:01.075000+00:00 — password_check_failure — BF-002:alerts.json:10, BF-002:archives.json:21
- 2026-10-09T19:17:03.080000+00:00 — ssh_auth_failure — BF-002:alerts.json:11, BF-002:archives.json:25
- 2026-10-09T19:17:05.077000+00:00 — ssh_auth_failure_summary — BF-002:alerts.json:12, BF-002:archives.json:27
- 2026-10-09T19:17:05.077000+00:00 — ssh_disconnect — BF-002:archives.json:26
- 2026-10-09T19:17:05.079000+00:00 — ssh_max_retries_exceeded — BF-002:archives.json:28

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- MITRE-T1110.001: Password Guessing

## Nội dung sau quyết định Analyst

Có sáu source event ssh_auth_failure cho user kali từ IP 192.168.186.185, liên quan sshd-session PID 240100; các dòng Failed password ghi nhận source port 35754. PAM tổng kết “4 more authentication failures”, Wazuh ghi nhận vượt ngưỡng retries 5 &gt; 3, rồi kết nối đóng ở trạng thái [preauth]. Mẫu log phù hợp với password guessing. Context không có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công; chưa có căn cứ kết luận tài khoản kali bị compromise.

### F001

Trong khoảng 26 giây, có sáu source event được phân loại ssh_auth_failure cho user kali từ 192.168.186.185, liên quan sshd-session PID 240100. Các dòng Failed password ghi nhận source port 35754.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-002:alerts.json:2 / raw_log: Oct 09 19:16:36 linux-01 sshd-session[240100]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-002:alerts.json:3 / raw_log: Oct 09 19:16:38 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:5 / raw_log: Oct 09 19:16:45 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:7 / raw_log: Oct 09 19:16:50 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:9 / raw_log: Oct 09 19:16:56 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:11 / raw_log: Oct 09 19:17:01 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2

### F002

PAM ghi nhận “4 more authentication failures”; log khác ghi “PAM service(sshd) ignoring max retries; 5 &gt; 3”. Cùng sshd-session PID 240100 sau đó đóng kết nối ở trạng thái [preauth]. Các bản ghi cho thấy nhiều lần xác thực thất bại và vượt ngưỡng retries; không xác nhận đăng nhập thành công.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-002:alerts.json:12 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-002:archives.json:26 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: Connection closed by authenticating user kali 192.168.186.185 port 35754 [preauth]
- BF-002:archives.json:28 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F003

Các source events trong context này ghi nhận xác thực thất bại và kết nối đóng ở [preauth], nhưng không có sự kiện ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công. Chưa đủ căn cứ kết luận tài khoản kali bị compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-002:alerts.json:11 / raw_log: Oct 09 19:17:01 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:12 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-002:archives.json:26 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: Connection closed by authenticating user kali 192.168.186.185 port 35754 [preauth]
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali từ 192.168.186.185 trong cùng cửa sổ thời gian.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc audit session tương ứng với user, IP nguồn và sshd-session.
- Cần bổ sung: Telemetry sau xác thực để xác định có hoạt động nào diễn ra trong phiên đăng nhập hay không.

## Severity đề xuất

medium

Có nhiều bản ghi xác thực SSH thất bại trong thời gian ngắn, log vượt ngưỡng retries và Wazuh ghi nhận PAM summary ở rule level 10. Chưa có bằng chứng đăng nhập thành công hoặc compromise, nên đánh giá medium cho hoạt động password guessing quan sát được, không phải mức độ tác động của tài khoản đã bị chiếm.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- Log password_check_failure không nhất thiết tương ứng một-một với từng lần thử xác thực.
- Các PAM supporting events được liên kết theo temporal proximity; điều này không chứng minh quan hệ nhân quả tuyệt đối.
- Process PID và quan hệ cha-con chưa được xác minh đầy đủ.
- Context hiện tại không có ssh_auth_success hoặc ssh_session_opened để kết luận compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
