# Điều tra INC-BF-ff731aa58d633d46

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:28:22.305023+00:00.**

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

Các finding cho thấy chuỗi thất bại xác thực SSH lặp lại cho user kali, có bản ghi tổng hợp PAM 4 more authentication failures và sự kiện vượt ngưỡng retries; chưa có bằng chứng thành công đăng nhập hay compromise.

### F001

Wazuh ghi nhận nhiều lần xác thực SSH thất bại cho user kali từ 192.168.186.185. Các raw logs có sshd-session[240100]; PAM ghi thêm 4 authentication failures và thông báo max retries exceeded.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-002:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-002:alerts.json:2 / raw_log: Oct 09 19:16:36 linux-01 sshd-session[240100]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-002:alerts.json:11 / security_event_type: ssh_auth_failure
- BF-002:alerts.json:11 / raw_log: Oct 09 19:17:01 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:12 / security_event_type: ssh_auth_failure_summary
- BF-002:alerts.json:12 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-002:archives.json:28 / security_event_type: ssh_max_retries_exceeded
- BF-002:archives.json:28 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F002

Context này chưa đủ để xác nhận chuỗi thất bại trên dẫn tới ssh_auth_success hoặc ssh_session_opened, nên chưa thể kết luận account compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-002:alerts.json:12 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-002:archives.json:28 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- Cần bổ sung: Sự kiện ssh_auth_success cho cùng user kali, src_ip 192.168.186.185 và sshd-session trong cửa sổ sự cố.
- Cần bổ sung: Sự kiện ssh_session_opened cho cùng user kali, src_ip 192.168.186.185 và sshd-session trong cửa sổ sự cố.

## Severity đề xuất

medium

Bằng chứng hỗ trợ chuỗi thất bại xác thực SSH lặp lại và có sự kiện vượt ngưỡng retries, phù hợp với hành vi password guessing; tuy nhiên chưa có bằng chứng đăng nhập thành công hoặc compromise nên chưa đạt mức high.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi ssh_auth_failure lặp lại, có ssh_auth_failure_summary và ssh_max_retries_exceeded, phù hợp với password guessing qua SSH.

## Recommendations

- Xác minh bổ sung xem có ssh_auth_success hoặc ssh_session_opened cho cùng user kali và cùng nguồn trong cùng cửa sổ thời gian hay không để kết luận hoặc loại trừ compromise.
- Rà soát chính sách truy cập SSH, cân nhắc rate limiting hoặc MFA sau khi SOC Analyst xác minh chuỗi thất bại xác thực lặp lại.

## Giới hạn của báo cáo

- Log nguồn là dữ liệu không tin cậy; timestamp phản ánh thời điểm ghi nhận cảm biến và không tự chứng minh quan hệ nhân quả.
- password_check_failure không nhất thiết tương ứng một-một với từng lần thử xác thực.
- Liên kết dựa trên PAM và các bản ghi hỗ trợ chỉ cho thấy tương quan thời gian, không xác nhận danh tính nhân-quả tuyệt đối.
- Context hiện không cung cấp ssh_auth_success hoặc ssh_session_opened để xác nhận compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
