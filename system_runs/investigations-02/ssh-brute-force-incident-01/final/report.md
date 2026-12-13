# Điều tra INC-BF-1e6f71c7ae1a54b0

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T06:09:59.714702+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T18:22:16.242000+00:00 → 2026-10-09T18:22:40.218000+00:00
Source events: 26

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 14

## Timeline

- 2026-10-09T18:22:16.242000+00:00 — password_check_failure — BF-001:alerts.json:1, BF-001:archives.json:42
- 2026-10-09T18:22:16.242000+00:00 — ssh_auth_failure — BF-001:alerts.json:2, BF-001:archives.json:44
- 2026-10-09T18:22:18.202000+00:00 — ssh_auth_failure — BF-001:alerts.json:3, BF-001:archives.json:45
- 2026-10-09T18:22:22.202000+00:00 — password_check_failure — BF-001:alerts.json:4, BF-001:archives.json:46
- 2026-10-09T18:22:24.203000+00:00 — ssh_auth_failure — BF-001:alerts.json:5, BF-001:archives.json:47
- 2026-10-09T18:22:28.203000+00:00 — password_check_failure — BF-001:alerts.json:6, BF-001:archives.json:48
- 2026-10-09T18:22:30.204000+00:00 — ssh_auth_failure — BF-001:alerts.json:7, BF-001:archives.json:49
- 2026-10-09T18:22:34.205000+00:00 — password_check_failure — BF-001:alerts.json:8, BF-001:archives.json:50
- 2026-10-09T18:22:34.248000+00:00 — ssh_auth_failure — BF-001:alerts.json:9, BF-001:archives.json:51
- 2026-10-09T18:22:38.223000+00:00 — password_check_failure — BF-001:alerts.json:10, BF-001:archives.json:52
- 2026-10-09T18:22:40.213000+00:00 — ssh_auth_failure — BF-001:alerts.json:11, BF-001:archives.json:53
- 2026-10-09T18:22:40.214000+00:00 — ssh_disconnect — BF-001:archives.json:54
- 2026-10-09T18:22:40.216000+00:00 — ssh_auth_failure_summary — BF-001:alerts.json:12, BF-001:archives.json:55
- 2026-10-09T18:22:40.218000+00:00 — ssh_max_retries_exceeded — BF-001:archives.json:56

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- MITRE-T1110.001: Password Guessing

## Nội dung sau quyết định Analyst

Các finding cho thấy một sự kiện ssh_auth_failure, một sự kiện ssh_max_retries_exceeded và chuỗi thất bại xác thực lặp lại kèm password_check_failure/ssh_auth_failure_summary; hiện chưa đủ bằng chứng để kết luận có đăng nhập SSH thành công hay tài khoản kali bị compromise.

### F001

BF-001:alerts.json:2 ghi nhận một sự kiện ssh_auth_failure cho user kali từ src_ip 192.168.186.185 trên agent_ip 192.168.186.186, tiến trình sshd-session pid 213644.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-001:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-001:alerts.json:2 / src_ip: 192.168.186.185
- BF-001:alerts.json:2 / user: kali
- BF-001:alerts.json:2 / agent_ip: 192.168.186.186
- BF-001:alerts.json:2 / process: sshd-session
- BF-001:alerts.json:2 / raw_log: Oct 09 18:22:15 linux-01 sshd-session[213644]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali

### F002

BF-001:archives.json:56 ghi nhận sự kiện ssh_max_retries_exceeded trên sshd-session pid 213644, với raw_log nêu PAM service(sshd) ignoring max retries; 5 &gt; 3.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-001:archives.json:56 / security_event_type: ssh_max_retries_exceeded
- BF-001:archives.json:56 / process: sshd-session
- BF-001:archives.json:56 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F003

Không thể xác định tài khoản kali đã bị compromise hoặc có đăng nhập SSH thành công từ 192.168.186.185; các sự kiện hiện có chỉ cho thấy nhiều lần ssh_auth_failure/password_check_failure, kèm ssh_auth_failure_summary, ssh_disconnect và ssh_max_retries_exceeded.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-001:alerts.json:1 / security_event_type: password_check_failure
- BF-001:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-001:alerts.json:4 / security_event_type: password_check_failure
- BF-001:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-001:alerts.json:11 / security_event_type: ssh_auth_failure
- BF-001:alerts.json:12 / security_event_type: ssh_auth_failure_summary
- BF-001:archives.json:54 / security_event_type: ssh_disconnect
- BF-001:archives.json:56 / security_event_type: ssh_max_retries_exceeded
- Cần bổ sung: Sự kiện ssh_auth_success hoặc ssh_session_opened liên kết cùng src_ip 192.168.186.185, user kali và sshd_pid 213644.
- Cần bổ sung: Bằng chứng bổ sung cho thấy một phiên SSH được chấp nhận sau chuỗi thất bại xác thực này.

## Severity đề xuất

medium

Có chuỗi nhiều lần thất bại xác thực SSH cho cùng user kali và cùng nguồn 192.168.186.185 trên sshd-session pid 213644, kèm ssh_auth_failure_summary và ssh_max_retries_exceeded; mẫu này phù hợp với password guessing nhưng chưa có bằng chứng đăng nhập thành công hay compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện cho thấy nhiều lần thất bại xác thực SSH lặp lại đối với user kali từ cùng src_ip 192.168.186.185, cùng với ssh_auth_failure_summary và ssh_max_retries_exceeded; điều này phù hợp với password guessing.

## Recommendations

- Xác minh riêng xem có sự kiện ssh_auth_success hoặc ssh_session_opened nào cùng src_ip 192.168.186.185, user kali và sshd_pid 213644 hay không.
- Rà soát chính sách truy cập SSH cho tài khoản kali và xem xét rate limiting hoặc MFA sau khi Analyst xác nhận bối cảnh.

## Giới hạn của báo cáo

- Logs là dữ liệu không đáng tin cậy; timestamp chỉ là sensor record time và không phải chứng minh quan hệ nhân quả.
- PAM links và correlation chỉ cho thấy gần thời gian/điểm tương đồng, không chứng minh đồng nhất thực thể hoặc thành công xác thực.
- Không có bằng chứng ssh_auth_success hoặc ssh_session_opened trong context này.
- PID reuse/parent-child linkage của tiến trình sshd-session chưa được xác minh.
- Severity chỉ là đề xuất điều tra dựa trên mẫu thất bại xác thực, chưa xác nhận compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
