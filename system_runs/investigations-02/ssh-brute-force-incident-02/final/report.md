# Điều tra INC-BF-ff731aa58d633d46

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T06:22:00.805006+00:00.**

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

Các phát hiện cho thấy nhiều lần xác thực SSH thất bại lặp lại đối với user kali từ 192.168.186.185 trên cùng sshd-session pid 240100, và phiên này chạm ngưỡng max retries rồi bị đóng. Trong dữ liệu cung cấp chưa thể xác nhận có đăng nhập SSH thành công hay account compromise.

### F001

Các log được trích dẫn ghi nhận nhiều lỗi xác thực SSH hoặc bản tổng hợp lỗi cho user kali từ 192.168.186.185; raw_log hiển thị tiến trình sshd-session[240100]. Đây là các quan sát xác thực và PID ghi trong log, không phải xác nhận một network flow.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-002:alerts.json:2 / raw_log: Oct 09 19:16:36 linux-01 sshd-session[240100]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-002:alerts.json:3 / raw_log: Oct 09 19:16:38 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:5 / raw_log: Oct 09 19:16:45 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:9 / raw_log: Oct 09 19:16:56 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:11 / raw_log: Oct 09 19:17:01 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:12 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali

### F002

Hai log Archives được trích dẫn lần lượt ghi nhận kết nối SSH đóng ở giai đoạn pre-authentication và PAM ghi max retries 5 &gt; 3; cả hai raw_log đều hiển thị sshd-session[240100]. Đây là hai nội dung log được quan sát, không phải quan hệ network flow.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-002:archives.json:26 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: Connection closed by authenticating user kali 192.168.186.185 port 35754 [preauth]
- BF-002:archives.json:28 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F003

Chưa thể xác nhận tài khoản kali đã bị compromise hoặc có đăng nhập SSH thành công từ cùng nguồn/phiên.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-002:alerts.json:11 / raw_log: Oct 09 19:17:01 linux-01 sshd-session[240100]: Failed password for kali from 192.168.186.185 port 35754 ssh2
- BF-002:alerts.json:12 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-002:archives.json:26 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: Connection closed by authenticating user kali 192.168.186.185 port 35754 [preauth]
- BF-002:archives.json:28 / raw_log: Oct 09 19:17:03 linux-01 sshd-session[240100]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- Cần bổ sung: Cần sự kiện ssh_auth_success hoặc ssh_session_opened cho cùng src_ip 192.168.186.185, user kali và sshd pid 240100.
- Cần bổ sung: Cần thêm bằng chứng cho thấy phiên SSH đã đăng nhập thành công thay vì chỉ có các lần thất bại và đóng kết nối preauth.

## Severity đề xuất

medium

Có chuỗi nhiều lần ssh_auth_failure/password_check_failure trong một khung thời gian ngắn, kèm ssh_auth_failure_summary và ssh_max_retries_exceeded, phù hợp với hoạt động brute force hoặc password guessing. Tuy nhiên không có bằng chứng ssh_auth_success hay ssh_session_opened nên chưa đủ căn cứ nâng lên high hoặc kết luận compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure/password_check_failure lặp lại cho user kali từ cùng src_ip 192.168.186.185 trên cùng sshd-session pid 240100, cùng với ssh_auth_failure_summary và ssh_max_retries_exceeded, phù hợp với password guessing qua SSH.

## Recommendations

- Yêu cầu SOC Analyst kiểm tra riêng xem có ssh_auth_success hoặc ssh_session_opened nào cho cùng src_ip 192.168.186.185, user kali và sshd pid 240100 hay không trước khi kết luận compromise.
- Rà soát tài khoản kali, chính sách truy cập SSH và khả năng áp dụng rate limiting hoặc MFA sau khi Analyst xác minh thêm.
- Đối chiếu thêm các log SSH/PAM trong cùng khung thời gian để xác định số lần thử xác thực và mức độ lặp lại của chuỗi thất bại.

## Giới hạn của báo cáo

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.
- Không có bằng chứng ssh_auth_success hoặc ssh_session_opened trong context hiện tại nên chưa thể kết luận đăng nhập thành công hay account compromise.
- Severity chỉ phản ánh chuỗi xác thực thất bại đáng ngờ theo rubric, không xác nhận truy cập trái phép thành công.
- Kết quả cần SOC Analyst review; knowledge context chỉ là gợi ý điều tra, không phải bằng chứng incident.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
