# Điều tra INC-BF-98cb8b9d04235ff3

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:39:04.766835+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:56:45.739000+00:00 → 2026-10-09T19:56:57.741000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:56:45.739000+00:00 — password_check_failure — BF-010:alerts.json:1, BF-010:archives.json:3
- 2026-10-09T19:56:45.741000+00:00 — ssh_auth_failure — BF-010:alerts.json:2, BF-010:archives.json:4
- 2026-10-09T19:56:47.737000+00:00 — ssh_auth_failure — BF-010:alerts.json:3, BF-010:archives.json:5
- 2026-10-09T19:56:49.739000+00:00 — password_check_failure — BF-010:alerts.json:4, BF-010:archives.json:6
- 2026-10-09T19:56:51.740000+00:00 — ssh_auth_failure — BF-010:alerts.json:5, BF-010:archives.json:7
- 2026-10-09T19:56:51.741000+00:00 — password_check_failure — BF-010:alerts.json:6, BF-010:archives.json:8
- 2026-10-09T19:56:53.741000+00:00 — password_check_failure — BF-010:alerts.json:7, BF-010:archives.json:9
- 2026-10-09T19:56:53.741000+00:00 — ssh_auth_failure — BF-010:alerts.json:8, BF-010:archives.json:10
- 2026-10-09T19:56:57.741000+00:00 — password_check_failure — BF-010:alerts.json:10, BF-010:archives.json:12
- 2026-10-09T19:56:57.741000+00:00 — ssh_auth_failure — BF-010:alerts.json:9, BF-010:archives.json:11

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

F001 cho thấy trong cửa sổ quan sát có nhiều lần thất bại xác thực SSH liên quan đến cùng user kali trên Linux-01, từ src_ip 192.168.186.185 và cùng sshd-session PID 259613. F002 nêu rằng chưa đủ bằng chứng để kết luận có đăng nhập SSH thành công hoặc chiếm quyền tài khoản kali, vì bộ dữ liệu hiện có chỉ thể hiện các thất bại xác thực.

### F001

Trong cửa sổ quan sát có nhiều lần thất bại xác thực SSH cho user kali trên Linux-01, từ 192.168.186.185. Các raw logs được dẫn ghi sshd-session PID 259613.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-010:alerts.json:2 / raw_log: Oct 09 19:56:44 linux-01 sshd-session[259613]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-010:alerts.json:3 / raw_log: Oct 09 19:56:46 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- BF-010:alerts.json:5 / raw_log: Oct 09 19:56:49 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- BF-010:alerts.json:8 / raw_log: Oct 09 19:56:52 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- BF-010:alerts.json:9 / raw_log: Oct 09 19:56:55 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2

### F002

Chưa đủ bằng chứng để kết luận có đăng nhập SSH thành công hoặc chiếm quyền tài khoản kali.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-010:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-010:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-010:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-010:alerts.json:8 / security_event_type: ssh_auth_failure
- BF-010:alerts.json:9 / security_event_type: ssh_auth_failure
- Cần bổ sung: Bản ghi ssh_auth_success cho cùng user/host/phiên.
- Cần bổ sung: Bản ghi ssh_session_opened hoặc hoạt động sau đăng nhập liên quan đến kali.
- Cần bổ sung: Bằng chứng bổ sung xác nhận việc truy cập đã được chấp nhận hay tài khoản bị chiếm quyền.

## Severity đề xuất

medium

Có nhiều lần thất bại xác thực SSH lặp lại trong thời gian ngắn, cùng src_ip 192.168.186.185, cùng user kali và cùng sshd-session PID 259613, phù hợp với hành vi thử mật khẩu. Tuy nhiên chưa có bằng chứng về ssh_auth_success hoặc ssh_session_opened nên chưa thể nâng lên high hoặc critical.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure lặp lại cho cùng user kali từ cùng src_ip 192.168.186.185 trong khoảng thời gian ngắn phù hợp với hành vi password guessing/brute force đối với SSH.

## Recommendations

- Rà soát thêm log SSH cho cùng user kali trên Linux-01 để tìm ssh_auth_success hoặc ssh_session_opened; nếu có, đối chiếu với F002 trước khi kết luận compromise.
- Kiểm tra chính sách bảo vệ tài khoản và cân nhắc rate limiting hoặc MFA sau khi SOC Analyst xác nhận chuỗi thất bại xác thực này.

## Giới hạn của báo cáo

- Dữ liệu hiện có chỉ cho thấy các sự kiện thất bại xác thực; không có ssh_auth_success hoặc ssh_session_opened trong context này.
- failure log evidence is not necessarily one-to-one with authentication attempts.
- PID reuse/parent-child linkage unverified, nên liên kết giữa các tiến trình/phiên chỉ mang tính hỗ trợ và cần Analyst review.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
