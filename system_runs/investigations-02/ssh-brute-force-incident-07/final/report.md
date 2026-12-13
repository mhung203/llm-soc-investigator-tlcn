# Điều tra INC-BF-1c5b168c1fb5aa32

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T08:46:23.196786+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:55:41.763000+00:00 → 2026-10-09T19:55:55.725000+00:00
Source events: 22

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 11

## Timeline

- 2026-10-09T19:55:41.763000+00:00 — password_check_failure — BF-008:alerts.json:1, BF-008:archives.json:2
- 2026-10-09T19:55:41.763000+00:00 — ssh_auth_failure — BF-008:alerts.json:2, BF-008:archives.json:4
- 2026-10-09T19:55:43.722000+00:00 — ssh_auth_failure — BF-008:alerts.json:3, BF-008:archives.json:5
- 2026-10-09T19:55:43.724000+00:00 — password_check_failure — BF-008:alerts.json:4, BF-008:archives.json:6
- 2026-10-09T19:55:45.722000+00:00 — ssh_auth_failure — BF-008:alerts.json:5, BF-008:archives.json:7
- 2026-10-09T19:55:45.723000+00:00 — password_check_failure — BF-008:alerts.json:6, BF-008:archives.json:8
- 2026-10-09T19:55:47.723000+00:00 — ssh_auth_failure — BF-008:alerts.json:7, BF-008:archives.json:9
- 2026-10-09T19:55:49.724000+00:00 — password_check_failure — BF-008:alerts.json:8, BF-008:archives.json:10
- 2026-10-09T19:55:51.723000+00:00 — ssh_auth_failure — BF-008:alerts.json:9, BF-008:archives.json:11
- 2026-10-09T19:55:53.724000+00:00 — password_check_failure — BF-008:alerts.json:10, BF-008:archives.json:12
- 2026-10-09T19:55:55.725000+00:00 — ssh_auth_failure — BF-008:alerts.json:11, BF-008:archives.json:13

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

Các finding cho thấy có nhiều lần thất bại xác thực SSH và kiểm tra mật khẩu liên quan tới cùng tài khoản trong cửa sổ sự kiện này. Tuy nhiên, dữ liệu hiện có chưa xác nhận được đăng nhập thành công hay account compromise.

### F001

Có nhiều sự kiện ssh_auth_failure liên quan tới user kali, từ src_ip 192.168.186.185 vào agent_ip 192.168.186.186, với sshd pid 259080.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-008:alerts.json:2 / raw_log: Oct 09 19:55:41 linux-01 sshd-session[259080]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-008:alerts.json:2 / agent_ip: 192.168.186.186
- BF-008:alerts.json:5 / raw_log: Oct 09 19:55:45 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- BF-008:alerts.json:5 / agent_ip: 192.168.186.186
- BF-008:alerts.json:11 / raw_log: Oct 09 19:55:54 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- BF-008:alerts.json:11 / agent_ip: 192.168.186.186

### F002

Có nhiều sự kiện password_check_failure liên quan tới user kali trên cùng agent_ip 192.168.186.186 trong cửa sổ sự kiện này.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-008:alerts.json:1 / raw_log: Oct 09 19:55:41 linux-01 unix_chkpwd[259082]: password check failed for user (kali)
- BF-008:alerts.json:1 / agent_ip: 192.168.186.186
- BF-008:alerts.json:4 / raw_log: Oct 09 19:55:43 linux-01 unix_chkpwd[259099]: password check failed for user (kali)
- BF-008:alerts.json:4 / agent_ip: 192.168.186.186
- BF-008:alerts.json:10 / raw_log: Oct 09 19:55:52 linux-01 unix_chkpwd[259182]: password check failed for user (kali)
- BF-008:alerts.json:10 / agent_ip: 192.168.186.186

### F003

Không thể xác định từ dữ liệu hiện có rằng các thất bại xác thực này đã dẫn tới đăng nhập thành công hoặc account compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-008:alerts.json:2 / raw_log: Oct 09 19:55:41 linux-01 sshd-session[259080]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-008:alerts.json:1 / raw_log: Oct 09 19:55:41 linux-01 unix_chkpwd[259082]: password check failed for user (kali)
- Cần bổ sung: Successful SSH authentication records for user kali on the same target.
- Cần bổ sung: SSH session establishment or ssh_session_opened evidence linked to the same account and host.
- Cần bổ sung: Post-login account activity or other independent confirmation of unauthorized access.

## Severity đề xuất

medium

Có bằng chứng về nhiều lần thất bại xác thực SSH và kiểm tra mật khẩu lặp lại trong khoảng thời gian ngắn, phù hợp với hành vi password guessing/brute force. Tuy nhiên, chưa có bằng chứng xác nhận đăng nhập thành công, phiên được mở hay account compromise, nên chưa đủ điều kiện để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure và password_check_failure lặp lại, cùng user kali và cùng nguồn 192.168.186.185, phù hợp với password guessing qua SSH.

## Recommendations

- Kiểm tra bổ sung log SSH để tìm bằng chứng đăng nhập thành công, phiên được mở hoặc hoạt động sau đăng nhập của tài khoản kali.
- Rà soát chính sách giới hạn số lần thử, khóa tài khoản và biện pháp giảm thiểu cho truy cập SSH sau khi SOC Analyst review.
- Xác minh lại phạm vi ảnh hưởng của tài khoản kali và xem xét yêu cầu bổ sung evidence nếu cần để kết luận về compromise.

## Giới hạn của báo cáo

- Nguồn log được coi là dữ liệu chưa được xác minh độc lập; failure log không nhất thiết tương ứng một-một với từng lần thử xác thực.
- Các liên kết PAM và suy diễn gần thời gian chỉ cho thấy tương quan thời gian, không chứng minh đồng nhất nhân quả.
- Dữ liệu hiện có không chứa bằng chứng xác thực thành công hoặc session opened để xác nhận account compromise.
- PID reuse/parent-child linkage của tiến trình SSHD chưa được xác minh đầy đủ.
- Kết quả là đề xuất điều tra cho SOC Analyst review; severity phản ánh chuỗi thất bại xác thực, không phải xác nhận xâm nhập thành công.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
