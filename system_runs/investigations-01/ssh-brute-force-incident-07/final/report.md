# Điều tra INC-BF-1c5b168c1fb5aa32

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:38:00.886554+00:00.**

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

Các finding cho thấy một chuỗi xác thực SSH thất bại lặp lại cho user kali trên Linux-01, gồm cả ssh_auth_failure từ 192.168.186.185 và password_check_failure xen kẽ trong cùng cửa sổ thời gian; mẫu này phù hợp với password guessing. Tuy nhiên, trong dữ liệu hiện có chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened để kết luận tài khoản đã bị compromise.

### F001

Dữ liệu ghi nhận chuỗi sự kiện xác thực thất bại lặp lại cho user kali trên Linux-01, gồm cả ssh_auth_failure từ 192.168.186.185 và password_check_failure xen kẽ trong cùng cửa sổ thời gian, phù hợp với hành vi thử mật khẩu lặp lại.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-008:alerts.json:1 / raw_log: Oct 09 19:55:41 linux-01 unix_chkpwd[259082]: password check failed for user (kali)
- BF-008:alerts.json:2 / raw_log: Oct 09 19:55:41 linux-01 sshd-session[259080]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-008:alerts.json:3 / raw_log: Oct 09 19:55:43 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- BF-008:alerts.json:4 / raw_log: Oct 09 19:55:43 linux-01 unix_chkpwd[259099]: password check failed for user (kali)
- BF-008:alerts.json:5 / raw_log: Oct 09 19:55:45 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- BF-008:alerts.json:6 / raw_log: Oct 09 19:55:45 linux-01 unix_chkpwd[259116]: password check failed for user (kali)
- BF-008:alerts.json:7 / raw_log: Oct 09 19:55:47 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- BF-008:alerts.json:8 / raw_log: Oct 09 19:55:48 linux-01 unix_chkpwd[259149]: password check failed for user (kali)
- BF-008:alerts.json:9 / raw_log: Oct 09 19:55:50 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- BF-008:alerts.json:10 / raw_log: Oct 09 19:55:52 linux-01 unix_chkpwd[259182]: password check failed for user (kali)
- BF-008:alerts.json:11 / raw_log: Oct 09 19:55:54 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2

### F002

Chưa thể kết luận tài khoản kali đã bị compromise từ chuỗi thất bại này vì bộ dữ liệu hiện có không cung cấp bằng chứng ssh_auth_success hoặc ssh_session_opened tương ứng.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-008:alerts.json:2 / raw_log: Oct 09 19:55:41 linux-01 sshd-session[259080]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-008:alerts.json:11 / raw_log: Oct 09 19:55:54 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- Cần bổ sung: Bằng chứng ssh_auth_success cho cùng user kali trên cùng host/sshd-session pid 259080 trong cùng cửa sổ thời gian.
- Cần bổ sung: Bằng chứng ssh_session_opened hoặc dấu vết tạo phiên SSH sau khi xác thực thành công.
- Cần bổ sung: Bằng chứng bổ sung cho thấy các lần thất bại này dẫn đến truy cập trái phép, nếu có.

## Severity đề xuất

medium

Chuỗi nhiều lần xác thực thất bại lặp lại trong thời gian ngắn, với ssh_auth_failure và password_check_failure cho cùng user/host/bối cảnh, phù hợp với password guessing và đáp ứng mức medium theo rubric. Chưa có bằng chứng ssh_auth_success hoặc session mở, nên chưa thể nâng lên high hoặc critical.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi ssh_auth_failure và password_check_failure lặp lại cho cùng user kali trên Linux-01 từ 192.168.186.185 trong một cửa sổ thời gian ngắn phù hợp với password guessing qua SSH.

## Recommendations

- Rà soát bổ sung các log SSH để tìm ssh_auth_success hoặc ssh_session_opened cho user kali trên Linux-01 trong cùng khung thời gian; dùng kết quả đó để xác minh hay loại trừ compromise.
- Kiểm tra chính sách truy cập SSH của tài khoản kali và cân nhắc rate limiting hoặc MFA sau khi SOC Analyst review, vì mẫu thất bại lặp lại phù hợp với password guessing.
- Đối chiếu lại nguồn log gốc và các bản ghi PAM/SSHD liên quan để xác nhận các lần thất bại là các lần thử độc lập, không chỉ là nhiều bản ghi cho cùng một lần thử.

## Giới hạn của báo cáo

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.
- The provided source events do not include ssh_auth_success or ssh_session_opened evidence.
- This result is a proposal for SOC Analyst review and does not confirm account compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
