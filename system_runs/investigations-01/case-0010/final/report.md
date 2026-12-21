# Điều tra INC-BLIND-0010

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:36:21.703634+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:56:45.739000+00:00 → 2026-10-09T19:56:57.741000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:56:45.739000+00:00 — password_check_failure — EVT-BLIND-0010-000001, EVT-BLIND-0010-000014
- 2026-10-09T19:56:45.741000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000003, EVT-BLIND-0010-000015
- 2026-10-09T19:56:47.737000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000004, EVT-BLIND-0010-000016
- 2026-10-09T19:56:49.739000+00:00 — password_check_failure — EVT-BLIND-0010-000005, EVT-BLIND-0010-000017
- 2026-10-09T19:56:51.740000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000006, EVT-BLIND-0010-000018
- 2026-10-09T19:56:51.741000+00:00 — password_check_failure — EVT-BLIND-0010-000007, EVT-BLIND-0010-000019
- 2026-10-09T19:56:53.741000+00:00 — password_check_failure — EVT-BLIND-0010-000008, EVT-BLIND-0010-000020
- 2026-10-09T19:56:53.741000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000009, EVT-BLIND-0010-000011
- 2026-10-09T19:56:57.741000+00:00 — password_check_failure — EVT-BLIND-0010-000002, EVT-BLIND-0010-000013
- 2026-10-09T19:56:57.741000+00:00 — ssh_auth_failure — EVT-BLIND-0010-000010, EVT-BLIND-0010-000012

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0010-0001: SSH Brute Force Investigation
- KB-BLIND-0010-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Source logs ghi nhận 5 ssh_auth_failure cho user kali từ 192.168.186.185 trên Linux-01/sshd-session, cùng 5 password_check_failure cho user kali trên Linux-01. Các password-check records không trực tiếp mang client source IP; việc liên hệ chúng dựa trên user/host/thời gian. Tập sự kiện cho thấy chuỗi thử xác thực đáng ngờ nhưng không ghi nhận đăng nhập thành công hoặc phiên SSH mở, nên chưa đủ căn cứ kết luận compromise.

### F001

Có 5 sự kiện ssh_auth_failure liên tiếp cho user kali từ cùng nguồn 192.168.186.185 trên host Linux-01, gắn với process sshd-session.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0010-000003 / raw_log: Oct 09 19:56:44 linux-01 sshd-session[259613]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0010-000004 / raw_log: Oct 09 19:56:46 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000006 / raw_log: Oct 09 19:56:49 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000009 / raw_log: Oct 09 19:56:52 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000010 / raw_log: Oct 09 19:56:55 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2

### F002

Có 5 sự kiện password_check_failure cho user kali trên host Linux-01 trong cùng cửa sổ thời gian, gắn với process unix_chkpwd.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0010-000001 / raw_log: Oct 09 19:56:44 linux-01 unix_chkpwd[259615]: password check failed for user (kali)
- EVT-BLIND-0010-000002 / raw_log: Oct 09 19:56:57 linux-01 unix_chkpwd[259723]: password check failed for user (kali)
- EVT-BLIND-0010-000005 / raw_log: Oct 09 19:56:47 linux-01 unix_chkpwd[259648]: password check failed for user (kali)
- EVT-BLIND-0010-000007 / raw_log: Oct 09 19:56:51 linux-01 unix_chkpwd[259681]: password check failed for user (kali)
- EVT-BLIND-0010-000008 / raw_log: Oct 09 19:56:53 linux-01 unix_chkpwd[259690]: password check failed for user (kali)

## Severity đề xuất

medium

Năm ssh_auth_failure records cho user kali từ 192.168.186.185 trong khoảng ngắn là chuỗi thử xác thực đáng ngờ, đáp ứng mức medium theo rubric. Năm password_check_failure records cũng thuộc user kali/Linux-01 nhưng không trực tiếp mang client source IP. Không có ssh_auth_success hoặc ssh_session_opened trong source_events; vì vậy chưa có căn cứ nâng lên high hay kết luận compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Năm ssh_auth_failure records cho cùng user kali từ 192.168.186.185 trong cùng sshd-session hỗ trợ hành vi thử mật khẩu lặp lại phù hợp với T1110.001. Các password_check_failure records xác nhận kiểm tra mật khẩu thất bại cho cùng user/host, nhưng không trực tiếp xác định client source IP hoặc quan hệ parent/child với sshd-session. Mapping mô tả hành vi thử mật khẩu, không khẳng định đăng nhập thành công hay account compromise.

## Recommendations

- Kiểm tra thêm có hay không sự kiện ssh_auth_success hoặc ssh_session_opened liên quan đến user kali và nguồn 192.168.186.185 trong cùng giai đoạn điều tra.
- Rà soát chính sách truy cập SSH của tài khoản kali, cân nhắc giới hạn tốc độ/thử đăng nhập và các biện pháp xác thực bổ sung sau khi SOC Analyst xác minh.
- Bảo toàn và đối chiếu nguyên bản các alert/archive nguồn, đồng thời xem xét các log liên quan đến cùng sshd-session PID được ghi nhận trong raw_log.

## Giới hạn của báo cáo

- Source events chỉ ghi nhận ssh_auth_failure và password_check_failure; không có ssh_auth_success hoặc ssh_session_opened trong case để xác nhận đăng nhập thành công.
- SSH failure records nêu cùng source IP và sshd-session PID; password-check records không mang client source IP, và liên kết parent/child giữa các process chưa được xác minh độc lập.
- Bằng chứng hỗ trợ chuỗi thử xác thực đáng ngờ nhưng chưa chứng minh account compromise hoặc truy cập trái phép.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
