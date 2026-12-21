# Điều tra INC-BLIND-0010

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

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

## Đề xuất LLM — cần Analyst xem xét

Có hai finding: một chuỗi 5 sự kiện ssh_auth_failure từ 192.168.186.185 cho user kali trên Linux-01/sshd-session và một chuỗi 5 sự kiện password_check_failure cho user kali trên Linux-01. Dữ liệu hiện chỉ phù hợp với chuỗi thử đăng nhập đáng ngờ, nhưng chưa đủ để kết luận compromise.

### F001

Có 5 sự kiện ssh_auth_failure liên tiếp cho user kali từ cùng nguồn 192.168.186.185 trên host Linux-01, gắn với process sshd-session.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0010-000003 / raw_log: Oct 09 19:56:44 linux-01 sshd-session[259613]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0010-000004 / raw_log: Oct 09 19:56:46 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000006 / raw_log: Oct 09 19:56:49 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000009 / raw_log: Oct 09 19:56:52 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- EVT-BLIND-0010-000010 / raw_log: Oct 09 19:56:55 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2

### F002

Có 5 sự kiện password_check_failure cho user kali trên host Linux-01 trong cùng cửa sổ thời gian, gắn với process unix_chkpwd.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0010-000001 / raw_log: Oct 09 19:56:44 linux-01 unix_chkpwd[259615]: password check failed for user (kali)
- EVT-BLIND-0010-000002 / raw_log: Oct 09 19:56:57 linux-01 unix_chkpwd[259723]: password check failed for user (kali)
- EVT-BLIND-0010-000005 / raw_log: Oct 09 19:56:47 linux-01 unix_chkpwd[259648]: password check failed for user (kali)
- EVT-BLIND-0010-000007 / raw_log: Oct 09 19:56:51 linux-01 unix_chkpwd[259681]: password check failed for user (kali)
- EVT-BLIND-0010-000008 / raw_log: Oct 09 19:56:53 linux-01 unix_chkpwd[259690]: password check failed for user (kali)

## Severity đề xuất

medium

Có chuỗi thất bại xác thực SSH lặp lại trong thời gian ngắn cho cùng user và cùng nguồn, phù hợp với hành vi thử mật khẩu/đoán mật khẩu đáng ngờ. Tuy nhiên, dữ liệu được cung cấp không có bằng chứng về đăng nhập thành công, phiên SSH được mở hay việc chiếm quyền.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure và password_check_failure lặp lại cho cùng user kali, cùng nguồn 192.168.186.185 và cùng host Linux-01 phù hợp với hành vi password guessing/brute force qua SSH.

## Recommendations

- Kiểm tra thêm có hay không sự kiện ssh_auth_success hoặc ssh_session_opened liên quan đến user kali và nguồn 192.168.186.185 trong cùng giai đoạn điều tra.
- Rà soát chính sách truy cập SSH của tài khoản kali, cân nhắc giới hạn tốc độ/thử đăng nhập và các biện pháp xác thực bổ sung sau khi SOC Analyst xác minh.
- Bảo toàn và đối chiếu nguyên bản các alert/archive nguồn, đồng thời xem xét các log liên quan đến cùng sshd-session PID được ghi nhận trong raw_log.

## Giới hạn của báo cáo

- Dữ liệu cung cấp chỉ cho thấy các thất bại xác thực; không có bằng chứng xác thực thành công hoặc phiên SSH mở trong source_events.
- Liên kết PID/parent-child trong evidence_details chưa được xác minh đầy đủ.
- Các kết luận phải giới hạn trong bằng chứng đã trích; chưa thể kết luận compromise hoặc truy cập trái phép.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
