# Điều tra INC-BLIND-0007

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T19:55:09.711000+00:00 → 2026-10-09T19:55:23.714000+00:00
Source events: 19

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:55:09.711000+00:00 — password_check_failure — EVT-BLIND-0007-000001, EVT-BLIND-0007-000013
- 2026-10-09T19:55:09.713000+00:00 — ssh_auth_failure — EVT-BLIND-0007-000002, EVT-BLIND-0007-000014
- 2026-10-09T19:55:11.709000+00:00 — ssh_auth_failure — EVT-BLIND-0007-000003, EVT-BLIND-0007-000015
- 2026-10-09T19:55:11.711000+00:00 — password_check_failure — EVT-BLIND-0007-000004, EVT-BLIND-0007-000016
- 2026-10-09T19:55:13.710000+00:00 — ssh_auth_failure — EVT-BLIND-0007-000005, EVT-BLIND-0007-000017
- 2026-10-09T19:55:15.711000+00:00 — password_check_failure — EVT-BLIND-0007-000006, EVT-BLIND-0007-000018
- 2026-10-09T19:55:17.712000+00:00 — ssh_auth_failure — EVT-BLIND-0007-000007, EVT-BLIND-0007-000019
- 2026-10-09T19:55:19.713000+00:00 — password_check_failure — EVT-BLIND-0007-000008, EVT-BLIND-0007-000010
- 2026-10-09T19:55:21.714000+00:00 — ssh_auth_failure — EVT-BLIND-0007-000011
- 2026-10-09T19:55:23.714000+00:00 — password_check_failure — EVT-BLIND-0007-000009, EVT-BLIND-0007-000012

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0007-0001: SSH Brute Force Investigation
- KB-BLIND-0007-0002: General Incident Triage

## Đề xuất LLM — cần Analyst xem xét

Các finding cho thấy có chuỗi nhiều lần thất bại xác thực SSH và kiểm tra mật khẩu đối với user kali trên Linux-01, với các sự kiện ssh_auth_failure xuất phát từ 192.168.186.185. Tuy nhiên, dữ liệu hiện có chưa đủ để kết luận tài khoản đã bị compromise hay đã có đăng nhập thành công.

### F001

Dữ liệu cung cấp cho thấy nhiều lần thất bại xác thực SSH và kiểm tra mật khẩu cho user kali trên Linux-01; các sự kiện ssh_auth_failure ghi nhận nguồn 192.168.186.185.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0007-000002 / security_event_type: ssh_auth_failure
- EVT-BLIND-0007-000002 / src_ip: 192.168.186.185
- EVT-BLIND-0007-000002 / user: kali
- EVT-BLIND-0007-000002 / raw_log: Oct 09 19:55:09 linux-01 sshd-session[258815]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0007-000003 / security_event_type: ssh_auth_failure
- EVT-BLIND-0007-000003 / src_ip: 192.168.186.185
- EVT-BLIND-0007-000003 / user: kali
- EVT-BLIND-0007-000003 / raw_log: Oct 09 19:55:10 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000011 / security_event_type: ssh_auth_failure
- EVT-BLIND-0007-000011 / src_ip: 192.168.186.185
- EVT-BLIND-0007-000011 / user: kali
- EVT-BLIND-0007-000011 / raw_log: Oct 09 19:55:20 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000001 / security_event_type: password_check_failure
- EVT-BLIND-0007-000001 / user: kali
- EVT-BLIND-0007-000001 / raw_log: Oct 09 19:55:09 linux-01 unix_chkpwd[258817]: password check failed for user (kali)
- EVT-BLIND-0007-000004 / security_event_type: password_check_failure
- EVT-BLIND-0007-000004 / user: kali
- EVT-BLIND-0007-000004 / raw_log: Oct 09 19:55:10 linux-01 unix_chkpwd[258834]: password check failed for user (kali)
- EVT-BLIND-0007-000006 / security_event_type: password_check_failure
- EVT-BLIND-0007-000006 / user: kali
- EVT-BLIND-0007-000006 / raw_log: Oct 09 19:55:14 linux-01 unix_chkpwd[258867]: password check failed for user (kali)
- EVT-BLIND-0007-000008 / security_event_type: password_check_failure
- EVT-BLIND-0007-000008 / user: kali
- EVT-BLIND-0007-000008 / raw_log: Oct 09 19:55:18 linux-01 unix_chkpwd[258892]: password check failed for user (kali)
- EVT-BLIND-0007-000009 / security_event_type: password_check_failure
- EVT-BLIND-0007-000009 / user: kali
- EVT-BLIND-0007-000009 / raw_log: Oct 09 19:55:22 linux-01 unix_chkpwd[258925]: password check failed for user (kali)

### F002

Chưa thể xác định tài khoản kali đã bị compromise; các nguồn hiện có chỉ ghi nhận thất bại xác thực và chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened cho tài khoản này.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0007-000002 / security_event_type: ssh_auth_failure
- EVT-BLIND-0007-000011 / security_event_type: ssh_auth_failure
- EVT-BLIND-0007-000001 / security_event_type: password_check_failure
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali trong cùng incident.
- Cần bổ sung: Sự kiện ssh_session_opened cho user kali trong cùng incident.
- Cần bổ sung: Bằng chứng bổ sung để liên kết một lần đăng nhập thành công với chuỗi thất bại, nếu có.

## Severity đề xuất

medium

Có chuỗi xác thực SSH thất bại lặp lại trong một khoảng thời gian ngắn, bao gồm cả ssh_auth_failure và password_check_failure, phù hợp với hành vi password guessing/brute force. Tuy nhiên, dữ liệu chưa chứng minh được đăng nhập thành công hay compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure lặp lại từ cùng nguồn 192.168.186.185 cho user kali, cùng với nhiều password_check_failure và rule_description nêu brute force, phù hợp với password guessing qua SSH. Dữ liệu chưa chứng minh đăng nhập thành công.

## Recommendations

- Xác minh trạng thái tài khoản kali và rà soát chính sách truy cập SSH trên Linux-01; tìm riêng bằng chứng ssh_auth_success hoặc ssh_session_opened trước khi kết luận compromise.
- Cân nhắc áp dụng rate limiting, MFA hoặc các biện pháp hạn chế truy cập sau khi SOC Analyst xác nhận mức độ rủi ro.

## Giới hạn của báo cáo

- Chỉ có bằng chứng thất bại xác thực; không có nguồn xác nhận đăng nhập thành công trong dữ liệu hiện tại.
- PID reuse/parent-child linkage của sshd-session và unix_chkpwd chưa được xác minh đầy đủ.
- Temporal proximity và content match không tự chứng minh quan hệ nhân quả hoặc compromise.
- Kết luận cần được SOC Analyst review cuối cùng dựa trên bằng chứng bổ sung nếu có.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
