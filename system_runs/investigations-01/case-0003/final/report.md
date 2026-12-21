# Điều tra INC-BLIND-0003

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T01:30:56.939338+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:53:05.718000+00:00 → 2026-10-09T19:53:19.679000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:53:05.718000+00:00 — password_check_failure — EVT-BLIND-0003-000003, EVT-BLIND-0003-000015
- 2026-10-09T19:53:05.718000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000001, EVT-BLIND-0003-000014
- 2026-10-09T19:53:07.676000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000004, EVT-BLIND-0003-000016
- 2026-10-09T19:53:09.678000+00:00 — password_check_failure — EVT-BLIND-0003-000005, EVT-BLIND-0003-000017
- 2026-10-09T19:53:11.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000006, EVT-BLIND-0003-000018
- 2026-10-09T19:53:13.677000+00:00 — password_check_failure — EVT-BLIND-0003-000007, EVT-BLIND-0003-000019
- 2026-10-09T19:53:15.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000008, EVT-BLIND-0003-000020
- 2026-10-09T19:53:15.721000+00:00 — password_check_failure — EVT-BLIND-0003-000009, EVT-BLIND-0003-000011
- 2026-10-09T19:53:17.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000010, EVT-BLIND-0003-000012
- 2026-10-09T19:53:19.679000+00:00 — password_check_failure — EVT-BLIND-0003-000002, EVT-BLIND-0003-000013

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0003-0001: SSH Brute Force Investigation
- KB-BLIND-0003-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Wazuh ghi nhận 5 SSH authentication failures và 5 password-check failures duy nhất cho user kali trên Linux-01 trong khoảng 19:53:05–19:53:19; alert/archive rows là các bản sao raw_log, không tính thành attempts mới. Source IP 192.168.186.185 xuất hiện trên SSH auth-failure logs, không xuất hiện trên password-check rows. Mẫu này phù hợp password guessing; không có ssh_auth_success hoặc ssh_session_opened để kết luận account compromise.

### F001

Trong alerts ghi nhận 5 ssh_auth_failure và 5 password_check_failure cho user kali trên Linux-01 từ khoảng 19:53:05 đến 19:53:19. Năm SSH auth-failure records ghi source IP 192.168.186.185; password_check_failure records không có src_ip nên không gắn IP đó cho chúng. Mỗi archive row lặp lại raw_log của một alert row; tính mỗi quan sát một lần. Chuỗi thất bại phù hợp với password guessing, nhưng không chứng minh compromise.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0003-000001 / raw_log: Oct 09 19:53:05 linux-01 sshd-session[257739]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0003-000002 / raw_log: Oct 09 19:53:18 linux-01 unix_chkpwd[257857]: password check failed for user (kali)
- EVT-BLIND-0003-000003 / raw_log: Oct 09 19:53:05 linux-01 unix_chkpwd[257749]: password check failed for user (kali)
- EVT-BLIND-0003-000004 / raw_log: Oct 09 19:53:07 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000005 / raw_log: Oct 09 19:53:09 linux-01 unix_chkpwd[257774]: password check failed for user (kali)
- EVT-BLIND-0003-000006 / raw_log: Oct 09 19:53:11 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000007 / raw_log: Oct 09 19:53:12 linux-01 unix_chkpwd[257807]: password check failed for user (kali)
- EVT-BLIND-0003-000008 / raw_log: Oct 09 19:53:14 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000009 / raw_log: Oct 09 19:53:14 linux-01 unix_chkpwd[257824]: password check failed for user (kali)
- EVT-BLIND-0003-000010 / raw_log: Oct 09 19:53:16 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000011 / raw_log: Oct 09 19:53:14 linux-01 unix_chkpwd[257824]: password check failed for user (kali)
- EVT-BLIND-0003-000012 / raw_log: Oct 09 19:53:16 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000013 / raw_log: Oct 09 19:53:18 linux-01 unix_chkpwd[257857]: password check failed for user (kali)
- EVT-BLIND-0003-000014 / raw_log: Oct 09 19:53:05 linux-01 sshd-session[257739]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0003-000015 / raw_log: Oct 09 19:53:05 linux-01 unix_chkpwd[257749]: password check failed for user (kali)
- EVT-BLIND-0003-000016 / raw_log: Oct 09 19:53:07 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000017 / raw_log: Oct 09 19:53:09 linux-01 unix_chkpwd[257774]: password check failed for user (kali)
- EVT-BLIND-0003-000018 / raw_log: Oct 09 19:53:11 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000019 / raw_log: Oct 09 19:53:12 linux-01 unix_chkpwd[257807]: password check failed for user (kali)
- EVT-BLIND-0003-000020 / raw_log: Oct 09 19:53:14 linux-01 sshd-session[257739]: Failed password for kali from 192.168.186.185 port 34700 ssh2
- EVT-BLIND-0003-000002 / src_ip: None
- EVT-BLIND-0003-000003 / src_ip: None
- EVT-BLIND-0003-000005 / src_ip: None
- EVT-BLIND-0003-000007 / src_ip: None
- EVT-BLIND-0003-000009 / src_ip: None
- EVT-BLIND-0003-000011 / src_ip: None
- EVT-BLIND-0003-000013 / src_ip: None
- EVT-BLIND-0003-000015 / src_ip: None
- EVT-BLIND-0003-000017 / src_ip: None
- EVT-BLIND-0003-000019 / src_ip: None

### F002

Trong 20 source rows hiện có chỉ thấy ssh_auth_failure và password_check_failure; không có ssh_auth_success hoặc ssh_session_opened cho user kali. Vì vậy dữ liệu chưa đủ để xác nhận đăng nhập thành công hoặc account compromise.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0003-000001 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000002 / security_event_type: password_check_failure
- EVT-BLIND-0003-000003 / security_event_type: password_check_failure
- EVT-BLIND-0003-000004 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000005 / security_event_type: password_check_failure
- EVT-BLIND-0003-000006 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000007 / security_event_type: password_check_failure
- EVT-BLIND-0003-000008 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000009 / security_event_type: password_check_failure
- EVT-BLIND-0003-000010 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000011 / security_event_type: password_check_failure
- EVT-BLIND-0003-000012 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000013 / security_event_type: password_check_failure
- EVT-BLIND-0003-000014 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000015 / security_event_type: password_check_failure
- EVT-BLIND-0003-000016 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000017 / security_event_type: password_check_failure
- EVT-BLIND-0003-000018 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000019 / security_event_type: password_check_failure
- EVT-BLIND-0003-000020 / security_event_type: ssh_auth_failure
- Cần bổ sung: ssh_auth_success cho user kali trong cùng ngữ cảnh/thời gian.
- Cần bổ sung: ssh_session_opened hoặc bằng chứng hậu xác thực cho user kali.
- Cần bổ sung: Bằng chứng bổ sung liên kết đăng nhập thành công với chuỗi thất bại.

## Severity đề xuất

medium

Năm SSH auth failures từ 192.168.186.185 cùng năm password-check failures cho user kali trong cửa sổ khoảng 14 giây là mẫu xác thực đáng ngờ phù hợp password guessing; các archive copies đã được deduplicate và source IP không gán cho password-check rows. Chọn medium cho hành vi xác thực đáng ngờ, không phải compromise đã xác nhận; chưa có bằng chứng thành công để nâng mức.

## MITRE mapping ứng viên

- T1110.001 (supported): Các SSH failed-password events lặp lại cho cùng user và cùng remote IP phù hợp với hành vi password guessing. Mapping phản ánh hành vi thử đoán mật khẩu; không khẳng định đăng nhập thành công hay compromise. Password-check rows không có source IP nên không gán chúng cho 192.168.186.185.

## Recommendations

- Tìm ssh_auth_success hoặc ssh_session_opened cho user kali quanh cùng cửa sổ thời gian; đối chiếu remote IP/session trước khi kết luận compromise.
- Rà soát chính sách SSH và tài khoản kali; cân nhắc rate limiting, MFA hoặc giới hạn truy cập sau khi Analyst xác minh hoạt động đáng ngờ.

## Giới hạn của báo cáo

- Wazuh alerts và archives có raw_log trùng nhau; không tính archive copies là các lần thử độc lập.
- Source IP 192.168.186.185 có trên SSH auth-failure records; password_check_failure records không có src_ip và không được gán cho IP đó.
- Không có ssh_auth_success hoặc ssh_session_opened trong source events; thất bại xác thực không chứng minh account compromise.
- PID reuse/parent-child linkage giữa sshd-session và unix_chkpwd chưa xác minh; thời điểm gần nhau không tự chứng minh quan hệ nhân quả.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
