# Điều tra INC-BLIND-0008

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:03:43.928976+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:55:41.763000+00:00 → 2026-10-09T19:55:55.725000+00:00
Source events: 22

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 11

## Timeline

- 2026-10-09T19:55:41.763000+00:00 — password_check_failure — EVT-BLIND-0008-000001, EVT-BLIND-0008-000016
- 2026-10-09T19:55:41.763000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000004, EVT-BLIND-0008-000017
- 2026-10-09T19:55:43.722000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000005, EVT-BLIND-0008-000018
- 2026-10-09T19:55:43.724000+00:00 — password_check_failure — EVT-BLIND-0008-000006, EVT-BLIND-0008-000019
- 2026-10-09T19:55:45.722000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000007, EVT-BLIND-0008-000020
- 2026-10-09T19:55:45.723000+00:00 — password_check_failure — EVT-BLIND-0008-000008, EVT-BLIND-0008-000021
- 2026-10-09T19:55:47.723000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000009, EVT-BLIND-0008-000022
- 2026-10-09T19:55:49.724000+00:00 — password_check_failure — EVT-BLIND-0008-000010, EVT-BLIND-0008-000012
- 2026-10-09T19:55:51.723000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000011, EVT-BLIND-0008-000013
- 2026-10-09T19:55:53.724000+00:00 — password_check_failure — EVT-BLIND-0008-000002, EVT-BLIND-0008-000014
- 2026-10-09T19:55:55.725000+00:00 — ssh_auth_failure — EVT-BLIND-0008-000003, EVT-BLIND-0008-000015

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0008-0001: SSH Brute Force Investigation
- KB-BLIND-0008-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Source_events ghi nhận nhiều ssh_auth_failure cho user kali từ 192.168.186.185 và nhiều password_check_failure cho user kali trên Linux-01; các password_check_failure không cung cấp source IP. Một số Wazuh alert và archive có raw_log trùng nhau, nên không tính bản ghi trùng như các lần độc lập. Mẫu thất bại xác thực phù hợp với password guessing; không có ssh_auth_success hoặc ssh_session_opened để kết luận đăng nhập thành công hay account compromise.

### F001

Sự kiện EVT-BLIND-0008-000004 có security_event_type là ssh_auth_failure.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0008-000004 / security_event_type: ssh_auth_failure

### F002

Có chuỗi nhiều sự kiện ssh_auth_failure và password_check_failure liên quan đến user kali trong khoảng thời gian incident; mô hình phù hợp với thử đoán mật khẩu lặp lại nhưng chưa đủ để kết luận compromise. Một số Wazuh alert/archive có raw_log giống nhau, nên các bản ghi trùng không được xem là những lần thất bại độc lập.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0008-000004 / raw_log: Oct 09 19:55:41 linux-01 sshd-session[259080]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0008-000005 / raw_log: Oct 09 19:55:43 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- EVT-BLIND-0008-000006 / raw_log: Oct 09 19:55:43 linux-01 unix_chkpwd[259099]: password check failed for user (kali)
- EVT-BLIND-0008-000007 / raw_log: Oct 09 19:55:45 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- EVT-BLIND-0008-000008 / raw_log: Oct 09 19:55:45 linux-01 unix_chkpwd[259116]: password check failed for user (kali)
- EVT-BLIND-0008-000011 / raw_log: Oct 09 19:55:50 linux-01 sshd-session[259080]: Failed password for kali from 192.168.186.185 port 35996 ssh2
- EVT-BLIND-0008-000001 / raw_log: Oct 09 19:55:41 linux-01 unix_chkpwd[259082]: password check failed for user (kali)
- EVT-BLIND-0008-000016 / raw_log: Oct 09 19:55:41 linux-01 unix_chkpwd[259082]: password check failed for user (kali)
- EVT-BLIND-0008-000017 / raw_log: Oct 09 19:55:41 linux-01 sshd-session[259080]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali

## Severity đề xuất

medium

Nhiều ssh_auth_failure từ 192.168.186.185 cùng các password_check_failure cho user kali phù hợp mức medium cho hoạt động xác thực đáng ngờ. Các password_check_failure không ghi source IP và các cặp alert/archive trùng raw_log không phải thêm lần độc lập; không có success/session evidence để kết luận compromise hoặc nâng mức.

## MITRE mapping ứng viên

- T1110.001 (supported): Các ssh_auth_failure lặp lại từ 192.168.186.185 cùng password_check_failure cho user kali phù hợp với hành vi password guessing. Password-check records không cung cấp source IP và thất bại xác thực không chứng minh đã có credential hợp lệ hoặc đăng nhập thành công.

## Recommendations

- Rà soát tài khoản kali, chính sách truy cập SSH và nguồn IP liên quan; đối chiếu với chuỗi thất bại xác thực đã ghi nhận.
- Tìm kiếm riêng các sự kiện ssh_auth_success hoặc ssh_session_opened trong cùng khoảng thời gian để xác nhận hay loại trừ đăng nhập thành công.
- Sau khi Analyst xác minh, cân nhắc rate limiting, MFA hoặc các biện pháp hạn chế truy cập SSH phù hợp.

## Giới hạn của báo cáo

- Source events chỉ ghi nhận các thất bại xác thực; không có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công hay compromise.
- Source IP 192.168.186.185 được ghi trên các ssh_auth_failure; password_check_failure không có source IP và không tự liên kết được với IP đó.
- Một số Wazuh alert/archive có raw_log giống nhau; các bản ghi trùng không được xem là những lần xác thực độc lập.
- PID reuse hoặc quan hệ parent-child giữa sshd-session và unix_chkpwd chưa được xác minh; gần nhau về thời gian không tự chứng minh quan hệ nhân quả.
- Kết luận chỉ giới hạn trong source Event ID được trích dẫn.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
