# Điều tra INC-BLIND-0007

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:40:47.868870+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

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

## Nội dung sau quyết định Analyst

Source events ghi nhận nhiều ssh_auth_failure cho user kali từ 192.168.186.185 và nhiều password_check_failure cho kali (các password-check records không có source IP). Wazuh rule mô tả chuỗi SSH thất bại kiểu brute-force, nhưng vẫn là failed authentication; một số alert/archive raw_log trùng nhau và không được tính thành lần thử mới. Context không có ssh_auth_success hoặc ssh_session_opened để kết luận đăng nhập thành công hay compromise.

### F001

Source events show repeated ssh_auth_failure for user kali from 192.168.186.185 and multiple password_check_failure records for kali on Linux-01; password-check records do not provide a source IP. A Wazuh rule describes failed SSH authentication as brute-force activity. Some alert/archive raw_log pairs are identical and are not additional independent attempts. The pattern is consistent with password guessing.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0007-000002 / raw_log: Oct 09 19:55:09 linux-01 sshd-session[258815]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0007-000003 / raw_log: Oct 09 19:55:10 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000005 / raw_log: Oct 09 19:55:13 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000007 / raw_log: Oct 09 19:55:16 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000011 / raw_log: Oct 09 19:55:20 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000001 / raw_log: Oct 09 19:55:09 linux-01 unix_chkpwd[258817]: password check failed for user (kali)
- EVT-BLIND-0007-000004 / raw_log: Oct 09 19:55:10 linux-01 unix_chkpwd[258834]: password check failed for user (kali)
- EVT-BLIND-0007-000006 / raw_log: Oct 09 19:55:14 linux-01 unix_chkpwd[258867]: password check failed for user (kali)
- EVT-BLIND-0007-000008 / raw_log: Oct 09 19:55:18 linux-01 unix_chkpwd[258892]: password check failed for user (kali)
- EVT-BLIND-0007-000009 / raw_log: Oct 09 19:55:22 linux-01 unix_chkpwd[258925]: password check failed for user (kali)
- EVT-BLIND-0007-000011 / rule_description: sshd: brute force trying to get access to the system. Authentication failed.
- EVT-BLIND-0007-000017 / raw_log: Oct 09 19:55:13 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2

### F002

Context only records authentication failures and related failed-password checks; no ssh_auth_success or ssh_session_opened is present for user kali, so the current evidence is insufficient to conclude account compromise.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0007-000002 / security_event_type: ssh_auth_failure
- EVT-BLIND-0007-000011 / security_event_type: ssh_auth_failure
- EVT-BLIND-0007-000011 / rule_description: sshd: brute force trying to get access to the system. Authentication failed.
- EVT-BLIND-0007-000001 / security_event_type: password_check_failure
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali trong cùng ngữ cảnh.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc bằng chứng hậu xác thực cho user kali.
- Cần bổ sung: Bằng chứng bổ sung liên kết một lần đăng nhập thành công với chuỗi thất bại, nếu có.

## Severity đề xuất

medium

Repeated SSH failures from 192.168.186.185, password-check failures for kali and a Wazuh rule describing failed brute-force activity support medium for suspicious authentication behavior. Password-check rows do not contain source IP; some archive records duplicate alerts. No successful auth/session evidence is present, so this does not assert account compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Repeated ssh_auth_failure events from 192.168.186.185, password_check_failure records for kali and the Wazuh rule describing failed brute-force behavior are consistent with password guessing. Password-check records do not identify a source IP; the mapping does not prove successful authentication or account compromise.

## Recommendations

- Tìm ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng cửa sổ thời gian/ngữ cảnh kết nối trước khi kết luận compromise.
- Rà soát tài khoản kali và chính sách SSH; sau khi xác minh hoạt động thử mật khẩu, cân nhắc rate limiting, MFA hoặc hạn chế truy cập phù hợp.

## Giới hạn của báo cáo

- Chỉ có bằng chứng thất bại xác thực và rule mô tả brute-force attempts; không có ssh_auth_success hoặc ssh_session_opened trong context.
- Source IP 192.168.186.185 được ghi trên SSH failure events; password_check_failure records không có source IP và không tự gắn được với IP đó.
- Một số Wazuh alert/archive raw_log giống nhau; archive copies không được tính là các lần thử độc lập.
- PID reuse/parent-child linkage của sshd-session và unix_chkpwd chưa được xác minh; thời điểm gần nhau không tự chứng minh quan hệ nhân quả.
- Kết luận chỉ giới hạn trong source Event ID hiện có; thất bại xác thực không chứng minh account compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
