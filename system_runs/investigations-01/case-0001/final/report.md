# Điều tra INC-BLIND-0001

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-21T00:28:17.220731+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T18:22:16.242000+00:00 → 2026-10-09T18:22:40.218000+00:00
Source events: 26

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 14

## Timeline

- 2026-10-09T18:22:16.242000+00:00 — password_check_failure — EVT-BLIND-0001-000001, EVT-BLIND-0001-000013
- 2026-10-09T18:22:16.242000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000005, EVT-BLIND-0001-000014
- 2026-10-09T18:22:18.202000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000006, EVT-BLIND-0001-000015
- 2026-10-09T18:22:22.202000+00:00 — password_check_failure — EVT-BLIND-0001-000007, EVT-BLIND-0001-000016
- 2026-10-09T18:22:24.203000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000008, EVT-BLIND-0001-000017
- 2026-10-09T18:22:28.203000+00:00 — password_check_failure — EVT-BLIND-0001-000009, EVT-BLIND-0001-000018
- 2026-10-09T18:22:30.204000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000010, EVT-BLIND-0001-000019
- 2026-10-09T18:22:34.205000+00:00 — password_check_failure — EVT-BLIND-0001-000011, EVT-BLIND-0001-000020
- 2026-10-09T18:22:34.248000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000012, EVT-BLIND-0001-000021
- 2026-10-09T18:22:38.223000+00:00 — password_check_failure — EVT-BLIND-0001-000002, EVT-BLIND-0001-000022
- 2026-10-09T18:22:40.213000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000003, EVT-BLIND-0001-000023
- 2026-10-09T18:22:40.214000+00:00 — ssh_disconnect — EVT-BLIND-0001-000024
- 2026-10-09T18:22:40.216000+00:00 — ssh_auth_failure_summary — EVT-BLIND-0001-000004, EVT-BLIND-0001-000025
- 2026-10-09T18:22:40.218000+00:00 — ssh_max_retries_exceeded — EVT-BLIND-0001-000026

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0001-0002: SSH Brute Force Investigation
- KB-BLIND-0001-0001: Password Guessing

## Nội dung sau quyết định Analyst

Source events ghi nhận nhiều ssh_auth_failure cho user kali từ 192.168.186.185 và nhiều password_check_failure cho kali (các password-check records không có source IP), kèm PAM summary về các lần thất bại tiếp theo và ssh_max_retries_exceeded. Một số Wazuh alert/archive có raw_log trùng nhau, nên không tính bản ghi trùng là lần thử độc lập. Có một connection closed ở trạng thái [preauth]; context không có ssh_auth_success hoặc ssh_session_opened để kết luận đăng nhập thành công hay compromise.

### F001

Sự kiện EVT-BLIND-0001-000026 có security_event_type là ssh_max_retries_exceeded.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0001-000026 / security_event_type: ssh_max_retries_exceeded

### F002

Sự kiện EVT-BLIND-0001-000003 có security_event_type là ssh_auth_failure.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0001-000003 / security_event_type: ssh_auth_failure

### F003

Source records show repeated ssh_auth_failure for user kali from 192.168.186.185 and multiple password_check_failure records for kali; the password-check records do not include source IP. A PAM summary reports more authentication failures and an archive record reports max retries exceeded. Some alert/archive raw_log pairs are identical and should not be counted as additional independent attempts. Overall pattern is consistent with password guessing.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0001-000003 / raw_log: Oct 09 18:22:38 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000005 / raw_log: Oct 09 18:22:15 linux-01 sshd-session[213644]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000006 / raw_log: Oct 09 18:22:17 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000008 / raw_log: Oct 09 18:22:23 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000010 / raw_log: Oct 09 18:22:29 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000012 / raw_log: Oct 09 18:22:33 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000001 / raw_log: Oct 09 18:22:15 linux-01 unix_chkpwd[213646]: password check failed for user (kali)
- EVT-BLIND-0001-000007 / raw_log: Oct 09 18:22:20 linux-01 unix_chkpwd[213695]: password check failed for user (kali)
- EVT-BLIND-0001-000009 / raw_log: Oct 09 18:22:26 linux-01 unix_chkpwd[213744]: password check failed for user (kali)
- EVT-BLIND-0001-000011 / raw_log: Oct 09 18:22:32 linux-01 unix_chkpwd[213785]: password check failed for user (kali)
- EVT-BLIND-0001-000004 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- EVT-BLIND-0001-000015 / raw_log: Oct 09 18:22:17 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2

### F004

Không thể xác định tài khoản kali đã bị compromise hoặc đã có đăng nhập SSH thành công từ dữ liệu hiện có.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0001-000024 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- Cần bổ sung: Sự kiện ssh_auth_success hoặc ssh_session_opened liên quan đến user kali
- Cần bổ sung: Bằng chứng hậu xác thực cho thấy phiên SSH đã được thiết lập thành công hoặc có hoạt động sau đăng nhập
- Cần bổ sung: Bằng chứng độc lập cho thấy tài khoản kali bị chiếm quyền

## Severity đề xuất

medium

Repeated SSH failures from 192.168.186.185, password-check failures for kali, an aggregate PAM failure report and the max-retries record fit suspicious password-guessing activity. Password-check rows do not contain source IP, and duplicate alert/archive raw_logs are not additional attempts. No successful auth/session evidence is present, so medium describes suspicious authentication activity and does not assert compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Repeated ssh_auth_failure events from 192.168.186.185, password_check_failure records for kali and the PAM/max-retry messages are consistent with password guessing. Password-check rows do not identify a source IP, and this mapping does not imply successful authentication or account compromise.

## Recommendations

- Tìm ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng cửa sổ thời gian và ngữ cảnh kết nối để xác minh có phiên thành công hay không.
- Rà soát tài khoản kali, chính sách giới hạn/khóa đăng nhập và cân nhắc rate limiting hoặc MFA sau khi xác minh hoạt động thử mật khẩu.

## Giới hạn của báo cáo

- Source events ghi nhận thất bại xác thực, PAM failure summary, max-retries và một connection đóng ở [preauth]; không có ssh_auth_success hoặc ssh_session_opened trong context.
- Source IP 192.168.186.185 xuất hiện trên các ssh_auth_failure; password_check_failure records không có source IP và không tự gắn được với IP đó.
- Một số Wazuh alert/archive records có raw_log giống nhau; archive copy không được tính là lần thử độc lập.
- PID reuse/parent-child linkage của sshd-session và unix_chkpwd chưa được xác minh; thời gian gần nhau không tự chứng minh quan hệ nhân quả.
- Kết luận chỉ giới hạn trong source Event ID hiện có; thất bại xác thực không chứng minh account compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
