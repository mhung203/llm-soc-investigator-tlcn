# Điều tra INC-BLIND-0001

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:51:21.430035+00:00.**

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

Linux-01 ghi nhận nhiều lần SSH xác thực mật khẩu thất bại cho tài khoản kali từ 192.168.186.185 trong phiên sshd-session PID 213644, với các bản ghi từ 18:22:15 đến 18:22:38 UTC. PAM ghi nhận “4 more authentication failures”; sau đó log ghi connection closed ở trạng thái preauth và “5 &gt; 3” max retries exceeded. Các log này xác nhận hoạt động xác thực thất bại lặp lại, nhưng không tự chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

### F001

Linux-01 ghi nhận nhiều lần SSH xác thực mật khẩu thất bại cho tài khoản kali từ 192.168.186.185 trong phiên sshd-session PID 213644, với các bản ghi từ 18:22:15 đến 18:22:38 UTC. PAM ghi nhận “4 more authentication failures”; sau đó log ghi connection closed ở trạng thái preauth và “5 &gt; 3” max retries exceeded. Các log này xác nhận hoạt động xác thực thất bại lặp lại, nhưng không tự chứng minh đăng nhập thành công hoặc tài khoản bị chiếm quyền.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0001-000005 / raw_log: Oct 09 18:22:15 linux-01 sshd-session[213644]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000006 / raw_log: Oct 09 18:22:17 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000008 / raw_log: Oct 09 18:22:23 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000010 / raw_log: Oct 09 18:22:29 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000012 / raw_log: Oct 09 18:22:33 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000003 / raw_log: Oct 09 18:22:38 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000024 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]
- EVT-BLIND-0001-000025 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3

## Severity đề xuất

insufficient_evidence

Bằng chứng hiện có cho thấy các lần xác thực thất bại và kết thúc preauth; chưa xác lập truy cập thành công, compromise hoặc tác động.

## MITRE mapping ứng viên


## Recommendations

- Kiểm tra log xác thực/session kế tiếp để xác minh có đăng nhập thành công; xác nhận với chủ tài khoản việc thử đăng nhập và đánh giá nguồn 192.168.186.185 theo quy trình SOC.

## Giới hạn của báo cáo

- Các lần SSH authentication failure không chứng minh tài khoản bị chiếm quyền.
- PAM max retries exceeded không xác lập thành công hay ý định trái phép.
- Kết luận chỉ áp dụng cho source events có trong context hiện tại.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
