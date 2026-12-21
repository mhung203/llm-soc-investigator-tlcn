# Điều tra INC-BLIND-0007

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T22:22:55.332060+00:00.**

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

Trong khoảng 2026-10-09 19:55:09–19:55:20 UTC, Linux-01 ghi nhận 5 lần xác thực SSH bằng mật khẩu thất bại cho tài khoản kali từ 192.168.186.185. Chứng cứ xác nhận các lần đăng nhập thất bại lặp lại; chưa đủ để kết luận tài khoản bị chiếm quyền.

### F001

Linux-01 ghi nhận 5 lần xác thực SSH bằng mật khẩu thất bại cho tài khoản kali từ 192.168.186.185 trong khoảng 2026-10-09 19:55:09–19:55:20 UTC. Đây là các lần đăng nhập thất bại lặp lại; các sự kiện này không xác nhận xác thực thành công hoặc chiếm quyền tài khoản.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0007-000002 / raw_log: Oct 09 19:55:09 linux-01 sshd-session[258815]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0007-000003 / raw_log: Oct 09 19:55:10 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000005 / raw_log: Oct 09 19:55:13 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000007 / raw_log: Oct 09 19:55:16 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2
- EVT-BLIND-0007-000011 / raw_log: Oct 09 19:55:20 linux-01 sshd-session[258815]: Failed password for kali from 192.168.186.185 port 36222 ssh2

## Severity đề xuất

insufficient_evidence

Các sự kiện xác nhận đăng nhập SSH thất bại lặp lại, nhưng chưa xác lập truy cập thành công, chiếm quyền tài khoản hoặc tác động.

## MITRE mapping ứng viên


## Recommendations

- Đối chiếu log sshd và nguồn xác thực liên quan ngay sau cửa sổ sự kiện để xác minh có đăng nhập thành công hoặc session được mở cho tài khoản kali; hỏi chủ tài khoản về hoạt động dự kiến.

## Giới hạn của báo cáo

- Thất bại đăng nhập SSH không chứng minh tài khoản bị chiếm quyền.
- Context chỉ bao phủ các source event trong khoảng sự kiện đã nêu; không loại trừ hoạt động ở nguồn log hoặc thời gian khác.
- Quan hệ thời gian giữa các sự kiện không tự chứng minh quan hệ nhân quả.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
