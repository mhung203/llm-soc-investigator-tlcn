# Điều tra INC-BLIND-0001

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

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

## Đề xuất LLM — cần Analyst xem xét

Các findings cho thấy một chuỗi nhiều lần thất bại xác thực SSH nhắm vào user kali từ 192.168.186.185 trên Linux-01, kèm thông báo vượt quá số lần thử tối đa. Tuy nhiên, chưa có bằng chứng xác thực thành công nên chưa thể kết luận compromise.

### F001

Các sự kiện nguồn cho thấy nhiều lần thất bại xác thực SSH liên quan đến user kali trên Linux-01, với nguồn 192.168.186.185 và cùng tiến trình sshd-session trong bối cảnh này.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000005 / raw_log: Oct 09 18:22:15 linux-01 sshd-session[213644]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000006 / raw_log: Oct 09 18:22:17 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000010 / raw_log: Oct 09 18:22:29 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000012 / raw_log: Oct 09 18:22:33 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- EVT-BLIND-0001-000004 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F002

Chưa thể xác định tài khoản kali đã bị compromise hoặc có đăng nhập SSH thành công; dữ liệu hiện chỉ cho thấy thất bại xác thực, một lần disconnect [preauth] và vượt quá số lần thử tối đa.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0001-000024 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]
- EVT-BLIND-0001-000004 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- Cần bổ sung: Cần sự kiện ssh_auth_success hoặc ssh_session_opened tương ứng cho user kali trong cùng bối cảnh SSH để xác nhận đăng nhập thành công.
- Cần bổ sung: Cần bằng chứng bổ sung cho thấy phiên SSH đã hoàn tất hoặc truy cập trái phép đã xảy ra nếu muốn kết luận compromise.

## Severity đề xuất

medium

Có chuỗi nhiều lần ssh_auth_failure/password_check_failure đối với user kali từ 192.168.186.185, kèm ssh_auth_failure_summary và ssh_max_retries_exceeded; điều này phù hợp mức medium theo rubric vì là hoạt động xác thực đáng ngờ nhưng chưa có bằng chứng ssh_auth_success hay session opened để xác nhận compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện thể hiện nhiều lần thất bại xác thực SSH và thông báo vượt quá số lần thử tối đa, phù hợp với hành vi password guessing chống lại dịch vụ SSH; chưa có bằng chứng thành công nên chỉ hỗ trợ kỹ thuật này ở mức quan sát tấn công thử mật khẩu.

## Recommendations

- Xác minh riêng có hay không sự kiện ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng khoảng thời gian và cùng bối cảnh SSH.
- Đánh giá lại chính sách truy cập SSH, giới hạn số lần thử và các biện pháp giảm thiểu brute force sau khi Analyst review.

## Giới hạn của báo cáo

- Dữ liệu hiện tại chỉ hỗ trợ kết luận về thất bại xác thực và giới hạn thử lại; không có bằng chứng xác thực thành công.
- PID và liên kết tiến trình trong source evidence có ghi chú hạn chế về việc chưa xác minh quan hệ parent-child/reuse.
- Temporal proximity, disconnect [preauth] và max retries exceeded không tự chứng minh compromise hoặc causation.
- Kết luận cần SOC Analyst review thủ công; không có Ground Truth hoặc Evidence Validator verdict trong đầu ra này.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
