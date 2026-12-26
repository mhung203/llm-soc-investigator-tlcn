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

Các finding cho thấy chuỗi thất bại xác thực SSH và password check failure lặp lại, kết nối kết thúc ở trạng thái [preauth], và hệ thống ghi nhận vượt quá số lần thử. Chưa có bằng chứng xác thực thành công hay chiếm quyền tài khoản.

### F001

Quan sát thấy chuỗi nhiều sự kiện ssh_auth_failure và password_check_failure lặp lại.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000005 / security_event_type: ssh_auth_failure
- EVT-BLIND-0001-000006 / security_event_type: ssh_auth_failure
- EVT-BLIND-0001-000008 / security_event_type: ssh_auth_failure
- EVT-BLIND-0001-000010 / security_event_type: ssh_auth_failure
- EVT-BLIND-0001-000012 / security_event_type: ssh_auth_failure
- EVT-BLIND-0001-000001 / security_event_type: password_check_failure
- EVT-BLIND-0001-000007 / security_event_type: password_check_failure
- EVT-BLIND-0001-000011 / security_event_type: password_check_failure

### F002

Sự kiện ssh_disconnect cho biết kết nối đã bị đóng bởi authenticating user kali ở trạng thái [preauth].

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000024 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]

### F003

Sự kiện ssh_max_retries_exceeded cho biết PAM ghi nhận 4 more authentication failures và max retries là 5 &gt; 3.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000025 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3

## Severity đề xuất

medium

Có chuỗi thất bại xác thực SSH lặp lại, có password check failure và thông báo vượt quá số lần thử trên sshd; điều này phù hợp với password guessing ở mức medium. Chưa có ssh_auth_success hoặc ssh_session_opened để khẳng định đăng nhập thành công hay compromise, nên chưa đủ điều kiện high.

## MITRE mapping ứng viên

- T1110.001 (supported): Nhiều sự kiện ssh_auth_failure và password_check_failure lặp lại, kèm max retries exceeded trên sshd, phù hợp với password guessing.

## Recommendations

- Xác minh riêng có ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng khung thời gian để phân biệt chuỗi thất bại với đăng nhập thành công.
- Review chính sách truy cập SSH cho nguồn liên quan và cân nhắc rate limiting hoặc MFA sau khi Analyst review.
- Rà soát log bổ sung của sshd để xác nhận số lần thử, thời điểm và phạm vi ảnh hưởng của tài khoản kali.

## Giới hạn của báo cáo

- Chưa có ssh_auth_success hoặc ssh_session_opened trong source_events để kết luận đăng nhập thành công.
- ssh_disconnect và ssh_max_retries_exceeded chỉ cho thấy kết nối kết thúc hoặc số lần thử vượt ngưỡng, không tự chứng minh compromise.
- PID reuse/parent-child linkage unverified trong evidence_details của sshd-session và unix_chkpwd.
- Kết luận chỉ dựa trên source evidence trong incident hiện tại.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
