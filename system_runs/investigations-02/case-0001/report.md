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

Các findings cho thấy chuỗi nhiều lần xác thực SSH thất bại đối với user kali, kèm một sự kiện vượt quá số lần thử và một lần ngắt kết nối preauth. Dữ liệu hiện có chưa xác nhận đăng nhập SSH thành công hay account compromise.

### F001

Các sự kiện trong incident cho thấy nhiều lần xác thực thất bại đối với user kali và có sự kiện vượt quá số lần thử, phù hợp với mẫu password guessing.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000001 / raw_log: Oct 09 18:22:15 linux-01 unix_chkpwd[213646]: password check failed for user (kali)
- EVT-BLIND-0001-000005 / raw_log: Oct 09 18:22:15 linux-01 sshd-session[213644]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000025 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F002

Sự kiện EVT-BLIND-0001-000024 có raw_log ghi kết nối bị đóng bởi user đang xác thực kali trước khi xác thực hoàn tất.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000024 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]

### F003

Dữ liệu hiện có chưa đủ để xác định có đăng nhập SSH thành công hay account compromise.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0001-000024 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- Cần bổ sung: Cần source event có security_event_type ssh_auth_success hoặc ssh_session_opened cho cùng incident/user/session để xác nhận đăng nhập thành công.
- Cần bổ sung: Cần thêm bằng chứng độc lập nếu muốn kết luận account compromise.

## Severity đề xuất

medium

Bằng chứng hỗ trợ chuỗi xác thực SSH thất bại đáng ngờ và max retries exceeded, phù hợp mức medium theo rubric; chưa có bằng chứng xác thực thành công nên chưa đủ cơ sở để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện password_check_failure, ssh_auth_failure, ssh_auth_failure_summary và ssh_max_retries_exceeded cho thấy nhiều lần thử mật khẩu qua SSH, phù hợp với Password Guessing.

## Recommendations

- Rà soát tài khoản kali, chính sách truy cập SSH và lịch sử đăng nhập hợp lệ để xác minh có truy cập thành công hay không.
- Tìm thêm source events có ssh_auth_success hoặc ssh_session_opened cho cùng incident để làm rõ khả năng compromise.
- Sau khi analyst review, cân nhắc rate limiting hoặc MFA cho SSH nếu xác nhận đây là hành vi brute-force lặp lại.

## Giới hạn của báo cáo

- Source events trong incident này chỉ hỗ trợ chuỗi thất bại xác thực, max retries exceeded và disconnect preauth; không có bằng chứng xác thực thành công trong dữ liệu đã cung cấp.
- Liên kết PID/parent-child trong evidence_details chưa được xác minh, nên kết luận chỉ giới hạn trong các source evidence đã trích.
- Kết luận cần SOC Analyst review cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
