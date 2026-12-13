# Điều tra INC-BF-f1c3efe44c59fc5d

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T08:33:27.753993+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:54:41.744000+00:00 → 2026-10-09T19:55:23.714000+00:00
Source events: 39

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 20

## Timeline

- 2026-10-09T19:54:41.744000+00:00 — password_check_failure — BF-006:alerts.json:1, BF-006:archives.json:2
- 2026-10-09T19:54:41.744000+00:00 — ssh_auth_failure — BF-006:alerts.json:2, BF-006:archives.json:4
- 2026-10-09T19:54:43.701000+00:00 — ssh_auth_failure — BF-006:alerts.json:3, BF-006:archives.json:5
- 2026-10-09T19:54:45.702000+00:00 — password_check_failure — BF-006:alerts.json:4, BF-006:archives.json:6
- 2026-10-09T19:54:47.702000+00:00 — ssh_auth_failure — BF-006:alerts.json:5, BF-006:archives.json:7
- 2026-10-09T19:54:47.703000+00:00 — password_check_failure — BF-006:alerts.json:6, BF-006:archives.json:8
- 2026-10-09T19:54:47.705000+00:00 — ssh_auth_failure — BF-006:alerts.json:7, BF-006:archives.json:9
- 2026-10-09T19:54:49.704000+00:00 — password_check_failure — BF-006:alerts.json:8, BF-006:archives.json:10
- 2026-10-09T19:54:51.703000+00:00 — ssh_auth_failure — BF-006:alerts.json:9, BF-006:archives.json:11
- 2026-10-09T19:54:51.704000+00:00 — password_check_failure — BF-006:alerts.json:10, BF-006:archives.json:12
- 2026-10-09T19:55:09.711000+00:00 — password_check_failure — BF-007:alerts.json:1, BF-007:archives.json:3
- 2026-10-09T19:55:09.713000+00:00 — ssh_auth_failure — BF-007:alerts.json:2, BF-007:archives.json:4
- 2026-10-09T19:55:11.709000+00:00 — ssh_auth_failure — BF-007:alerts.json:3, BF-007:archives.json:5
- 2026-10-09T19:55:11.711000+00:00 — password_check_failure — BF-007:alerts.json:4, BF-007:archives.json:6
- 2026-10-09T19:55:13.710000+00:00 — ssh_auth_failure — BF-007:alerts.json:5, BF-007:archives.json:7
- 2026-10-09T19:55:15.711000+00:00 — password_check_failure — BF-007:alerts.json:6, BF-007:archives.json:8
- 2026-10-09T19:55:17.712000+00:00 — ssh_auth_failure — BF-007:alerts.json:7, BF-007:archives.json:9
- 2026-10-09T19:55:19.713000+00:00 — password_check_failure — BF-007:alerts.json:8, BF-007:archives.json:10
- 2026-10-09T19:55:21.714000+00:00 — ssh_auth_failure — BF-007:archives.json:11
- 2026-10-09T19:55:23.714000+00:00 — password_check_failure — BF-007:alerts.json:9, BF-007:archives.json:12

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.
- Multiple SSH processes share this activity group; they may represent separate real-world incidents.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

F001 ghi nhận một sự kiện ssh_auth_failure. F002 cho thấy nhiều lần thất bại xác thực SSH và kiểm tra mật khẩu cho user kali từ 192.168.186.185 trên Linux-01, phù hợp với chuỗi password guessing. F003 nêu rằng chưa thể kết luận tài khoản kali đã bị compromise hoặc đã có phiên SSH thành công từ dữ liệu hiện có.

### F001

Sự kiện BF-006:alerts.json:2 ghi nhận security_event_type = ssh_auth_failure.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-006:alerts.json:2 / security_event_type: ssh_auth_failure

### F002

Các sự kiện hiện có cho thấy nhiều lần thất bại xác thực SSH và kiểm tra mật khẩu cho user kali từ 192.168.186.185 trên Linux-01, phù hợp với chuỗi password guessing.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-006:alerts.json:2 / src_ip: 192.168.186.185
- BF-006:alerts.json:2 / user: kali
- BF-006:alerts.json:2 / host: Linux-01
- BF-006:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-006:alerts.json:1 / security_event_type: password_check_failure
- BF-007:archives.json:11 / src_ip: 192.168.186.185
- BF-007:archives.json:11 / user: kali
- BF-007:archives.json:11 / host: Linux-01
- BF-007:archives.json:11 / security_event_type: ssh_auth_failure
- BF-007:alerts.json:1 / security_event_type: password_check_failure

### F003

Chưa thể kết luận tài khoản kali đã bị compromise hoặc đã có phiên SSH thành công từ dữ liệu hiện có.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- Cần bổ sung: Successful SSH authentication records cho user kali trên cùng host/agent trong cửa sổ sự cố.
- Cần bổ sung: Sự kiện ssh_session_opened cho cùng tài khoản và đích.
- Cần bổ sung: Log hoạt động sau xác thực để xác nhận hay loại trừ truy cập trái phép.

## Severity đề xuất

medium

Có chuỗi thất bại xác thực SSH và password check lặp lại cho user kali từ 192.168.186.185 trên Linux-01 trong khoảng thời gian ngắn, phù hợp mức medium theo rubric cho hoạt động brute force đáng ngờ; hiện chưa có bằng chứng xác thực thành công hoặc session mở để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure và password_check_failure lặp lại cho user kali từ 192.168.186.185 phù hợp với password guessing/SSH brute force.

## Recommendations

- Đối chiếu thêm log ssh_auth_success và ssh_session_opened cho user kali trên Linux-01 trong cùng cửa sổ thời gian để xác minh hay loại trừ compromise.
- Rà soát nguồn 192.168.186.185 và chính sách truy cập SSH; cân nhắc rate limiting hoặc MFA sau khi SOC Analyst review.
- Thu thập đầy đủ PAM/sshd logs nếu còn thiếu để xác nhận số lần thử và phân biệt các tiến trình sshd liên quan.

## Giới hạn của báo cáo

- Chỉ có sự kiện thất bại xác thực/kiểm tra mật khẩu trong context hiện tại; không có bằng chứng xác thực thành công hoặc session mở để kết luận compromise.
- Timestamp trong source events là thời điểm sensor ghi nhận, không phải chứng cứ causal ordering.
- PID reuse và quan hệ parent-child giữa các tiến trình sshd/unix_chkpwd chưa được xác minh.
- Theo limitation của incident, nhiều tiến trình SSH trong cùng nhóm hoạt động có thể đại diện cho các incident thực tế riêng biệt.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
