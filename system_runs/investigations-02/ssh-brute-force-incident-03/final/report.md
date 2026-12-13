# Điều tra INC-BF-5bf94ceb1891c80d

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T06:33:00.032762+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:53:05.718000+00:00 → 2026-10-09T19:53:19.679000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:53:05.718000+00:00 — password_check_failure — BF-003:alerts.json:2, BF-003:archives.json:3
- 2026-10-09T19:53:05.718000+00:00 — ssh_auth_failure — BF-003:alerts.json:1, BF-003:archives.json:2
- 2026-10-09T19:53:07.676000+00:00 — ssh_auth_failure — BF-003:alerts.json:3, BF-003:archives.json:5
- 2026-10-09T19:53:09.678000+00:00 — password_check_failure — BF-003:alerts.json:4, BF-003:archives.json:6
- 2026-10-09T19:53:11.678000+00:00 — ssh_auth_failure — BF-003:alerts.json:5, BF-003:archives.json:7
- 2026-10-09T19:53:13.677000+00:00 — password_check_failure — BF-003:alerts.json:6, BF-003:archives.json:8
- 2026-10-09T19:53:15.678000+00:00 — ssh_auth_failure — BF-003:alerts.json:7, BF-003:archives.json:9
- 2026-10-09T19:53:15.721000+00:00 — password_check_failure — BF-003:alerts.json:8, BF-003:archives.json:10
- 2026-10-09T19:53:17.678000+00:00 — ssh_auth_failure — BF-003:alerts.json:9, BF-003:archives.json:11
- 2026-10-09T19:53:19.679000+00:00 — password_check_failure — BF-003:alerts.json:10, BF-003:archives.json:12

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

Kết quả điều tra cho thấy có nhiều sự kiện ssh_auth_failure và password_check_failure liên tiếp liên quan user kali trong cửa sổ sự cố, phù hợp với hành vi thử mật khẩu lặp lại. Tuy nhiên, trong context này chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công hay compromise tài khoản.

### F001

Trong cửa sổ sự cố, có nhiều sự kiện ssh_auth_failure và password_check_failure liên tiếp liên quan user kali.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-003:alerts.json:1 / timestamp: 2026-10-09T19:53:05.718000+00:00
- BF-003:alerts.json:1 / user: kali
- BF-003:alerts.json:1 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:2 / timestamp: 2026-10-09T19:53:05.718000+00:00
- BF-003:alerts.json:2 / security_event_type: password_check_failure
- BF-003:alerts.json:3 / timestamp: 2026-10-09T19:53:07.676000+00:00
- BF-003:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:4 / timestamp: 2026-10-09T19:53:09.678000+00:00
- BF-003:alerts.json:4 / security_event_type: password_check_failure
- BF-003:alerts.json:5 / timestamp: 2026-10-09T19:53:11.678000+00:00
- BF-003:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:6 / timestamp: 2026-10-09T19:53:13.677000+00:00
- BF-003:alerts.json:6 / security_event_type: password_check_failure
- BF-003:alerts.json:7 / timestamp: 2026-10-09T19:53:15.678000+00:00
- BF-003:alerts.json:7 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:8 / timestamp: 2026-10-09T19:53:15.721000+00:00
- BF-003:alerts.json:8 / security_event_type: password_check_failure
- BF-003:alerts.json:9 / timestamp: 2026-10-09T19:53:17.678000+00:00
- BF-003:alerts.json:9 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:10 / timestamp: 2026-10-09T19:53:19.679000+00:00
- BF-003:alerts.json:10 / security_event_type: password_check_failure

### F002

Không thể xác nhận từ context này rằng chuỗi thất bại xác thực đã dẫn đến đăng nhập thành công hoặc compromise tài khoản.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-003:alerts.json:1 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:7 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:9 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:10 / security_event_type: password_check_failure
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali trên Linux-01 trong cùng cửa sổ thời gian.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc bằng chứng thiết lập phiên SSH sau các lần thất bại.
- Cần bổ sung: Log hoạt động tiếp theo của tài khoản hoặc xác nhận từ quản trị viên/chủ tài khoản về việc truy cập trái phép.

## Severity đề xuất

medium

Có nhiều thất bại xác thực lặp lại cho cùng user trong thời gian ngắn, phù hợp với hành vi thử mật khẩu đáng ngờ; tuy nhiên chưa có bằng chứng xác thực thành công hay phiên được mở để nâng lên mức high.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi ssh_auth_failure và password_check_failure lặp lại cho cùng user trong khoảng thời gian ngắn phù hợp với password guessing qua SSH.

## Recommendations

- Xác minh xem có tồn tại ssh_auth_success hoặc ssh_session_opened cho user kali trên Linux-01 trong cùng khoảng thời gian hay không.
- Rà soát lịch sử hoạt động và chính sách truy cập SSH của tài khoản kali, đồng thời kiểm tra có dấu hiệu truy cập trái phép sau các lần thất bại hay không.
- Nếu cần, yêu cầu bổ sung log xác thực và log phiên từ nguồn khác để xác nhận hoặc loại trừ compromise.

## Giới hạn của báo cáo

- Failure log evidence không nhất thiết tương ứng 1-1 với từng lần thử xác thực.
- Các liên kết PAM chỉ cho thấy gần nhau về thời gian, không chứng minh quan hệ nhân quả hoặc đồng nhất thực thể.
- Trong context này không có bằng chứng ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công.
- PID reuse hoặc quan hệ parent-child của tiến trình chưa được xác minh.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
