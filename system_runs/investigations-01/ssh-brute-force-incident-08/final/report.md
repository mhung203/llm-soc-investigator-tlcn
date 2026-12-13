# Điều tra INC-BF-63198062e5fe1c64

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:38:26.615221+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:56:13.729000+00:00 → 2026-10-09T19:56:27.732000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:56:13.729000+00:00 — password_check_failure — BF-009:alerts.json:1, BF-009:archives.json:4
- 2026-10-09T19:56:13.729000+00:00 — ssh_auth_failure — BF-009:alerts.json:2, BF-009:archives.json:3
- 2026-10-09T19:56:15.729000+00:00 — password_check_failure — BF-009:alerts.json:4, BF-009:archives.json:6
- 2026-10-09T19:56:15.729000+00:00 — ssh_auth_failure — BF-009:alerts.json:3, BF-009:archives.json:5
- 2026-10-09T19:56:17.730000+00:00 — ssh_auth_failure — BF-009:alerts.json:5, BF-009:archives.json:7
- 2026-10-09T19:56:19.730000+00:00 — password_check_failure — BF-009:alerts.json:6, BF-009:archives.json:8
- 2026-10-09T19:56:21.730000+00:00 — ssh_auth_failure — BF-009:alerts.json:7, BF-009:archives.json:9
- 2026-10-09T19:56:23.731000+00:00 — password_check_failure — BF-009:alerts.json:8, BF-009:archives.json:10
- 2026-10-09T19:56:25.731000+00:00 — ssh_auth_failure — BF-009:alerts.json:9, BF-009:archives.json:11
- 2026-10-09T19:56:27.732000+00:00 — password_check_failure — BF-009:alerts.json:10, BF-009:archives.json:12

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

Có một chuỗi sự kiện ssh_auth_failure và password_check_failure lặp lại đối với user kali trên host Linux-01, phù hợp với hành vi thử mật khẩu. Tuy nhiên chưa thể xác nhận account compromise vì trong dữ liệu hiện có chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened.

### F001

Trong cửa sổ quan sát có các sự kiện ssh_auth_failure và password_check_failure lặp lại đối với user kali trên host Linux-01.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-009:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:2 / user: kali
- BF-009:alerts.json:2 / host: Linux-01
- BF-009:alerts.json:1 / security_event_type: password_check_failure
- BF-009:alerts.json:1 / user: kali
- BF-009:alerts.json:1 / host: Linux-01
- BF-009:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:3 / user: kali
- BF-009:alerts.json:3 / host: Linux-01
- BF-009:alerts.json:4 / security_event_type: password_check_failure
- BF-009:alerts.json:4 / user: kali
- BF-009:alerts.json:4 / host: Linux-01

### F002

Chưa thể xác nhận account compromise từ dữ liệu này vì không có bằng chứng ssh_auth_success hoặc ssh_session_opened đi kèm.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-009:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:1 / security_event_type: password_check_failure
- BF-009:alerts.json:4 / security_event_type: password_check_failure
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali trên host Linux-01 trong cùng cửa sổ thời gian.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc bản ghi phiên SSH tương ứng.
- Cần bổ sung: Bằng chứng bổ sung cho thấy lần đăng nhập nào đã thành công, nếu có.

## Severity đề xuất

medium

Có nhiều thất bại xác thực SSH liên tiếp trong một cửa sổ thời gian ngắn, cùng user kali trên Linux-01, phù hợp với hành vi password guessing/brute force. Tuy nhiên chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened để nâng lên mức xác nhận truy cập trái phép hoặc compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi ssh_auth_failure và password_check_failure lặp lại đối với cùng tài khoản trong cửa sổ quan sát phù hợp với Password Guessing. Dữ liệu hiện có hỗ trợ hành vi thử mật khẩu nhưng chưa xác nhận đăng nhập thành công.

## Recommendations

- Rà soát tài khoản kali và chính sách đăng nhập SSH trên Linux-01; xem xét khóa/ràng buộc truy cập nếu phù hợp sau khi Analyst review.
- Tìm thêm bằng chứng ssh_auth_success và ssh_session_opened cho cùng tài khoản hoặc cùng phiên để xác minh hay loại trừ account compromise.
- Nếu cần, yêu cầu bổ sung log SSH/PAM và xác minh độc lập từ quản trị viên hoặc chủ tài khoản.

## Giới hạn của báo cáo

- Failure log evidence không nhất thiết tương ứng một-một với từng lần thử xác thực.
- Các liên kết PAM chỉ cho biết độ gần về thời gian, không chứng minh quan hệ nhân quả hay danh tính chính xác.
- Dữ liệu hiện có chưa có ssh_auth_success hoặc ssh_session_opened để kết luận compromise.
- PID reuse/parent-child linkage của tiến trình chưa được xác minh đầy đủ.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
