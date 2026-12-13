# Điều tra INC-BF-b6654786abcf16a7

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T06:56:22.957257+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:54:09.701000+00:00 → 2026-10-09T19:54:23.696000+00:00
Source events: 22

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 11

## Timeline

- 2026-10-09T19:54:09.701000+00:00 — password_check_failure — BF-005:alerts.json:1, BF-005:archives.json:2
- 2026-10-09T19:54:09.701000+00:00 — ssh_auth_failure — BF-005:alerts.json:2, BF-005:archives.json:3
- 2026-10-09T19:54:11.693000+00:00 — ssh_auth_failure — BF-005:alerts.json:3, BF-005:archives.json:5
- 2026-10-09T19:54:13.694000+00:00 — password_check_failure — BF-005:alerts.json:4, BF-005:archives.json:6
- 2026-10-09T19:54:13.694000+00:00 — ssh_auth_failure — BF-005:alerts.json:5, BF-005:archives.json:7
- 2026-10-09T19:54:15.694000+00:00 — password_check_failure — BF-005:alerts.json:6, BF-005:archives.json:8
- 2026-10-09T19:54:15.736000+00:00 — ssh_auth_failure — BF-005:alerts.json:7, BF-005:archives.json:9
- 2026-10-09T19:54:17.695000+00:00 — password_check_failure — BF-005:alerts.json:8, BF-005:archives.json:10
- 2026-10-09T19:54:19.695000+00:00 — ssh_auth_failure — BF-005:alerts.json:9, BF-005:archives.json:11
- 2026-10-09T19:54:21.696000+00:00 — password_check_failure — BF-005:alerts.json:10, BF-005:archives.json:12
- 2026-10-09T19:54:23.696000+00:00 — ssh_auth_failure — BF-005:alerts.json:11, BF-005:archives.json:13

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

Các finding cho thấy có chuỗi ssh_auth_failure và password_check_failure lặp lại đối với user kali trên Linux-01 trong cửa sổ quan sát. Tuy nhiên, hiện chưa có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công hay tài khoản bị compromise.

### F001

Có 6 sự kiện ssh_auth_failure lặp lại đối với user kali trên Linux-01 từ src_ip 192.168.186.185 trong cửa sổ quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-005:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-005:alerts.json:2 / src_ip: 192.168.186.185
- BF-005:alerts.json:2 / user: kali
- BF-005:alerts.json:2 / host: Linux-01
- BF-005:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-005:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-005:alerts.json:7 / security_event_type: ssh_auth_failure
- BF-005:alerts.json:9 / security_event_type: ssh_auth_failure
- BF-005:alerts.json:11 / security_event_type: ssh_auth_failure

### F002

Có 5 sự kiện password_check_failure lặp lại đối với user kali trên Linux-01 trong cửa sổ quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-005:alerts.json:1 / security_event_type: password_check_failure
- BF-005:alerts.json:1 / user: kali
- BF-005:alerts.json:1 / host: Linux-01
- BF-005:alerts.json:4 / security_event_type: password_check_failure
- BF-005:alerts.json:6 / security_event_type: password_check_failure
- BF-005:alerts.json:8 / security_event_type: password_check_failure
- BF-005:alerts.json:10 / security_event_type: password_check_failure

### F003

Chưa thể xác định tài khoản kali bị compromise hoặc có ssh_auth_success/ssh_session_opened tương ứng; hiện chưa có bằng chứng thành công đăng nhập hoặc hoạt động phiên để khẳng định truy cập trái phép.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-005:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-005:alerts.json:1 / security_event_type: password_check_failure
- Cần bổ sung: Bản ghi ssh_auth_success cho cùng user kali, src_ip 192.168.186.185 và host Linux-01 nếu có.
- Cần bổ sung: Bản ghi ssh_session_opened hoặc dấu vết thiết lập phiên SSH sau xác thực thành công.
- Cần bổ sung: Hoạt động sau đăng nhập để xác nhận hoặc bác bỏ truy cập trái phép.

## Severity đề xuất

medium

Bằng chứng hỗ trợ chuỗi thất bại xác thực SSH đáng ngờ: nhiều sự kiện ssh_auth_failure và password_check_failure lặp lại đối với cùng user/host trong khoảng thời gian ngắn, phù hợp với password guessing. Tuy nhiên chưa có ssh_auth_success hoặc ssh_session_opened để kết luận compromise hay truy cập trái phép thành công.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure và password_check_failure lặp lại đối với user kali trên Linux-01 từ 192.168.186.185 trong thời gian ngắn phù hợp với password guessing qua SSH. Hiện chưa có bằng chứng đăng nhập thành công.

## Recommendations

- Đối chiếu thêm các bản ghi ssh_auth_success và ssh_session_opened cho user kali trên Linux-01 để xác nhận hoặc loại trừ compromise.
- Rà soát chính sách truy cập tài khoản kali và xem xét rate limiting/MFA sau khi SOC Analyst review.
- Kiểm tra xem các thất bại có đến từ một hay nhiều phiên nguồn khác nhau và xác minh thêm log gốc nếu có sẵn.

## Giới hạn của báo cáo

- Failure log evidence không phải ánh xạ 1-1 với từng lần thử xác thực.
- Các liên kết hỗ trợ PAM chỉ cho thấy gần thời gian, không chứng minh đồng nhất nhân quả.
- Không có bằng chứng ssh_auth_success hoặc ssh_session_opened trong source_events hiện tại.
- Kết luận về account compromise cần SOC Analyst review và dữ liệu bổ sung.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
