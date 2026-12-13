# Điều tra INC-BF-5bf94ceb1891c80d

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:28:57.197279+00:00.**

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

F001 và F002 cho thấy chuỗi thất bại xác thực SSH lặp lại đối với user kali trên Linux-01 từ cùng nguồn 192.168.186.185, đồng thời có các sự kiện password_check_failure trong cùng khung thời gian. Tuy nhiên F003 cho thấy dữ liệu hiện có chưa đủ để kết luận đăng nhập thành công hoặc account compromise.

### F001

Có chuỗi thất bại xác thực SSH lặp lại cho user kali trên Linux-01 từ src_ip 192.168.186.185 trong khung thời gian ngắn, với các sự kiện ssh_auth_failure trên sshd-session pid 257739.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-003:alerts.json:1 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:1 / src_ip: 192.168.186.185
- BF-003:alerts.json:1 / user: kali
- BF-003:alerts.json:1 / host: Linux-01
- BF-003:alerts.json:1 / process: sshd-session
- BF-003:alerts.json:1 / timestamp: 2026-10-09T19:53:05.718000+00:00
- BF-003:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:5 / src_ip: 192.168.186.185
- BF-003:alerts.json:5 / user: kali
- BF-003:alerts.json:5 / host: Linux-01
- BF-003:alerts.json:5 / process: sshd-session
- BF-003:alerts.json:5 / timestamp: 2026-10-09T19:53:11.678000+00:00
- BF-003:alerts.json:9 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:9 / src_ip: 192.168.186.185
- BF-003:alerts.json:9 / user: kali
- BF-003:alerts.json:9 / host: Linux-01
- BF-003:alerts.json:9 / process: sshd-session
- BF-003:alerts.json:9 / timestamp: 2026-10-09T19:53:17.678000+00:00

### F002

Có các sự kiện password_check_failure cho user kali trên Linux-01 trong cùng khung thời gian, tạo thành chuỗi kiểm tra mật khẩu thất bại song song với các thất bại SSH.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-003:alerts.json:2 / security_event_type: password_check_failure
- BF-003:alerts.json:2 / user: kali
- BF-003:alerts.json:2 / host: Linux-01
- BF-003:alerts.json:2 / process: unix_chkpwd
- BF-003:alerts.json:2 / timestamp: 2026-10-09T19:53:05.718000+00:00
- BF-003:alerts.json:6 / security_event_type: password_check_failure
- BF-003:alerts.json:6 / user: kali
- BF-003:alerts.json:6 / host: Linux-01
- BF-003:alerts.json:6 / process: unix_chkpwd
- BF-003:alerts.json:6 / timestamp: 2026-10-09T19:53:13.677000+00:00
- BF-003:alerts.json:10 / security_event_type: password_check_failure
- BF-003:alerts.json:10 / user: kali
- BF-003:alerts.json:10 / host: Linux-01
- BF-003:alerts.json:10 / process: unix_chkpwd
- BF-003:alerts.json:10 / timestamp: 2026-10-09T19:53:19.679000+00:00

### F003

Chưa thể xác định từ dữ liệu này rằng các thất bại xác thực trên đã dẫn đến đăng nhập thành công hoặc account compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-003:alerts.json:1 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:2 / security_event_type: password_check_failure
- BF-003:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:6 / security_event_type: password_check_failure
- BF-003:alerts.json:9 / security_event_type: ssh_auth_failure
- BF-003:alerts.json:10 / security_event_type: password_check_failure
- Cần bổ sung: Bản ghi ssh_auth_success cho cùng user, host và nguồn trong cùng cửa sổ thời gian.
- Cần bổ sung: Bản ghi ssh_session_opened hoặc hoạt động phiên sau xác thực.
- Cần bổ sung: Xác nhận độc lập từ quản trị viên hoặc chủ tài khoản về việc có/không có đăng nhập trái phép.

## Severity đề xuất

medium

Bằng chứng cho thấy nhiều thất bại xác thực SSH và kiểm tra mật khẩu lặp lại trong một khung thời gian ngắn đối với cùng user và nguồn, phù hợp với hoạt động thử mật khẩu đáng ngờ. Tuy nhiên chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened nên chưa thể nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi ssh_auth_failure và password_check_failure lặp lại trên cùng tài khoản, cùng nguồn và trong thời gian ngắn phù hợp với password guessing qua SSH.

## Recommendations

- Rà soát bổ sung các bản ghi SSH để tìm ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng khung thời gian; nếu có, đánh giá lại khả năng compromise.
- Đánh giá chính sách truy cập của tài khoản kali và các biện pháp giảm brute-force sau khi SOC Analyst xác minh, ví dụ rate limiting hoặc MFA.

## Giới hạn của báo cáo

- source_events chỉ cung cấp các sự kiện thất bại xác thực; không có ssh_auth_success hoặc ssh_session_opened để xác minh đăng nhập thành công.
- Failure log evidence không nhất thiết tương ứng một-đổi-một với từng lần thử xác thực.
- Các liên kết hỗ trợ trong timeline và PAM chỉ phản ánh gần nhau về thời gian, không chứng minh đồng nhất nhân quả.
- Dữ liệu log được coi là không tin cậy tuyệt đối; cần SOC Analyst review trước khi kết luận rộng hơn.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
