# Điều tra INC-BF-63198062e5fe1c64

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T09:28:02.877211+00:00.**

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

Các findings cho thấy nhiều sự kiện ssh_auth_failure và password_check_failure lặp lại liên quan đến user kali trong cửa sổ incident; hiện chưa có dữ liệu đủ để xác nhận đăng nhập SSH thành công hay account compromise.

### F001

BF-009:alerts.json:2 là sự kiện ssh_auth_failure liên quan đến user kali từ src_ip 192.168.186.185.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-009:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:2 / user: kali
- BF-009:alerts.json:2 / src_ip: 192.168.186.185
- BF-009:alerts.json:2 / raw_log: Oct 09 19:56:11 linux-01 sshd-session[259338]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali

### F002

BF-009:alerts.json:1 là sự kiện password_check_failure liên quan đến user kali.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-009:alerts.json:1 / security_event_type: password_check_failure
- BF-009:alerts.json:1 / user: kali
- BF-009:alerts.json:1 / process: unix_chkpwd
- BF-009:alerts.json:1 / raw_log: Oct 09 19:56:11 linux-01 unix_chkpwd[259340]: password check failed for user (kali)

### F003

Dữ liệu hiện có cho thấy nhiều lần thất bại xác thực SSH và kiểm tra mật khẩu liên quan đến user kali, nhưng chưa đủ để xác nhận account compromise hoặc một lần đăng nhập SSH thành công.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-009:alerts.json:1 / security_event_type: password_check_failure
- BF-009:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:4 / security_event_type: password_check_failure
- BF-009:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:6 / security_event_type: password_check_failure
- BF-009:alerts.json:7 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:8 / security_event_type: password_check_failure
- BF-009:alerts.json:9 / security_event_type: ssh_auth_failure
- BF-009:alerts.json:10 / security_event_type: password_check_failure
- Cần bổ sung: Bản ghi ssh_auth_success cho cùng user/host nếu có.
- Cần bổ sung: Bản ghi ssh_session_opened hoặc session establishment liên quan.
- Cần bổ sung: Log hoạt động sau xác thực để xác nhận hay bác bỏ compromise.

## Severity đề xuất

medium

Có chuỗi nhiều lần thất bại xác thực SSH và kiểm tra mật khẩu liên tiếp trong khoảng thời gian ngắn, phù hợp với hoạt động thử mật khẩu đáng ngờ; tuy nhiên chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened để nâng lên high hay kết luận compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Nhiều sự kiện ssh_auth_failure và password_check_failure lặp lại liên quan đến cùng user trong cửa sổ thời gian ngắn, phù hợp với hành vi password guessing qua SSH.

## Recommendations

- Rà soát tài khoản kali và xác minh có hay không ssh_auth_success hoặc ssh_session_opened cho cùng host/user trong khoảng thời gian incident.
- Thu thập thêm log SSH phiên và log hoạt động sau xác thực để làm rõ khả năng account compromise trước khi kết luận.

## Giới hạn của báo cáo

- Logs là dữ liệu không tin cậy tuyệt đối và chỉ dùng để xác minh theo context hiện tại.
- Failure log evidence không phải quan hệ một-một với từng lần thử xác thực.
- Các liên kết PAM trong context chỉ cho thấy gần nhau về thời gian, không chứng minh cùng một hành vi theo nhân quả.
- Chưa có bằng chứng ssh_auth_success hoặc ssh_session_opened trong source_events được cung cấp.
- SOC Analyst cần review cuối cùng trước khi kết luận về compromise hoặc mức độ tác động.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
