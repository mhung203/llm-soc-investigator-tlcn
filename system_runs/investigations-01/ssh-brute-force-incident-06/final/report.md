# Điều tra INC-BF-f1c3efe44c59fc5d

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:37:38.065685+00:00.**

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

Trong incident này, các sự kiện cho thấy user kali trên Linux-01 liên tục gặp thất bại xác thực SSH từ 192.168.186.185 trong khung thời gian ngắn; tuy nhiên, bằng chứng hiện có chưa đủ để kết luận có đăng nhập SSH thành công hay tài khoản bị compromise. Vì vậy, đây là chuỗi thử xác thực đáng ngờ phù hợp với đoán mật khẩu SSH, nhưng chưa xác nhận truy cập trái phép.

### F001

Trong khung thời gian của incident, có nhiều sự kiện ssh_auth_failure và password_check_failure lặp lại cho user kali trên Linux-01 từ src_ip 192.168.186.185.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-006:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-006:alerts.json:3 / src_ip: 192.168.186.185
- BF-006:alerts.json:3 / user: kali
- BF-006:alerts.json:3 / host: Linux-01
- BF-006:alerts.json:1 / security_event_type: password_check_failure
- BF-007:archives.json:11 / security_event_type: ssh_auth_failure
- BF-007:archives.json:11 / src_ip: 192.168.186.185
- BF-007:archives.json:11 / user: kali
- BF-007:archives.json:11 / host: Linux-01
- BF-007:alerts.json:1 / security_event_type: password_check_failure

### F002

Bằng chứng hiện có chưa đủ để kết luận user kali đã đăng nhập SSH thành công hoặc tài khoản bị compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-006:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-006:alerts.json:1 / security_event_type: password_check_failure
- BF-007:archives.json:11 / security_event_type: ssh_auth_failure
- BF-007:alerts.json:1 / security_event_type: password_check_failure
- Cần bổ sung: Successful SSH authentication records cho user kali trên Linux-01 trong cùng khung thời gian.
- Cần bổ sung: Bằng chứng session establishment hoặc ssh_session_opened tương ứng trên cùng host/tài khoản.
- Cần bổ sung: Bản ghi hoạt động sau đăng nhập để xác nhận việc truy cập thực sự diễn ra.

## Severity đề xuất

medium

Chọn medium vì context ghi nhận nhiều thất bại xác thực SSH lặp lại cho cùng user kali từ cùng nguồn 192.168.186.185 trên Linux-01 trong khoảng thời gian ngắn; một sự kiện còn được gắn rule_description về brute force. Tuy nhiên, không có bằng chứng thành công đăng nhập hay compromise nên chưa đủ điều kiện để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure và password_check_failure lặp lại cho cùng tài khoản kali từ nguồn 192.168.186.185 trên Linux-01 phù hợp với hành vi đoán mật khẩu SSH.

## Recommendations

- Kiểm tra có hay không các bản ghi ssh_auth_success và ssh_session_opened cho user kali trên Linux-01 trong cùng khung thời gian; nếu có, đối chiếu với các lần thất bại để xác định khả năng compromise.
- Rà soát chính sách giới hạn đăng nhập SSH, mật khẩu và kiểm soát truy cập cho tài khoản kali; cân nhắc rate limiting hoặc MFA sau khi Analyst xác minh.

## Giới hạn của báo cáo

- Chỉ có log thất bại xác thực; không có bằng chứng thành công đăng nhập hay session evidence để kết luận compromise.
- Liên kết theo PAM và tiến trình trong timeline chỉ phản ánh gần thời gian; PID reuse/parent-child linkage chưa được xác minh.
- Các event từ alerts/archives là dữ liệu nguồn chưa được chứng thực; timestamp không phải bằng chứng nhân quả.
- Correlation có thể gộp nhiều tiến trình hoặc chuỗi riêng biệt; cần SOC Analyst review trước khi kết luận cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
