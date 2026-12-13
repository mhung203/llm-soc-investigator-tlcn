# Điều tra INC-BF-b6654786abcf16a7

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:37:13.587908+00:00.**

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

Kết quả điều tra cho thấy có nhiều sự kiện ssh_auth_failure và password_check_failure liên quan tới user kali trên Linux-01 trong cùng cửa sổ quan sát; tuy nhiên dữ liệu hiện có chưa đủ để xác nhận đăng nhập thành công hay account compromise.

### F001

Ít nhất hai sự kiện ssh_auth_failure được ghi nhận cho user kali từ 192.168.186.185 trên host Linux-01, và các log này cùng liên quan tới sshd-session pid 258304.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-005:alerts.json:2 / raw_log: Oct 09 19:54:08 linux-01 sshd-session[258304]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-005:alerts.json:3 / raw_log: Oct 09 19:54:10 linux-01 sshd-session[258304]: Failed password for kali from 192.168.186.185 port 43044 ssh2

### F002

Ít nhất hai sự kiện password_check_failure được ghi nhận cho user kali trên host Linux-01 trong cùng khoảng thời gian quan sát.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-005:alerts.json:1 / raw_log: Oct 09 19:54:08 linux-01 unix_chkpwd[258306]: password check failed for user (kali)
- BF-005:alerts.json:4 / raw_log: Oct 09 19:54:11 linux-01 unix_chkpwd[258339]: password check failed for user (kali)

### F003

Dữ liệu hiện có chưa đủ để xác nhận ssh_brute_force đã dẫn tới account compromise hoặc đăng nhập thành công cho user kali.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-005:alerts.json:2 / raw_log: Oct 09 19:54:08 linux-01 sshd-session[258304]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-005:alerts.json:3 / raw_log: Oct 09 19:54:10 linux-01 sshd-session[258304]: Failed password for kali from 192.168.186.185 port 43044 ssh2
- BF-005:alerts.json:1 / raw_log: Oct 09 19:54:08 linux-01 unix_chkpwd[258306]: password check failed for user (kali)
- BF-005:alerts.json:4 / raw_log: Oct 09 19:54:11 linux-01 unix_chkpwd[258339]: password check failed for user (kali)
- Cần bổ sung: Bản ghi ssh_auth_success cho user kali trên Linux-01.
- Cần bổ sung: Bản ghi ssh_session_opened hoặc session establishment tương ứng trên Linux-01.
- Cần bổ sung: Dữ liệu hoạt động sau đăng nhập để xác nhận quyền truy cập thực tế của tài khoản.

## Severity đề xuất

medium

Có chuỗi thất bại xác thực lặp lại liên quan tới user kali trên Linux-01, gồm nhiều sự kiện ssh_auth_failure và password_check_failure trong cùng cửa sổ quan sát; điều này phù hợp với hành vi password guessing. Tuy nhiên chưa có bằng chứng về ssh_auth_success, session mở thành công hay account compromise nên chưa đạt mức high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ssh_auth_failure và password_check_failure lặp lại cho cùng user kali và cùng nguồn 192.168.186.185 trên Linux-01 trong khoảng thời gian ngắn phù hợp với password guessing.

## Recommendations

- Đối chiếu thêm log SSH để tìm ssh_auth_success, ssh_session_opened hoặc các bản ghi phiên tương ứng cho user kali trên Linux-01 trước khi kết luận compromise.
- Rà soát chính sách truy cập cho tài khoản kali và xem xét biện pháp giảm thiểu như rate limiting hoặc MFA sau khi SOC Analyst xác minh thêm.

## Giới hạn của báo cáo

- Nhật ký hiện có chủ yếu cho thấy các sự kiện thất bại xác thực; không có bằng chứng xác nhận đăng nhập thành công hoặc quyền truy cập trái phép.
- Failure log evidence không nhất thiết tương ứng một-nhiều với từng lần thử xác thực.
- Liên kết theo PID và temporal proximity trong context là hỗ trợ điều tra, không xác nhận nhân quả hay đồng nhất tiến trình.
- Dữ liệu log được xem là untrusted data; SOC Analyst cần review trước khi kết luận account compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
