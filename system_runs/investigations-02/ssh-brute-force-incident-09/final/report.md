# Điều tra INC-BF-98cb8b9d04235ff3

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-09T09:40:07.023134+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T19:56:45.739000+00:00 → 2026-10-09T19:56:57.741000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:56:45.739000+00:00 — password_check_failure — BF-010:alerts.json:1, BF-010:archives.json:3
- 2026-10-09T19:56:45.741000+00:00 — ssh_auth_failure — BF-010:alerts.json:2, BF-010:archives.json:4
- 2026-10-09T19:56:47.737000+00:00 — ssh_auth_failure — BF-010:alerts.json:3, BF-010:archives.json:5
- 2026-10-09T19:56:49.739000+00:00 — password_check_failure — BF-010:alerts.json:4, BF-010:archives.json:6
- 2026-10-09T19:56:51.740000+00:00 — ssh_auth_failure — BF-010:alerts.json:5, BF-010:archives.json:7
- 2026-10-09T19:56:51.741000+00:00 — password_check_failure — BF-010:alerts.json:6, BF-010:archives.json:8
- 2026-10-09T19:56:53.741000+00:00 — password_check_failure — BF-010:alerts.json:7, BF-010:archives.json:9
- 2026-10-09T19:56:53.741000+00:00 — ssh_auth_failure — BF-010:alerts.json:8, BF-010:archives.json:10
- 2026-10-09T19:56:57.741000+00:00 — password_check_failure — BF-010:alerts.json:10, BF-010:archives.json:12
- 2026-10-09T19:56:57.741000+00:00 — ssh_auth_failure — BF-010:alerts.json:9, BF-010:archives.json:11

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Nội dung sau quyết định Analyst

Các finding cho thấy chuỗi thất bại xác thực SSH lặp lại cho user kali, bao gồm ssh_auth_failure và password_check_failure. Dữ liệu hiện có chưa đủ để xác nhận đăng nhập SSH thành công hay account compromise.

### F001

Có chuỗi nhiều lần thất bại xác thực SSH đối với user kali trong cửa sổ quan sát, thể hiện bằng các log sshd-session &#x27;Failed password&#x27; và unix_chkpwd &#x27;password check failed&#x27;.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-010:alerts.json:1 / raw_log: Oct 09 19:56:44 linux-01 unix_chkpwd[259615]: password check failed for user (kali)
- BF-010:alerts.json:2 / raw_log: Oct 09 19:56:44 linux-01 sshd-session[259613]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-010:alerts.json:3 / raw_log: Oct 09 19:56:46 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- BF-010:alerts.json:4 / raw_log: Oct 09 19:56:47 linux-01 unix_chkpwd[259648]: password check failed for user (kali)
- BF-010:alerts.json:5 / raw_log: Oct 09 19:56:49 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- BF-010:alerts.json:6 / raw_log: Oct 09 19:56:51 linux-01 unix_chkpwd[259681]: password check failed for user (kali)
- BF-010:alerts.json:7 / raw_log: Oct 09 19:56:53 linux-01 unix_chkpwd[259690]: password check failed for user (kali)
- BF-010:alerts.json:8 / raw_log: Oct 09 19:56:52 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- BF-010:alerts.json:9 / raw_log: Oct 09 19:56:55 linux-01 sshd-session[259613]: Failed password for kali from 192.168.186.185 port 35630 ssh2
- BF-010:alerts.json:10 / raw_log: Oct 09 19:56:57 linux-01 unix_chkpwd[259723]: password check failed for user (kali)

### F002

Từ dữ liệu hiện có chưa thể xác định user kali đã đăng nhập SSH thành công hoặc bị account compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-010:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-010:alerts.json:3 / security_event_type: ssh_auth_failure
- BF-010:alerts.json:1 / security_event_type: password_check_failure
- BF-010:alerts.json:4 / security_event_type: password_check_failure
- Cần bổ sung: Bản ghi ssh_auth_success cho user kali trên cùng host và cùng cửa sổ thời gian.
- Cần bổ sung: Bản ghi ssh_session_opened hoặc hoạt động sau đăng nhập được liên kết với cùng user và src_ip.
- Cần bổ sung: Xác nhận bổ sung từ log phiên/host nếu có để chứng minh hoặc loại trừ account compromise.

## Severity đề xuất

medium

Mức medium phù hợp vì có chuỗi thất bại xác thực SSH lặp lại cho cùng user trong cùng cửa sổ quan sát, gồm cả ssh_auth_failure và password_check_failure, điều này phù hợp với hành vi password guessing. Tuy nhiên, chưa có bằng chứng về ssh_auth_success hoặc session mở thành công để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi ssh_auth_failure và password_check_failure lặp lại cho user kali trong cửa sổ quan sát phù hợp với password guessing qua SSH.

## Recommendations

- Rà soát bổ sung các bản ghi ssh_auth_success và ssh_session_opened cho user kali trên Linux-01 trong cùng cửa sổ thời gian để xác nhận hoặc loại trừ compromise.
- Kiểm tra chính sách mật khẩu, rate limiting và các kiểm soát truy cập SSH; cân nhắc biện pháp giảm thiểu sau khi SOC Analyst review.

## Giới hạn của báo cáo

- Failure log evidence không đảm bảo tương ứng một-một với từng lần thử xác thực.
- Dữ liệu hiện có chỉ hỗ trợ chuỗi thất bại xác thực; chưa có bằng chứng thành công hoặc phiên SSH.
- Liên kết PID/parent-child trong log chưa được xác minh là quan hệ nhân quả.
- Kết luận về account compromise cần SOC Analyst review với evidence bổ sung.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
