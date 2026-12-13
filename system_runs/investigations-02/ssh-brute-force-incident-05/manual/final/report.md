# Điều tra INC-BF-b6654786abcf16a7

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-06T17:07:33.763453+00:00.**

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

Có sáu source event ssh_auth_failure cho user kali từ IP 192.168.186.185, liên quan sshd-session PID 258304; các dòng Failed password ghi nhận source port 43044. Năm bản ghi password_check_failure cho user kali xuất hiện gần cùng khoảng thời gian, nhưng context chỉ liên kết theo temporal proximity, không chứng minh quan hệ nhân quả hay một-một với các lần thử mạng. Mẫu log phù hợp với password guessing. Context không có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công; chưa đủ căn cứ kết luận tài khoản bị compromise.

### F001

Có sáu source event được phân loại ssh_auth_failure cho user kali từ 192.168.186.185, liên quan sshd-session PID 258304. Các dòng Failed password ghi nhận source port 43044. Mẫu này cho thấy xác thực SSH thất bại lặp lại, phù hợp với password guessing.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-005:alerts.json:2 / raw_log: Oct 09 19:54:08 linux-01 sshd-session[258304]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-005:alerts.json:3 / raw_log: Oct 09 19:54:10 linux-01 sshd-session[258304]: Failed password for kali from 192.168.186.185 port 43044 ssh2
- BF-005:alerts.json:5 / raw_log: Oct 09 19:54:13 linux-01 sshd-session[258304]: Failed password for kali from 192.168.186.185 port 43044 ssh2
- BF-005:alerts.json:7 / raw_log: Oct 09 19:54:15 linux-01 sshd-session[258304]: Failed password for kali from 192.168.186.185 port 43044 ssh2
- BF-005:alerts.json:9 / raw_log: Oct 09 19:54:19 linux-01 sshd-session[258304]: Failed password for kali from 192.168.186.185 port 43044 ssh2
- BF-005:archives.json:11 / raw_log: Oct 09 19:54:19 linux-01 sshd-session[258304]: Failed password for kali from 192.168.186.185 port 43044 ssh2

### F002

Có năm source event password_check_failure ghi nhận cho user kali gần thời gian các SSH authentication failures. Context liên kết chúng theo host, user và temporal proximity; đây là các bản ghi hỗ trợ về thời điểm, không chứng minh quan hệ nhân quả với sshd-session PID 258304 và không nên tính như năm lần thử mạng bổ sung.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-005:alerts.json:1 / raw_log: Oct 09 19:54:08 linux-01 unix_chkpwd[258306]: password check failed for user (kali)
- BF-005:alerts.json:4 / raw_log: Oct 09 19:54:11 linux-01 unix_chkpwd[258339]: password check failed for user (kali)
- BF-005:alerts.json:6 / raw_log: Oct 09 19:54:13 linux-01 unix_chkpwd[258356]: password check failed for user (kali)
- BF-005:alerts.json:8 / raw_log: Oct 09 19:54:17 linux-01 unix_chkpwd[258389]: password check failed for user (kali)
- BF-005:alerts.json:10 / raw_log: Oct 09 19:54:21 linux-01 unix_chkpwd[258414]: password check failed for user (kali)

### F003

Context này ghi nhận các lần xác thực SSH thất bại, nhưng không có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công. Chưa đủ căn cứ kết luận tài khoản kali bị compromise; việc thiếu success event trong context này không chứng minh chắc chắn rằng không có compromise ngoài phạm vi dữ liệu.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-005:alerts.json:10 / raw_log: Oct 09 19:54:21 linux-01 unix_chkpwd[258414]: password check failed for user (kali)
- BF-005:alerts.json:11 / raw_log: Oct 09 19:54:23 linux-01 sshd-session[258304]: Failed password for kali from 192.168.186.185 port 43044 ssh2
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali từ 192.168.186.185 trong hoặc ngay sau cửa sổ sự cố.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc audit session tương ứng với user và IP nguồn.
- Cần bổ sung: Telemetry sau xác thực để xác định hoạt động diễn ra trong phiên đăng nhập, nếu có.

## Severity đề xuất

low

Dữ liệu ghi nhận xác thực SSH thất bại lặp lại trong thời gian ngắn; các alert Wazuh liên quan có rule level 5. Context không ghi nhận success, session được mở, retry-threshold alert hoặc tác động lên tài khoản. Đánh giá low cho hoạt động hiện quan sát được, không phải kết luận rằng nguồn thử là hợp lệ.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- password_check_failure không nhất thiết tương ứng một-một với từng lần thử xác thực.
- Các unix_chkpwd events được liên kết theo temporal proximity; không xác nhận quan hệ nhân quả với SSH session.
- Process PID và quan hệ cha-con chưa được xác minh đầy đủ.
- Context hiện tại không có ssh_auth_success hoặc ssh_session_opened để kết luận compromise.
- Chưa có thông tin về quyền hạn, độ quan trọng của tài khoản hoặc tác động tới hệ thống.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
