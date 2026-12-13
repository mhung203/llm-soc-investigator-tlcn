# Điều tra INC-BF-1e6f71c7ae1a54b0

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-06T16:02:24.038037+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Kịch bản: ssh_brute_force
Thời gian: 2026-10-09T18:22:16.242000+00:00 → 2026-10-09T18:22:40.218000+00:00
Source events: 26

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 14

## Timeline

- 2026-10-09T18:22:16.242000+00:00 — password_check_failure — BF-001:alerts.json:1, BF-001:archives.json:42
- 2026-10-09T18:22:16.242000+00:00 — ssh_auth_failure — BF-001:alerts.json:2, BF-001:archives.json:44
- 2026-10-09T18:22:18.202000+00:00 — ssh_auth_failure — BF-001:alerts.json:3, BF-001:archives.json:45
- 2026-10-09T18:22:22.202000+00:00 — password_check_failure — BF-001:alerts.json:4, BF-001:archives.json:46
- 2026-10-09T18:22:24.203000+00:00 — ssh_auth_failure — BF-001:alerts.json:5, BF-001:archives.json:47
- 2026-10-09T18:22:28.203000+00:00 — password_check_failure — BF-001:alerts.json:6, BF-001:archives.json:48
- 2026-10-09T18:22:30.204000+00:00 — ssh_auth_failure — BF-001:alerts.json:7, BF-001:archives.json:49
- 2026-10-09T18:22:34.205000+00:00 — password_check_failure — BF-001:alerts.json:8, BF-001:archives.json:50
- 2026-10-09T18:22:34.248000+00:00 — ssh_auth_failure — BF-001:alerts.json:9, BF-001:archives.json:51
- 2026-10-09T18:22:38.223000+00:00 — password_check_failure — BF-001:alerts.json:10, BF-001:archives.json:52
- 2026-10-09T18:22:40.213000+00:00 — ssh_auth_failure — BF-001:alerts.json:11, BF-001:archives.json:53
- 2026-10-09T18:22:40.214000+00:00 — ssh_disconnect — BF-001:archives.json:54
- 2026-10-09T18:22:40.216000+00:00 — ssh_auth_failure_summary — BF-001:alerts.json:12, BF-001:archives.json:55
- 2026-10-09T18:22:40.218000+00:00 — ssh_max_retries_exceeded — BF-001:archives.json:56

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- MITRE-T1110.001: Password Guessing

## Nội dung sau quyết định Analyst

Có sáu source event ssh_auth_failure liên quan user kali từ IP 192.168.186.185, trong các log cùng sshd-session PID 213644; các dòng Failed password ghi nhận source port 52374. PAM tổng kết “4 more authentication failures”, Wazuh ghi nhận vượt ngưỡng retries 5 &gt; 3, rồi kết nối đóng ở trạng thái [preauth]. Mẫu log phù hợp với password guessing. Context không có ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công; chưa có căn cứ kết luận tài khoản kali bị compromise.

### F001

Trong khoảng 24 giây, có sáu source event được phân loại ssh_auth_failure cho user kali, liên quan IP nguồn 192.168.186.185 và sshd-session PID 213644. Các dòng Failed password ghi nhận source port 52374.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-001:alerts.json:9 / raw_log: Oct 09 18:22:33 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- BF-001:alerts.json:11 / raw_log: Oct 09 18:22:38 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- BF-001:alerts.json:2 / raw_log: Oct 09 18:22:15 linux-01 sshd-session[213644]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-001:alerts.json:3 / raw_log: Oct 09 18:22:17 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- BF-001:alerts.json:5 / raw_log: Oct 09 18:22:23 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- BF-001:alerts.json:7 / raw_log: Oct 09 18:22:29 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2

### F002

Đã đối chiếu các source log về user, IP nguồn và sshd-session; nhận định chỉ mô tả các bản ghi xác thực thất bại.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-001:alerts.json:12 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-001:archives.json:54 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]
- BF-001:archives.json:56 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F003

Các source events trong context này ghi nhận thất bại xác thực và ngắt kết nối ở [preauth], nhưng không có sự kiện ssh_auth_success hoặc ssh_session_opened để xác nhận đăng nhập thành công. Vì vậy chưa đủ căn cứ kết luận tài khoản kali bị compromise.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-001:alerts.json:11 / raw_log: Oct 09 18:22:38 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- BF-001:alerts.json:12 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-001:archives.json:54 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali từ 192.168.186.185 trong cùng cửa sổ thời gian.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc audit session tương ứng với user, IP nguồn và sshd-session.
- Cần bổ sung: Telemetry sau xác thực để xác định có hoạt động nào diễn ra trong một phiên đăng nhập hay không.

## Severity đề xuất

medium

Có nhiều bản ghi xác thực SSH thất bại trong thời gian ngắn và log vượt ngưỡng retries; Wazuh cũng ghi nhận PAM summary ở rule level 10. Chưa có bằng chứng đăng nhập thành công hoặc compromise, nên đánh giá mức medium cho hoạt động password guessing quan sát được, không phải mức độ tác động của một tài khoản đã bị chiếm.

## MITRE mapping ứng viên


## Recommendations


## Giới hạn của báo cáo

- Log password_check_failure không nhất thiết ánh xạ một-một với từng lần thử xác thực.
- PAM supporting events được liên kết theo temporal proximity; không chứng minh quan hệ nhân quả tuyệt đối.
- Process PID/quan hệ cha-con và thời điểm khởi chạy chưa được xác minh đầy đủ.
- Context hiện tại không có ssh_auth_success hoặc ssh_session_opened để kết luận compromise.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
