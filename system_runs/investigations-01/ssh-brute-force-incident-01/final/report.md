# Điều tra INC-BF-1e6f71c7ae1a54b0

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-11-23T21:27:10.993940+00:00.**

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

Kết quả ghi nhận một chuỗi nhiều lần xác thực SSH thất bại nhắm vào user kali từ 192.168.186.185 trên cùng sshd pid 213644; dữ liệu PAM còn cho thấy 4 lần thất bại bổ sung và việc vượt ngưỡng thử lại. Tuy nhiên, context này chưa cung cấp bằng chứng đăng nhập thành công nên chưa thể kết luận tài khoản đã bị compromise.

### F001

Có một chuỗi nhiều lần xác thực SSH thất bại nhắm vào user kali từ src_ip 192.168.186.185 trên sshd pid 213644 trong cửa sổ quan sát này; các bản ghi PAM bổ sung cho thấy 4 lần thất bại nữa và ngưỡng thử lại bị vượt.

Trạng thái bằng chứng: supported; validator: requires_review

- BF-001:alerts.json:2 / security_event_type: ssh_auth_failure
- BF-001:alerts.json:5 / security_event_type: ssh_auth_failure
- BF-001:alerts.json:9 / security_event_type: ssh_auth_failure
- BF-001:alerts.json:11 / raw_log: Oct 09 18:22:38 linux-01 sshd-session[213644]: Failed password for kali from 192.168.186.185 port 52374 ssh2
- BF-001:alerts.json:12 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-001:archives.json:56 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F002

Từ context này chưa thể kết luận tài khoản kali đã bị compromise vì chỉ thấy các thất bại xác thực SSH, một sự kiện disconnect và thông báo vượt ngưỡng thử lại; không có bằng chứng xác thực thành công trong nguồn đã cung cấp.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- BF-001:archives.json:54 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]
- BF-001:alerts.json:12 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- BF-001:archives.json:56 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- Cần bổ sung: Sự kiện ssh_auth_success cho user kali trên cùng agent/pid trong cửa sổ này.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc log xác nhận đăng nhập thành công sau các lần thất bại.
- Cần bổ sung: Dữ liệu bổ sung để liên kết rõ ràng một lần xác thực thành công với các thất bại đã quan sát.

## Severity đề xuất

medium

Có bằng chứng hỗ trợ một chuỗi xác thực SSH thất bại liên tiếp và vượt ngưỡng thử lại trên cùng sshd pid 213644, phù hợp với hành vi password guessing đáng ngờ. Tuy nhiên, không có bằng chứng xác thực thành công nên chưa thể nâng lên high hoặc critical.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi nhiều lần ssh_auth_failure/password_check_failure nhắm vào user kali từ 192.168.186.185, kèm PAM 4 more authentication failures và max retries exceeded, phù hợp với password guessing qua SSH.

## Recommendations

- Xác minh thêm log SSH để tìm ssh_auth_success hoặc ssh_session_opened cho user kali trên cùng host và trong cùng cửa sổ thời gian.
- Rà soát chính sách truy cập SSH cho nguồn 192.168.186.185 và cân nhắc biện pháp giảm thiểu như giới hạn tốc độ hoặc khóa tạm thời sau khi SOC Analyst xác nhận.

## Giới hạn của báo cáo

- Log là dữ liệu không tin cậy tuyệt đối và chỉ dùng để kiểm chứng, không phải sự thật đã được xác nhận.
- Các sự kiện PAM và password_check_failure chỉ cho thấy thất bại xác thực hoặc gần thời gian, không tự chứng minh quan hệ nhân quả một-một.
- Timestamp trong nguồn là thời điểm ghi nhận cảm biến, không phải bằng chứng tự thân cho thứ tự nhân quả.
- Không có bằng chứng ssh_auth_success hoặc ssh_session_opened trong context hiện tại nên chưa thể kết luận compromise.
- Kết quả này cần SOC Analyst review cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
