# Tín hiệu (PIP) của TrustWatch

Tài liệu này liệt kê mọi tín hiệu mà Risk Engine dùng: nguồn, cách đo, độ tin cậy, và cách xử lý khi thiếu dữ liệu. Nguồn sự thật là code: `libs/twcommon/twcommon/telemetry.py` (ghi và đọc PIP), `services/risk-engine/app/model.py` (luật tính điểm), `libs/twcommon/twcommon/keys.py` (lược đồ khoá Redis).

## Nguyên tắc thu thập
- **Chỉ thu metadata cần cho quyết định.** Không thu nội dung request hay dữ liệu người dùng nhập, không thu sinh trắc học bàn phím/chuột (đúng phạm vi đề cương).
- **IP nguồn lấy từ kết nối thật** (`$remote_addr` tại PEP). Không tin `X-Forwarded-For`, vì client tự đặt được header này.
- **Thiết bị phải chứng minh sở hữu khoá.** Header `X-Device-Id` chỉ có giá trị khi đi kèm `X-Device-Proof` = HMAC-SHA256(secret, `ts.METHOD.path`), với độ lệch thời gian tối đa ±30 s. Nếu không có proof hợp lệ, request bị coi là "không có thiết bị", không phải "thiết bị của nạn nhân".
- **Thiếu dữ liệu không phải bằng chứng tấn công.** Heartbeat STALE/MISSING chỉ cộng một mức điểm có giới hạn và chặn tài nguyên có sensitivity ≥ 2. Nó không bao giờ tự gây REVOKE.

## Bảng tín hiệu

| Nhóm | Tín hiệu (`Signals`) | Nguồn | Cách đo | Độ tin cậy / ghi chú |
|---|---|---|---|---|
| Identity | `loa` | claim `acr` của JWT (silver = 1, gold = 2) | Keycloak ký | Cao. Step-up giữ nguyên `sid` (test `test_loa.py`) |
| Identity | `failed_logins_10m` | Event `LOGIN_ERROR` của Keycloak, poll Admin API | Số lần sai trong 10 phút theo username | Trung bình. Người dùng gõ nhầm cũng sinh tín hiệu này (B9) |
| Device | `device_registered` | Registry (`deploy/devices.json`) + heartbeat đầu tiên | Thiết bị đã enroll và đã gửi heartbeat | Cao |
| Device | `device_managed` | Registry | Tài sản do tổ chức quản lý | Cao (dữ liệu enroll) |
| Device | `device_compliant` | Heartbeat có ký (posture: mã hoá đĩa, firewall, AV, tuổi bản vá ≤ 30 ngày) | Đánh giá tại device-service | Trung bình. Agent tự báo; agent bị kiểm soát có thể nói dối (xem threat model) |
| Device | `heartbeat` FRESH/STALE/MISSING | `last_heartbeat` | ≤ 15 s / ≤ 60 s / > 60 s | Cao về thời gian; mất mạng ngắn sẽ ra STALE (B3) |
| Device | `device_mismatch` | Thiết bị đã xác minh ở request này ≠ thiết bị gắn với phiên ở request đầu | So sánh | Cao. Thiếu proof cũng tính là mismatch |
| Session | `concurrent_contexts` | Các ngữ cảnh (device, IP) của cùng `sid` | Số ngữ cảnh có **khoảng hoạt động chồng lấn** trong cửa sổ 30 s | Cao. Chuyển mạng hợp lệ không chồng lấn nên không bị tính (B1) |
| Session | `ua_changed` | User-Agent đầu tiên ≠ hiện tại | So sánh chuỗi | Thấp. Trình duyệt tự cập nhật (B2); vì vậy điểm thấp (25) |
| Session | `req_rate_10s` | zset request theo `sid` | Số request trong 10 s | Trung bình. Bật event `high_velocity` khi > 25 |
| Session | `deny_burst_60s` | zset request bị 403 | Số lần bị 403 trong 60 s | Trung bình. Bật event `deny_burst` khi ≥ 5. STEP_UP (401) không tính |
| Network | `zone` | IP nguồn → CIDR | TRUSTED 10.10/16, REMOTE 172.16/16, UNTRUSTED 192.168.50/24 | Cao trong lab; ngoài thực tế cần GeoIP/ASN |
| Network | `ip_changed`, `zone_downgraded` | IP đầu ≠ IP hiện tại; vùng kém tin cậy hơn | So sánh | Thấp–trung bình. Điểm đã hạ xuống 15/10 để B1 không bị step-up |
| Network | `concurrent_ips` | Số IP khác nhau trong các ngữ cảnh chồng lấn | Như trên | Cao |
| Temporal | `auth_age_s`, `session_age_s` | `auth_time` của token, thời điểm tạo phiên | Giây | Cao |
| Temporal | `off_hours` | Giờ địa phương ngoài `work_hours` | Mặc định **tắt** | Phụ thuộc tổ chức; giữ để thảo luận |
| Hard fact | `sid_revoked` | Deny-list `tw:revoked:<sid>` | Tồn tại khoá | Cao |

## Sự kiện kích hoạt tái đánh giá (S4/S5)
`session_started`, `ip_changed`, `zone_downgraded`, `ua_changed`, `device_mismatch`, `acr_changed`, `concurrent_use`, `high_velocity`, `deny_burst` (sinh khi xử lý request); `posture_changed` (device-service); `login_failure` (poller Keycloak). Mỗi tín hiệu hành vi chỉ phát event **một lần cho mỗi cửa sổ**, để tránh bão event (phát hiện thiết kế 5).

## Lưu trữ và vòng đời
Redis giữ trạng thái nóng với TTL bằng `retention_s` (1 giờ). Audit lâu dài nằm ở Postgres DB `trustwatch` (bảng `decisions`, `risk_updates`, `enforcement`, `pip_events`, `pep_access`), do audit-collector ghi ngoài đường xử lý request.
