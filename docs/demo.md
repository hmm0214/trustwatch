# Checklist demo (gặp thầy, giữa kỳ 22/12, bảo vệ 03/2027)

Khoảng 8–10 phút. Mọi lệnh chạy trong `~/trustwatch` trên VM `TW-UBUNTU01`.

Đã chạy thử trọn ngày 08/12/2026: `scripts/demo.sh A2 B10 B1` mất 5 phút 48 giây (stack đã chạy sẵn; khởi động lạnh thêm khoảng 30 s); `MODES=B scripts/demo.sh A3` mất 40 s; `make audit-demo`: 0 lệch, 0 lỗi 5xx.

## Trước buổi demo (một ngày trước)
- [ ] RAM máy host trống ≥ 11 GB (VM 8 GB + 3 GB). Tắt hoặc suspend VM SOC nếu cần (hỏi trước).
- [ ] Bật VM, `git pull`, `make up`, `make obs`. Ghi lại thời gian khởi động lạnh.
- [ ] Chạy thử trọn `scripts/demo.sh A2 B10 B1` một lần; kiểm tra `make audit-demo` trả 0 dòng ở mục 4 và 5.
- [ ] Mở sẵn Grafana `http://<IP VM>:3000`, dashboard `tw-session`, khoảng thời gian "Last 15 minutes", tự làm mới 5 s.
- [ ] Video dự phòng đã quay (phòng khi VM hoặc mạng lỗi).
- [ ] Snapshot VM sau khi chạy thử thành công (`demo-giuaky`).

## Kịch bản trình bày
| Màn | Nội dung | Lệnh / màn hình | Điều cần chỉ ra |
|---|---|---|---|
| 0 | Kiến trúc | slide kiến trúc; `docker compose ps` | PEP là đường duy nhất vào app; ánh xạ NIST SP 800-207 |
| 1 | A2 ở chế độ A | `PAUSE=1 scripts/demo.sh A2 B10 B1` | Kẻ tấn công dùng token đánh cắp, lấy được dữ liệu tới khi token hết hạn |
| 2 | A2 ở chế độ B | (tiếp tục script) + Grafana | Thiết bị không khớp + đổi vùng mạng + đổi UA: rủi ro 12 → 48, R_eff 58, PEP trả 401 STEP_UP (RFC 9470). Kẻ tấn công không có OTP nên 0/3 request lấy được dữ liệu |
| 2b | A3 ở chế độ B (tuỳ chọn, 40 s) | `MODES=B scripts/demo.sh A3` | Token bị dùng đồng thời từ hai nơi: override 100, **REVOKE**; mọi request sau đó (của cả kẻ tấn công lẫn người dùng) bị 401, người dùng thật phải đăng nhập lại |
| 3 | B10, B1 ở chế độ B | (tiếp tục script) | B10 hỏi MFA đúng một lần; B1 không hỏi lần nào. Chế độ A hỏi MFA mỗi lần đăng nhập |
| 4 | Audit | `make audit-demo` | Mỗi quyết định ADS có lý do và điểm rủi ro, nối với mã HTTP của PEP qua `request_id`; dòng thời gian cho thấy từng tín hiệu PIP (`ip_changed`, `device_mismatch`, ...) làm rủi ro tăng; 0 lệch, 0 lỗi 5xx |
| 5 | Giới hạn | slide A8 | Mã độc chậm trên thiết bị hợp lệ không bị phát hiện; hạ ngưỡng thì báo động nhầm 36 % |
| Kết | Số liệu | slide E2 | Ngăn chặn A so với B, FPR, số lần hỏi MFA trên 100 phiên |

Thứ tự trong script là toàn bộ chế độ A trước (A2, B10, B1), rồi toàn bộ chế độ B, vì mỗi lần đổi chế độ mất khoảng 15 s. Khi trình bày, có thể nói về B10/B1 ở chế độ A ngay trong Màn 1 (MFA lúc đăng nhập).

Ghi chú: sau khi kịch bản kết thúc, agent thiết bị dừng nên heartbeat chuyển STALE rồi MISSING, và PA tự RESTRICT phiên đó (thấy ở cuối dòng thời gian Màn 4). Đây là hành vi chủ động đúng thiết kế, có thể dùng để giải thích S5.

## Nếu có sự cố
- Script báo `LỖI: docker compose ...`: xem `/tmp/tw-compose.log`.
- Mọi request trả 500: PEP giữ IP cũ của ADS. `docker compose restart pep`.
- Kết quả lạ ở kịch bản sau A1/B9: số lần đăng nhập sai còn trong Redis. Script đã xoá trước mỗi kịch bản; nếu chạy tay thì dùng `reset_identity` trong `scripts/lib-mode.sh`.
- Grafana trống: kiểm tra `audit-collector` đang chạy và khoảng thời gian của dashboard.
