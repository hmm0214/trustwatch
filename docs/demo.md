# Checklist demo (gặp thầy, giữa kỳ 22/12, bảo vệ 03/2027)

Khoảng 8–10 phút. Mọi lệnh chạy trong `~/trustwatch` trên VM `TW-UBUNTU01`.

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
| 2 | A2 ở chế độ B | (tiếp tục script) + Grafana | Rủi ro vượt ngưỡng, REVOKE; request tiếp theo bị PEP chặn |
| 3 | B10, B1 ở chế độ B | (tiếp tục script) | B10 hỏi MFA đúng một lần; B1 không hỏi lần nào. Chế độ A hỏi MFA mỗi lần đăng nhập |
| 4 | Audit | `make audit-demo` | Mỗi quyết định ADS có lý do và điểm rủi ro, nối với mã HTTP của PEP qua `request_id`; 0 lệch, 0 lỗi 5xx |
| 5 | Giới hạn | slide A8 | Mã độc chậm trên thiết bị hợp lệ không bị phát hiện; hạ ngưỡng thì báo động nhầm 36 % |
| Kết | Số liệu | slide E2 | Ngăn chặn A so với B, FPR, số lần hỏi MFA trên 100 phiên |

Thứ tự trong script là toàn bộ chế độ A trước (A2, B10, B1), rồi toàn bộ chế độ B, vì mỗi lần đổi chế độ mất khoảng 15 s. Khi trình bày, có thể nói về B10/B1 ở chế độ A ngay trong Màn 1 (MFA lúc đăng nhập).

## Nếu có sự cố
- Mọi request trả 500: PEP giữ IP cũ của ADS. `docker compose restart pep`.
- Kết quả lạ ở kịch bản sau A1/B9: số lần đăng nhập sai còn trong Redis. Script đã xoá trước mỗi kịch bản; nếu chạy tay thì dùng `reset_identity` trong `scripts/lib-mode.sh`.
- Grafana trống: kiểm tra `audit-collector` đang chạy và khoảng thời gian của dashboard.
