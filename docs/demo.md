# Hướng dẫn demo (8–10 phút)

Demo chạy cùng một tấn công ở chế độ A rồi chế độ B, từng request một, để thấy chế độ A để lộ dữ liệu, còn chế độ B chặn ngay request đầu tiên của kẻ tấn công. Mọi lệnh chạy ở thư mục gốc của repo, trên máy đang chạy stack.

Thời gian tham khảo khi stack đã chạy sẵn: `scripts/demo.sh A2 B10 B1` khoảng 6 phút, `MODES=B scripts/demo.sh A3` khoảng 40 s. Khởi động lạnh mất thêm khoảng 30 s.

## Chuẩn bị
1. `make up` rồi `make obs` để bật stack và Grafana.
2. Mở Grafana ở `http://<host>:3000`, dashboard `tw-session`, khoảng thời gian "Last 15 minutes", tự làm mới 5 s. Phiên mới hiện ở bảng cuối trang ("Sessions with non-ALLOW decisions"); bấm vào sid để mở dòng thời gian của phiên đó, không cần tải lại trang.
3. Chạy thử `scripts/demo.sh A2 B10 B1` một lần, rồi kiểm tra `make audit-demo`: mục 4 và 5 phải trả 0 dòng (không lệch, không lỗi 5xx).

## Các màn
| Màn | Nội dung | Lệnh / màn hình | Điều cần chỉ ra |
|---|---|---|---|
| 0 | Kiến trúc | sơ đồ kiến trúc; `docker compose ps` | PEP là đường duy nhất vào app; ánh xạ NIST SP 800-207 |
| 1 | A2 ở chế độ A | `PAUSE=1 scripts/demo.sh A2 B10 B1` | Kẻ tấn công dùng token đánh cắp, lấy được dữ liệu tới khi token hết hạn |
| 2 | A2 ở chế độ B | (tiếp tục script) + Grafana | Thiết bị không khớp + đổi vùng mạng + đổi UA: rủi ro 12 → 48, R_eff 58, PEP trả 401 STEP_UP (RFC 9470). Kẻ tấn công không có OTP nên 0/3 request lấy được dữ liệu |
| 2b | A3 ở chế độ B (tuỳ chọn, 40 s) | `MODES=B scripts/demo.sh A3` | Token bị dùng đồng thời từ hai nơi: override 100, **REVOKE**; mọi request sau đó (của cả kẻ tấn công lẫn người dùng) bị 401, người dùng thật phải đăng nhập lại |
| 3 | B10, B1 ở chế độ B | (tiếp tục script) | B10 hỏi MFA đúng một lần; B1 không hỏi lần nào. Chế độ A hỏi MFA mỗi lần đăng nhập |
| 4 | Audit | `make audit-demo` | Mỗi quyết định ADS có lý do và điểm rủi ro, nối với mã HTTP của PEP qua `request_id`; dòng thời gian cho thấy từng tín hiệu PIP (`ip_changed`, `device_mismatch`, ...) làm rủi ro tăng; 0 lệch, 0 lỗi 5xx |
| 3b | A2 ở chế độ B+ (tuỳ chọn: tách tác động của MFA lúc đăng nhập) | `MODES="B+" scripts/demo.sh A2` | Cùng MFA lúc đăng nhập như A, vẫn chặn 3/3: phần chặn đến từ đánh giá liên tục (ADR-6: MFA chỉ được tính khi ràng buộc phiên còn nguyên), không phải từ chính sách đăng nhập |
| 5 | Giới hạn | A8 trong `docs/threat-model.md` | Mã độc chậm trên thiết bị hợp lệ không bị phát hiện; hạ ngưỡng thì báo động nhầm 36% |
| Kết | Số liệu | `experiments/results/e2-live-abbplus-20261209/` | Ngăn chặn A 20% so với B+ 90% ở cùng số lần hỏi MFA (110/100 phiên); B giữ 90% với 26 MFA/100 phiên; FPR 0/50 cả ba |

Script chạy toàn bộ chế độ A trước (A2, B10, B1), rồi toàn bộ chế độ B, vì mỗi lần đổi chế độ mất khoảng 15 s. Có thể nói về B10/B1 ở chế độ A ngay trong Màn 1 (MFA lúc đăng nhập).

Sau khi kịch bản kết thúc, agent thiết bị dừng nên heartbeat chuyển STALE rồi MISSING, và PA tự RESTRICT phiên đó (thấy ở cuối dòng thời gian Màn 4). Đây là hành vi chủ động đúng thiết kế, minh hoạ cho chiến lược S5.

## Xử lý sự cố
- Script báo `LỖI: docker compose ...`: xem `/tmp/tw-compose.log`.
- Mọi request trả 500: PEP giữ IP cũ của ADS. `docker compose restart pep`.
- Kết quả lạ ở kịch bản chạy sau A1/B9: số lần đăng nhập sai còn trong Redis. Script đã xoá trước mỗi kịch bản; nếu chạy tay thì dùng `reset_identity` trong `scripts/lib-mode.sh`.
- Grafana trống: kiểm tra `audit-collector` đang chạy và khoảng thời gian của dashboard.
