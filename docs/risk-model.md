# Mô hình rủi ro

Đây là **giả thuyết thiết kế của luận văn**, không phải công thức của NIST. Mọi trọng số, điểm, ngưỡng và α nằm trong `RiskConfig` (`services/risk-engine/app/model.py`) và dữ liệu OPA (`deploy/opa/bundle/trustwatch/data.json`). Chúng được đổi nóng khi chạy (`PUT /config` của risk-engine; Data API của OPA) và được khảo sát độ nhạy ở E3, không chốt trước (đúng yêu cầu đề cương).

## 1. Từ tín hiệu tới điểm nhóm
Mỗi luật bật thì cộng một số điểm vào một trong 5 nhóm g ∈ {I, D, S, N, T}; mỗi nhóm bị chặn trần ở 100:

R_g = min(100, Σ điểm các luật đã bật trong nhóm g)

| Nhóm | Luật (điểm mặc định) |
|---|---|
| I – Identity | `loa_below_2` 15 · `failed_login_1` 15 · `failed_login_3` 45 · `failed_login_10` 70 (chỉ luật cao nhất) |
| D – Device | `unregistered` 50 · `unmanaged` 40 · `noncompliant` 40 · `heartbeat_stale` 15 · `heartbeat_missing` 45 · `mismatch` 60 |
| S – Session | `concurrent` 60 · `ua_changed` 25 · `high_velocity` 30 (> 25 req/10 s) · `deny_burst` 35 (≥ 5 lần 403 trong 60 s) |
| N – Network | `zone_remote` 10 · `zone_untrusted` 35 · `zone_unknown` 35 · `ip_changed` 15 · `zone_downgraded` 10 · `concurrent_ips` 50 |
| T – Temporal | `auth_age_1h` 10 · `auth_age_8h` 40 · `session_age_10h` 30 · `off_hours` 20 (mặc định tắt) |

## 2. Gộp điểm (RQ2)
- **weighted** (dạng tổng có trọng số mà đề cương nêu làm mô hình khởi tạo; giá trị w là lựa chọn thiết kế): R_raw = Σ w_g · R_g, với w mặc định I 0,20 · D 0,25 · S 0,30 · N 0,15 · T 0,10. Đề cương nêu bốn nhóm I/D/S/N; nhóm T (thời gian) là nhóm thứ năm, thêm ngoài đề cương.
- **weighted_max** (mặc định hiện tại): R_raw = min(100, max(Σ w_g · R_g, β · max_g R_g)), β = 0,8.

**Lý do (phát hiện thiết kế 1):** với tổng có trọng số thuần, một nhóm đạt 100 chỉ đóng góp 20–30 điểm. Tấn công chỉ để lại bằng chứng mạnh trong **một** nhóm (ví dụ A2: thiết bị không chứng minh được sở hữu khoá) vì thế chỉ đạt MONITOR. Thành phần β · max giữ lại bằng chứng mạnh của một nhóm mà không làm phồng các tín hiệu yếu rải rác. E3 so sánh hai cách gộp này trên cùng seed.

## 3. Làm mượt theo thời gian
- **symmetric** (EWMA dạng chuẩn; đề cương không quy định cách làm mượt): R_t = α · R_raw + (1 − α) · R_{t−1}, α = 0,6.
- **asymmetric** (mặc định): nếu R_raw ≥ R_{t−1} thì R_t = R_raw (tăng ngay); ngược lại dùng EWMA (giảm từ từ).

**Lý do (phát hiện thiết kế 2):** EWMA đối xứng kéo bước nhảy của A2 từ 48 xuống 28,8, tức là dưới ngưỡng step-up. Kẻ tấn công được hưởng "quán tính" của phiên sạch trước đó. Bản bất đối xứng giữ ưu điểm chống dao động khi rủi ro giảm, nhưng không trì hoãn phản ứng khi rủi ro tăng. Bản đối xứng được giữ làm biến thể trong E3.

## 4. Critical override (bỏ qua làm mượt, R_t = 100)
- `session_revoked`: sid đã nằm trong deny-list.
- `token_replay_confirmed`: cùng `sid` được dùng từ ≥ 2 ngữ cảnh **chồng lấn thời gian**, và ngữ cảnh đó khác thiết bị đã gắn hoặc khác IP. Đây là bằng chứng gần như chắc chắn, nên không cần cộng dồn.

## 5. Rủi ro theo tài nguyên
OPA tính R_eff = min(100, R_t + k · S), với k = 10 và S là sensitivity (public 0, internal 1, sensitive 2, admin 3). Cùng một phiên có thể được vào `public` nhưng bị hỏi MFA ở `sensitive`. Đó là tính tương xứng.

## 6. Giải thích
Mỗi lần đánh giá trả về danh sách `contributions` (`rule`, `group`, `value`, `points`), điểm từng nhóm, R_raw, R_t, override, và một câu tóm tắt dạng `risk=48.0 (raw 48.0; D.mismatch=+60, N.zone_untrusted=+35, ...)`. ADS ghi câu này cùng `reasons[]` của OPA vào audit; dashboard `tw-session` hiển thị chúng theo từng request.

## 7. Giới hạn đã biết
- Điểm do người thiết kế đặt dựa trên lập luận, không học từ dữ liệu thật. E3 chỉ cho biết kết quả nhạy với chúng tới mức nào; nó không chứng minh đây là bộ điểm tối ưu.
- Mã độc chạy **trong** phiên hợp lệ, trên thiết bị hợp lệ, với tốc độ như người (A8), không để lại tín hiệu nào trong tập được phép thu. Kết quả này được báo cáo nguyên trạng.
- Off-hours mặc định tắt vì phụ thuộc lịch làm việc của tổ chức.
