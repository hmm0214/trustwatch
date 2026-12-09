# Giao thức thực nghiệm

Đề cương yêu cầu chốt kịch bản, số lần lặp, mẫu số và mốc thời gian **trước** khi chạy chính thức. Trạng thái: **chưa đóng băng**. Khi đóng băng, commit hash được ghi vào mục 8. Từ thời điểm đó, mọi thay đổi về mô hình, policy hay kịch bản phải ghi thành "sai lệch so với protocol" trong luận văn.

## 1. Câu hỏi nghiên cứu
Nguyên văn đề cương đã duyệt (27D1-KL-CNTT01):

- **RQ1 – Hiệu quả an ninh:** Một hệ thống Zero Trust sử dụng nhiều tín hiệu ngữ cảnh có phát hiện và ngăn chặn session hijacking/token replay hiệu quả hơn mô hình xác thực một lần kết hợp MFA truyền thống hay không?
- **RQ2 – Risk Engine:** Làm thế nào kết hợp Identity, Device, Session Behavior và Network Context thành Risk Score có thể giải thích được, đồng thời hạn chế False Positive?
- **RQ3 – Security-Usability-Performance Trade-off:** Tần suất tái đánh giá và ngưỡng Risk Score ảnh hưởng như thế nào đến khả năng phát hiện tấn công, độ trễ hệ thống và số lần người dùng bị yêu cầu MFA không cần thiết?

Cách đo trong khoá luận:
- RQ1: chế độ A (xác thực một lần + MFA lúc đăng nhập + RBAC, tin tới khi hết hạn) so với chế độ B (đánh giá lại liên tục dựa trên rủi ro) và đối chứng B+ (B nhưng MFA lúc đăng nhập như A); session hijacking (A2, A4) và token replay (A3) báo cáo riêng, cùng các kịch bản tấn công khác; đo kèm gián đoạn và số lần hỏi MFA của phiên hợp lệ (E2).
- RQ2: so sánh hai cách gộp (`weighted`, `weighted_max`), hai kiểu làm mượt, trọng số; ROC/AUC; bỏ từng nhóm tín hiệu; mọi quyết định kèm danh sách luật đóng góp; False Positive = phiên hợp lệ bị gián đoạn và báo động nhầm (E3 sweep, roc, ablation; E4).
- RQ3: ngưỡng Risk Score (sweep s, E3) và tần suất tái đánh giá (chiến lược S1–S5, E3 strategies) đối chiếu với tỉ lệ phát hiện/ngăn chặn, MTTD/MTTE, độ trễ ADS và phía client, CPU/RAM (test tải RQ3), và số lần step-up do rủi ro trên phiên hợp lệ (MFA không cần thiết).

### Giả thuyết (chốt cùng protocol; Chương 5 báo chấp nhận hay bác bỏ)
- **H1 (RQ1):** Prevention@PEP của B cao hơn A (McNemar chính xác, α = 0,05), trong khi FPR gián đoạn của B không cao hơn A và số lần hỏi MFA/100 phiên của B không cao hơn A.
- **H2 (RQ2):** cách gộp điểm và kiểu làm mượt ảnh hưởng tới kết quả nhiều hơn trọng số từng nhóm; cụ thể AUC (đường ROC theo ngưỡng s) của `weighted_max` cao hơn `weighted`.
- **H3 (RQ3):** Prevention của S5 không thấp hơn S1 quá 5 điểm phần trăm, với số lần đánh giá/phút ít hơn ít nhất 30 %.

## 2. Hai mức thực nghiệm
| Mức | Công cụ | Dùng cho | Thời gian |
|---|---|---|---|
| Logic | `experiments/run_e2.py`, `run_e3.py`: pipeline ADS thật + risk-engine + OPA thật + logic PA, fakeredis, đồng hồ giả | E2 nhiều seed, E3 sweep (tất định, nhanh) | giây mô phỏng |
| Live | `scripts/live-e2.sh`: Keycloak, PEP Nginx, ADS, OPA, Redis, PA, agent thiết bị thật; IP nguồn theo vùng | Kiểm chứng E2 mức logic; đo độ trễ và MTTE thật | giây thực |

Hai mức dùng **cùng file kịch bản** (`clients/simulator/scenarios/*.yaml`). Số liệu của hai mức được báo cáo riêng, không gộp.

## 3. Kịch bản
- **Tấn công (10):** A1 brute-force rồi đăng nhập (ĐC-1); A2 token bị đánh cắp dùng từ thiết bị/mạng khác (ĐC-2); A3 replay đồng thời (ĐC-3); A4 chiếm phiên giữa chừng + quét đường dẫn (ĐC-2); A5 posture xấu đi giữa phiên (ĐC-4); A5b agent bị tắt (ĐC-4); A6 mã độc quét và cào dữ liệu ở tốc độ máy (ĐC-5); A7 vào admin từ thiết bị cá nhân không quản lý (ĐC-5); A8 rút dữ liệu chậm từ chính thiết bị hợp lệ (**giới hạn đã biết, giữ nguyên**); A9 lộ mật khẩu (phishing), kẻ tấn công tự đăng nhập từ máy và mạng của mình, không có OTP (ĐC-1; kiểm tra điểm yếu của ADR-1).
- **Hợp lệ (11):** B1 đổi mạng; B2 trình duyệt cập nhật; B3 mất heartbeat ngắn; B4 tốc độ cao hợp lệ; B5 thiết bị mới enroll; B6 phiên dài nhiều giờ; B7 làm việc từ xa cần MFA; B8 duyệt web bình thường; B9 gõ sai mật khẩu 1–3 lần; B10 Wi-Fi khách sạn; B11 hai thiết bị, hai phiên song song.
- **Tham số ngẫu nhiên** sinh từ `(scenario_id, seed)`, nên cùng seed cho cùng tham số ở mọi chế độ và cấu hình. Đây là thiết kế **ghép cặp**.

## 4. Chỉ số (định nghĩa trong `experiments/twexp/metrics.py`)
- **Phát hiện (ADR):** sau `attack_start`, có bằng chứng hệ thống đã nhận ra phiên bị tấn công: R_t ≥ ngưỡng monitor (hoặc override), quyết định khác ALLOW vì lý do rủi ro/thiết bị/phiên, hành động PA, hoặc MFA thất bại lúc đăng nhập. Các từ chối thuần RBAC/LoA không tính là phát hiện.
- **Ngăn chặn (Prevention@PEP):** **mọi** request mục tiêu (`objective: true`) của kẻ tấn công đều bị PEP từ chối. Một dòng log REVOKE không đủ; phải có request bị chặn.
- **MTTD / MTTE:** từ `attack_start` tới lần phát hiện đầu tiên / lần thực thi đầu tiên (request mục tiêu bị chặn, hoặc REVOKE/RESTRICT được áp).
- **Leakage:** số request mục tiêu được cho qua.
- **FPR gián đoạn:** phiên hợp lệ có request bị từ chối sau khi đã hoàn thành step-up, hoặc bị REVOKE/RESTRICT.
- **False alarm:** phiên hợp lệ có R_t ≥ ngưỡng monitor tại bất kỳ thời điểm nào.
- **Friction:** số lần hỏi MFA trên 100 phiên hợp lệ, **gồm cả MFA lúc đăng nhập** (chế độ A luôn có). Tách riêng step-up do rủi ro (`risk:step_up_band`).
- **Chi phí:** số lần đánh giá rủi ro trên mỗi phút phiên; ở mức live thêm độ trễ ADS p50/p95/p99 (từ audit) và CPU/RAM.

## 5. Mẫu số và số lần lặp
- **E2 logic:** 30 seed mỗi kịch bản tấn công, 50 seed mỗi kịch bản hợp lệ, ở A, B và B+ (S5). Tổng 300 lần chạy tấn công và 550 phiên hợp lệ mỗi chế độ. **B+** = chính sách và tái đánh giá của B nhưng MFA ở mọi lần đăng nhập như A; so sánh chính cho RQ1 về an toàn là **A so với B+** (cùng chính sách MFA lúc đăng nhập), còn B so với B+ đo riêng tác động của ADR-1 lên trải nghiệm.
- **E2 live:** 5 seed mỗi kịch bản và mỗi chế độ A, B, B+ (bỏ B6 vì quá dài; B6 chỉ chạy ở mức logic), `--fast`.
- **E3 sweep:** cách gộp {weighted, weighted_max} × làm mượt {đối xứng, bất đối xứng} × α {0,2; 0,4; 0,6; 0,8} × mức ngưỡng s {40, 45, 50, 55, 60}, cộng 4 bộ trọng số (thay từng bộ một), 10 seed.
- **E3 strategies:** S1–S5 × 20 kịch bản × 20 seed (logic). Ở mức live, đo MTTE và độ trễ cho S1, S4, S5.
- **E4 (thiếu dữ liệu):** B3, A5b với độ dài mất heartbeat 10–180 s (sweep tham số `silence`/`gap`).
- **E4b (ngưỡng MISSING):** `heartbeat_missing_s` ∈ {20, 30, 45, 60, 90} × độ dài mất heartbeat g ∈ {10, 20, 30, 45, 60, 90, 120} s, A5b và B3s (B3 với bob, LoA2, đọc `sensitive`), 20 seed, so sánh hành động `deny` và `step_up`.

## 6. Thống kê
- Tỉ lệ: khoảng tin cậy Wilson 95 %.
- A so với B: McNemar chính xác trên các cặp cùng (kịch bản, seed); kèm Fisher chính xác cho bảng gộp.
- Thời gian: trung vị kèm CI 95 % bằng percentile bootstrap (2000 lần lấy mẫu, seed cố định).
- Không chọn cấu hình "tốt nhất" rồi báo cáo kết quả trên chính tập đã dùng để chọn. Cấu hình mặc định được cố định trước. Sweep chỉ dùng để mô tả độ nhạy và mặt Pareto.

## 7. Mối đe doạ tới tính hợp lệ (ghi trong luận văn)
- **Tính vòng tròn:** kịch bản và mô hình do cùng một người thiết kế. Giảm bằng cách giữ kịch bản khó (A8), kịch bản hợp lệ "ồn" (B9–B11), và chốt protocol trước khi chạy chính thức.
- **Mô phỏng ≠ thực tế:** người dùng và kẻ tấn công là script; vùng mạng là mạng Docker; agent tự báo posture.
- **Một máy:** độ trễ đo trên một VM; không đại diện cho triển khai phân tán.

## 8. Chốt
- [ ] Duyệt mục 5–6.
- [ ] Commit hash chốt: `________`.
