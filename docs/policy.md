# Chính sách truy cập (OPA) và các quyết định thiết kế (ADR)

Policy nằm ở `deploy/opa/bundle/trustwatch/`: `authz.rego` là quyết định cho từng request, `session.rego` là hành động cấp phiên do PA dùng, `data.json` chứa catalogue tài nguyên, ngưỡng và yêu cầu ABAC. OPA **không** tự tính rủi ro: nó nhận R_t từ Risk Engine và chỉ áp luật. Mọi luật đều có `opa test` (38 test), và bundle sạch với `opa check --strict`.

## 1. Thứ tự đánh giá cho mỗi request (rủi ro nặng nhất thắng)

| # | Điều kiện | Quyết định | HTTP tại PEP | Hành động phiên |
|---|---|---|---|---|
| 1 | Tài nguyên lạ, chưa đăng nhập, sai role, hoặc (chế độ B) vi phạm ABAC thiết bị: unmanaged / noncompliant / không có thiết bị gắn với phiên (heartbeat NONE) với tài nguyên yêu cầu | DENY | 403 (401 nếu chưa đăng nhập) | – |
| 2 | sid trong deny-list, critical override, hoặc R_t ≥ revoke (85) | REVOKE | 401 | revoke |
| 3 | Phiên đang bị hạn chế (R_t ≥ restrict 70 hoặc cờ `tw:restricted`) và tài nguyên ≤ trần (0 = public) **hoặc** step-up còn mới và ràng buộc phiên còn nguyên, và không có từ chối theo R_eff | RESTRICT (cho qua) | 200 | restrict |
| 3b | Phiên đang bị hạn chế, vượt trần | STEP_UP | 401 + `insufficient_user_authentication` | restrict |
| 4 | R_eff ≥ restrict (70) | DENY (riêng request này) | 403 | – |
| 5 | LoA thấp hơn `min_loa` của tài nguyên; thiết bị chưa đăng ký đọc tài nguyên trên public mà phiên chưa LoA2 còn ràng buộc (ADR-8); R_eff ≥ step_up (50) mà không có step-up còn mới; hoặc heartbeat MISSING với tài nguyên yêu cầu mà chưa có MFA sau lúc thiết bị im lặng (ADR-7) | STEP_UP | 401, `acr_values="gold"`, `max_age=0` (RFC 9470) | – |
| 6 | R_eff ≥ monitor (30) | MONITOR (cho qua, gắn cờ) | 200 | – |
| 7 | Còn lại | ALLOW | 200 | – |

"Step-up còn mới" nghĩa là LoA = 2, `auth_age` ≤ 300 s, và `binding_broken` = false. `binding_broken` gồm device mismatch, đổi User-Agent, hoặc dùng đồng thời.

Ở chế độ A (baseline), chỉ có hàng 1 (phần RBAC) và hàng 7. Token hợp lệ thì được vào cho tới khi hết hạn.

## 2. Hành động cấp phiên (`session.rego`)
PA dùng khi Risk Engine chấm lại một phiên ngoài request (theo event, định kỳ, hoặc quét heartbeat): override hoặc R_t ≥ 85 thì revoke; R_t ≥ 70 thì restrict. Hành động này không phụ thuộc tài nguyên.

Hiệu lực được kiểm chứng bằng request thăm dò (probe) bị PEP chặn, không chỉ bằng dòng log.

## 3. ADR

### ADR-1: Chế độ B đăng nhập ở LoA1, MFA thích ứng; chế độ A luôn MFA
- **Bối cảnh:** đề cương so sánh "xác thực một lần, tin tới khi hết hạn" với "xác thực liên tục". Nếu chế độ B cũng bắt MFA mỗi lần đăng nhập, ta không thấy được lợi ích về trải nghiệm.
- **Quyết định:** B đăng nhập bằng mật khẩu (`acr=silver`) và yêu cầu `gold` khi (a) tài nguyên có `min_loa = 2` (sensitive, admin), (b) R_eff vào dải step-up, hoặc (c) phiên bị hạn chế. Step-up dùng lại phiên SSO, nên giữ nguyên `sid` (test `tests/test_loa.py`).
- **Hệ quả:** phải đo **friction** (số lần hỏi MFA trên 100 phiên hợp lệ, gồm cả MFA lúc đăng nhập) bên cạnh ADR/FPR. Đổi lại, kẻ chỉ có mật khẩu đăng nhập được ở LoA1. Điều đó được bù bằng: tài nguyên nhạy cảm vẫn cần LoA2, và lần đăng nhập sai trước đó làm tăng rủi ro (A1). Kết quả: A 110 so với B 26 lần hỏi MFA trên 100 phiên trên hệ thống thật (E2 live 09/12; mức logic 109 so với 27,8), với cùng tỉ lệ ngăn chặn A1 (100 %). Khác biệt này phần lớn do chính quyết định này (A tính MFA ở mọi lần đăng nhập), nên không dùng nó làm bằng chứng cho đánh giá liên tục; so sánh công bằng dùng chế độ B+ (ADR-8). Điểm yếu "kẻ chỉ có mật khẩu" được thử bằng A9 và vá bằng ADR-8.
- **Căn cứ:** NIST SP 800-207 (quyết định động theo ngữ cảnh), NIST SP 800-63B (AAL theo rủi ro), RFC 9470 (step-up challenge).

### ADR-2: REVOKE chỉ dựa trên R_t, không dựa trên R_eff
- **Bối cảnh:** R_eff = R_t + k · S tăng chỉ vì tài nguyên nhạy cảm.
- **Quyết định:** chỉ rủi ro của **phiên** (R_t, hoặc override) mới được thu hồi cả phiên. R_eff cao chỉ dẫn tới DENY hoặc STEP_UP cho request đó.
- **Hệ quả:** người dùng hợp lệ chạm vào tài nguyên nhạy cảm không bị đá khỏi phiên (nguyên tắc tương xứng, giảm FPR). Test OPA `test_high_eff_risk_denies_request_only`.

### ADR-3: RESTRICT = chỉ public cho tới khi step-up còn mới và còn ràng buộc (phát hiện thiết kế 7)
- **Bối cảnh:** bản đầu cho phiên bị hạn chế truy cập tới sensitivity 1 và trả 403 khi vượt trần. Mô phỏng A6 cho thấy mã độc vẫn cào được dữ liệu `internal` sau khi đã bị hạn chế, còn người dùng thật nhận 403 mà không có cách nào tự gỡ.
- **Quyết định:** trần = 0. Vượt trần thì trả STEP_UP (401) thay vì 403. Step-up còn mới (≤ 300 s), với ràng buộc phiên còn nguyên và không có từ chối theo R_eff, thì gỡ hạn chế. PA cũng xoá cờ khi thấy event `acr_changed`.
- **Hệ quả:** người dùng thật phục hồi được bằng MFA; kẻ trộm token hay mã độc không có yếu tố thứ hai thì không. Sau thay đổi, chế độ B ngăn được 8/9 kịch bản tấn công ở mức logic (bộ kịch bản lúc đó, trước khi có A9; hiện là 9/10); ngoại lệ là A8 (xem risk-model §7).

### ADR-4: Fail-closed
OPA lỗi hoặc không trả lời thì DENY (`pdp:unavailable`). PA không gọi được khi cần REVOKE thì ADS tự ghi deny-list vào Redis, để PEP vẫn chặn được request kế tiếp.

### ADR-5: Thiếu dữ liệu ≠ tấn công
Heartbeat STALE chỉ cộng 15 điểm. MISSING cộng 45 điểm và đòi MFA lại cho tài nguyên có yêu cầu heartbeat (sensitivity ≥ 2, xem ADR-7), nhưng không bao giờ REVOKE. Lý do: agent tắt, máy ngủ hay mất mạng là chuyện thường ngày; nếu thu hồi phiên thì tỉ lệ FP sẽ không chấp nhận được (B3).

### ADR-6: Cửa sổ "MFA còn mới" chỉ áp dụng khi ràng buộc phiên còn nguyên (phát hiện thiết kế 4)
Miễn dải step-up trong 300 s sau MFA là hợp lý cho người dùng thật. Nhưng nếu không kiểm ràng buộc, kẻ tấn công lấy được token vừa MFA sẽ được miễn luôn. Vì vậy chỉ miễn khi `binding_broken` = false.

### ADR-7: Heartbeat MISSING với tài nguyên nhạy cảm thì đòi MFA lại, không chặn cứng (E4b)
- **Bối cảnh:** E4 tìm ra cửa sổ mù bằng đúng ngưỡng `heartbeat_missing_s` (lúc đó 60 s, nay 30 s). E4b quét ngưỡng này (20–90 s) với cả hai phía cùng đọc `sensitive`: A5b (mã độc tắt agent) và B3s (laptop của bob ngủ rồi làm việc tiếp). Khi heartbeat MISSING dẫn tới DENY, cửa sổ mù của kẻ tấn công và khoảng chịu đựng của người dùng thật luôn trùng nhau (cùng một tín hiệu), nên chỉnh ngưỡng chỉ dời điểm đánh đổi: ngưỡng T thì người dùng mất heartbeat lâu hơn T bị chặn 100 %.
- **Quyết định:** heartbeat MISSING với tài nguyên có yêu cầu heartbeat dẫn tới STEP_UP (`policy.heartbeat_missing_action = "step_up"`). Chỉ một lần MFA **sau** lúc thiết bị im lặng (`auth_age_s < heartbeat_age_s`) và trong ngữ cảnh còn ràng buộc (`binding_broken` = false) mới gỡ được. MFA trước lúc im lặng, dù còn "mới" theo ADR-6, không tính. Thiết bị không gắn với phiên (NONE) vẫn bị DENY.
- **Hệ quả:** ở mọi ngưỡng 20–90 s, kẻ tấn công bị chặn y như khi DENY (không có yếu tố thứ hai), còn người dùng thật không bị chặn lần nào ở mọi độ dài mất heartbeat tới 120 s; cái giá là một lần nhập OTP khi mất heartbeat lâu hơn ngưỡng. Cùng nguyên tắc với ADR-3. E2 mức logic chạy lại với mặc định mới cho kết quả giống hệt từng ô số (không kịch bản E2 nào chạm tới nhánh này). Test OPA: `test_mfa_before_silence_does_not_count`, `test_mfa_after_silence_answers_the_step_up`.
- **Ngưỡng (chốt 09/12):** `heartbeat_missing_s` = 30 s, tức 6 heartbeat liên tiếp không tới (agent gửi 5 s một lần), gấp đôi mức STALE 15 s để mạng chập chờn ngắn (chuyển Wi-Fi, VPN nối lại) chưa bị hỏi MFA. Cửa sổ mù của A5b giảm từ ≤ 50 s xuống ≤ 20 s (E4, `experiments/results/e4-heartbeat-20261209`). E2 mức logic chạy lại (`experiments/results/e2-logic-20261209`): tỉ lệ ngăn chặn và FPR không đổi; MTTE của A5b giảm từ 62,8 s xuống 32,8 s; B3 bị gắn cờ MONITOR 26 % (13/50, trước là 0 %), không bị chặn hay hỏi MFA; báo động nhầm của toàn bộ kịch bản lành tính tăng từ 4 % lên 6 %. Lần trước giữ 60 s chỉ vì chưa đo; cái giá của 30 s chỉ là cờ MONITOR với người đọc `internal` và một lần OTP với người đọc `sensitive`.

### ADR-8: Thiết bị chưa đăng ký cần MFA cho mọi tài nguyên trên public (A9)
- **Bối cảnh:** ADR-1 cho chế độ B đăng nhập ở LoA1, nên kẻ có mật khẩu (phishing) mà không có OTP đăng nhập được. Kịch bản A9 thử đúng điểm yếu này: kẻ tấn công đăng nhập từ máy và mạng của mình rồi đọc `internal`. Trước ADR-8, B chặn được A9 ở mọi seed, nhưng chỉ vì R_t = 40 (thiết bị chưa đăng ký, 0,8 × 50) cộng 10 × sensitivity thành R_eff = 50, **đúng bằng** dải step-up. Không có biên an toàn: nâng dải step-up lên 1 điểm là B để lọt.
- **Quyết định:** ở chế độ B, request từ thiết bị chưa đăng ký tới tài nguyên sensitivity ≥ 1 bị STEP_UP (`device:unregistered_needs_mfa`) trừ khi phiên đã LoA2 và ràng buộc còn nguyên (`binding_broken` = false). Đây là luật ABAC, không phụ thuộc điểm rủi ro.
- **Hệ quả:** A9 bị chặn bằng một luật chủ đích chứ không nhờ phép cộng chạm ngưỡng. Người dùng thật trên thiết bị mới chưa đăng ký trả một lần MFA (trả lời được); thiết bị mới đã đăng ký (B5) không bị ảnh hưởng. E2 mức logic chạy lại: mọi kịch bản cũ cho kết quả giống hệt từng ô ở chế độ B; A9 bị chặn 30/30 ở cả A, B và B+. Test: `test_unregistered_device_*` (OPA), `test_a9_stolen_password_from_attacker_machine` (logic).
- **So sánh công bằng (chế độ B+):** vì A bắt MFA ở mọi lần đăng nhập, số lần hỏi MFA thiên vị B theo thiết kế. E2 thêm chế độ B+ = chính sách và tái đánh giá của B nhưng bắt MFA lúc đăng nhập như A. A so với B+ tách phần đóng góp của đánh giá liên tục khỏi lựa chọn MFA lúc đăng nhập: cùng gánh nặng MFA lúc đăng nhập (110 lần trên 100 phiên trên hệ thống thật, 109 ở mức logic), B+ chặn 90 % so với 20 % của A (live 45/50 so với 10/50, McNemar p = 5,8·10⁻¹¹), không gián đoạn phiên hợp lệ nào và không thêm lần hỏi MFA nào (0 step-up trên 100 phiên hợp lệ). B so với B+ cho thấy ADR-1 chỉ đổi trải nghiệm (26 so với 110 lần hỏi MFA trên hệ thống thật; 27,8 so với 109 ở mức logic), không đổi an toàn.

