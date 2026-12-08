# Mô hình mối đe doạ

## 1. Tài sản và ranh giới tin cậy
- **Tài sản:** dữ liệu của demo-app theo 4 mức sensitivity (public 0, internal 1, sensitive 2, admin 3), phiên đăng nhập (SSO session của Keycloak, `sid`), access token (JWT, 5 phút) và refresh token.
- **Ranh giới:** client chỉ đi qua PEP (Nginx). demo-app, OPA, Redis, Postgres, risk-engine và session-controller nằm trên mạng `internal` (Docker `internal: true`). Test `test_resource_not_reachable_bypassing_pep` chứng minh client không gọi thẳng được app.
- **Thành phần được tin cậy (TCB):** Keycloak, PEP, ADS, OPA, Risk Engine, PA, Redis, device-service, và registry thiết bị.

## 2. Kẻ tấn công trong phạm vi

| Mã | Khả năng | Kịch bản | Cơ chế chống |
|---|---|---|---|
| T1 | Biết hoặc đoán được mật khẩu, **không** có yếu tố thứ hai | A1, A9 | Chế độ A: MFA lúc đăng nhập. Chế độ B: lần sai trước đó làm tăng rủi ro định danh, cộng LoA tối thiểu của tài nguyên, dẫn tới step-up mà kẻ tấn công không qua được; đăng nhập từ máy lạ thì ADR-8 đòi MFA cho mọi tài nguyên trên public |
| T2 | Lấy được bearer token (XSS, máy bị nhiễm, log lộ token), dùng từ thiết bị/mạng khác | A2, A4 | Proof sở hữu thiết bị (HMAC) thất bại nên tính là device mismatch; thêm đổi vùng mạng/UA; dẫn tới STEP_UP, RESTRICT hoặc REVOKE |
| T3 | Phát lại token trong khi nạn nhân vẫn đang dùng | A3 | Phát hiện ngữ cảnh chồng lấn thời gian, dẫn tới override `token_replay_confirmed`; REVOKE, deny-list, và xoá phiên Keycloak |
| T4 | Làm suy giảm thiết bị (tắt firewall, tắt agent) | A5, A5b | ABAC: compliant/heartbeat cho sensitivity ≥ 2 (heartbeat MISSING đòi MFA sau lúc im lặng, ADR-7); quét heartbeat (S5) |
| T5 | Mã độc chạy trong phiên hợp lệ, gửi request tự động | A6 | Tốc độ request + chuỗi 403, dẫn tới RESTRICT (chỉ public) + STEP_UP mà mã độc không trả lời được (ADR-3) |
| T6 | Người trong tổ chức có đủ thông tin đăng nhập nhưng dùng thiết bị không được quản lý | A7 | ABAC `managed` cho sensitive/admin |
| T7 | Mã độc trong phiên hợp lệ, tốc độ như người | A8 | **Không chống được** với tập tín hiệu hiện có (giới hạn, xem §4) |

## 3. Ngoài phạm vi (và lý do)
- Chiếm quyền Keycloak, PEP, OPA, Redis, hoặc máy chủ chạy Docker (TCB).
- Kẻ tấn công lấy được **cả** token **và** secret thiết bị (tương đương chiếm hoàn toàn thiết bị). Proof HMAC là phương án lab thay cho chứng chỉ thiết bị mTLS hoặc DPoP có khoá trong TPM; ngoài lab, khoá phải không xuất ra được.
- Agent tự báo posture sai (agent bị kiểm soát). Ngoài lab, cần attestation (TPM, MDM).
- Tấn công lên chính trình duyệt (XSS, CSRF) và DoS, ngoài việc fail-closed.
- Sinh trắc học hành vi bàn phím/chuột và kiểm tra nội dung request: bị loại theo đề cương.

## 4. Giới hạn đã biết của thiết kế hiện tại
- **Proof thiết bị không có nonce:** proof có thể bị phát lại trong ±30 s cho cùng (method, path). Kẻ đọc được một request (có token và proof) có thể lặp lại đúng request đó trong 30 s. Hướng khắc phục: nonce dùng một lần lưu trong Redis, hoặc DPoP (RFC 9449) với `jti`.
- **A8:** không có tín hiệu nào phân biệt được mã độc chậm với người dùng thật. Sweep E3 cho thấy hạ ngưỡng xuống s = 40 bắt được A8, nhưng 36 % phiên hợp lệ bị báo động. Hướng mở: hồ sơ hành vi theo từng người dùng (ngoài phạm vi đề cương).
- **Đăng nhập LoA1 ở chế độ B:** kẻ có mật khẩu đăng nhập được ở LoA1 (đánh đổi có chủ đích của ADR-1). Từ máy của chính kẻ tấn công (A9), ADR-8 bắt MFA cho mọi tài nguyên trên public vì thiết bị chưa đăng ký. Còn hở: kẻ có mật khẩu **và** dùng một thiết bị đã đăng ký của nạn nhân (gần với A8, tức máy nạn nhân đã bị chiếm), chỉ vào được public và internal tới khi rủi ro tăng.
- **Vùng mạng theo CIDR** chỉ đúng trong lab; ngoài thực tế cần ASN/GeoIP và danh sách VPN.

## 5. Đối chiếu NIST SP 800-207
PEP là Nginx `auth_request`. PDP gồm PE (Risk Engine + OPA) và PA (Session Controller). PIP gồm Keycloak events, device-service và telemetry phiên. Luồng tái đánh giá liên tục (S1–S5) hiện thực nguyên lý "mọi truy cập được quyết định theo từng phiên, dựa trên trạng thái động".
