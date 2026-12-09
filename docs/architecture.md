# Kiến trúc TrustWatch

## Ánh xạ NIST SP 800-207
| Vai trò NIST | Thành phần | Mã nguồn |
|---|---|---|
| Identity / PIP-Identity | Keycloak 26 (realm `trustwatch`), events LOGIN/LOGIN_ERROR, LoA1/LoA2 qua ACR | `deploy/keycloak/` |
| PEP | Nginx `auth_request` | `deploy/nginx/nginx.conf` |
| PE – quyết định | OPA `trustwatch.authz` (RBAC ở chế độ A; ABAC + dải rủi ro ở chế độ B) | `deploy/opa/bundle/` |
| PE – tính rủi ro | `risk-engine` | `services/risk-engine/` |
| PA | `ads` (điều phối) + `session-controller` (hạn chế, thu hồi) | `services/ads/`, `services/session-controller/` |
| PIP-Device / Network / Session | `device-service` + agent, zone theo CIDR, telemetry phiên trong Redis | `services/device-service/`, `libs/twcommon/` |
| Resource | `demo-app` (chỉ có trên mạng internal) | `services/demo-app/` |
| Audit | `audit-collector` → Postgres, Prometheus, Grafana | `services/audit-collector/`, `deploy/grafana/` |

## Ranh giới tin cậy và mạng
- `internal` (Docker `internal: true`): gồm ADS, OPA, Redis, Postgres, demo-app. Không có port publish, không có đường ra ngoài.
- Vùng client: `net_trusted` 10.10.0.0/16 (TRUSTED_LAB), `net_remote` 172.16.0.0/16 (REMOTE), `net_untrusted` 192.168.50.0/24 (UNTRUSTED).
- Chỉ **PEP** và **Keycloak** nằm đồng thời ở vùng client và mạng internal. Test `test_resource_not_reachable_bypassing_pep` kiểm chứng rằng không có đường vào tài nguyên mà bỏ qua PEP.
- Vùng mạng được xác định từ IP nguồn thật (`$remote_addr`). Hệ thống không tin header X-Forwarded-For.

## Luồng một request
1. Client gửi request với `Authorization: Bearer <JWT>` (ở chế độ B kèm `X-Device-Id` và `X-Device-Proof`) tới PEP.
2. PEP chặn đường dẫn mã hoá hoặc có `../` (trả 400), rồi gửi subrequest `/_authz` tới ADS.
3. ADS kiểm chữ ký JWT (JWKS), `iss`, `aud=trustwatch-api`, `exp`, rồi xác định tài nguyên theo prefix dài nhất trên path đã chuẩn hoá.
4. ADS gửi input `{subject, resource, context}` tới OPA và nhận `{decision, reasons[]}`.
5. ADS ghi audit (`ads-decisions.jsonl`), sau đó trả mã 200/401/403 kèm `X-TW-Decision` và `X-TW-Reasons`.
6. PEP thực thi quyết định, ghi log riêng (`pep-access.jsonl`, nối với audit qua `request_id`), xoá header `Authorization` và gắn `X-TW-User` trước khi chuyển tới tài nguyên.

Nhờ có hai log nối với nhau qua `request_id`, có thể chứng minh một quyết định đã **được thực thi tại PEP**, chứ không chỉ được ghi nhận ở phía quyết định (đây là yêu cầu của đề cương).

## Ánh xạ quyết định sang HTTP
| Quyết định | PEP |
|---|---|
| ALLOW, MONITOR | 200, chuyển tiếp tới tài nguyên |
| STEP_UP | 401 + `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="gold"` (RFC 9470) |
| REVOKE, token lỗi | 401 |
| DENY, RESTRICT | 403 |
| OPA lỗi | 403 (fail-closed) |

## Ghi chú cấu hình lab (lệch so với production, có chủ đích)
- `otpPolicyCodeReusable=true`: cho phép simulator đăng nhập lặp lại trong cùng một cửa sổ 30 s.
- `bruteForceProtected=false`: để kịch bản A1 đo được khả năng phát hiện của Risk Engine, không bị chặn sớm bởi lockout của Keycloak. Sẽ thảo luận điểm này trong phần giới hạn.
- Dùng HTTP, không TLS (lab cô lập). TLS bằng mkcert là việc tùy chọn.
