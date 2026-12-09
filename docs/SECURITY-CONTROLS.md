# HV Travel — Danh mục biện pháp bảo mật & kịch bản demo

> Tổng hợp **toàn bộ** biện pháp bảo mật đang chạy trong dự án (Node.js / Express / MongoDB), ánh xạ **OWASP Top 10 (2021)**,
> kèm *file mã nguồn* và *cách demo* từng mục. Mọi mục ở đây đều có test tự động: `npm test` (73 test) · `npm run lint`.

**Ký hiệu:** 🆕 = bổ sung trong đợt rà soát này · ✅ = đã có từ trước (được giữ/gia cố).

---

## 0. Tóm tắt nhanh để trình bày (2 phút)

| Nhóm | Số biện pháp | Điểm nhấn khi demo |
|---|---|---|
| Xác thực & tài khoản | 16 | 2FA TOTP (QR **hoặc khóa nhập tay**), mật khẩu bị lộ (HIBP), khóa theo (TK+IP), cảnh báo thiết bị mới |
| Đăng ký & email | 7 | OTP email bắt buộc, chặn 10.829 tên miền email tạm, kiểm tra MX |
| Kiểm soát truy cập | 6 | RBAC 4 vai trò, chống IDOR bằng token HMAC có hạn |
| Chống tấn công web | 10 | CSP nonce (không `unsafe-inline`), WAF, NoSQL sanitize, CSRF, SRI |
| Chống bot / cào dữ liệu | 8 | Token API gắn IP, honeypot (link bẫy + ô ẩn), rate limit tìm kiếm |
| Thanh toán | 9 | QR MoMo / ZaloPay / VietQR, ký & xác minh HMAC, đối soát số tiền phía server |
| Mật mã & bí mật | 6 | HKDF tách khóa theo mục đích, AES-256-GCM, JWT ghim thuật toán |
| Giám sát & toàn vẹn | 7 | Nhật ký ký HMAC (phát hiện sửa DB), báo cáo vi phạm CSP, SIEM |
| Quyền riêng tư (NĐ 13/2023) | 4 | Tải dữ liệu cá nhân, yêu cầu xóa TK 30 ngày, che IP |
| Hạ tầng & chuỗi cung ứng | 8 | HSTS preload, TLS ≥ 1.2 (Cloudflare), ESLint security, `npm audit` CI |

---

## 1. Xác thực & quản lý tài khoản (OWASP A07)

| # | Biện pháp | File | Cách demo |
|---|---|---|---|
| 1 | 🆕 **2FA TOTP cho khách hàng** — QR **hoặc khóa bí mật nhập tay** (chia nhóm 4 ký tự, nút sao chép, link `otpauth://` cho điện thoại) | `src/routes/customer-2fa.routes.js`, `src/views/partials/customer-2fa-card.ejs` | Portal → Hồ sơ & Bảo mật → *Bật xác thực 2 lớp* → nhập khóa vào Google Authenticator → nhập mã 6 số |
| 2 | 🆕 6 **mã dự phòng** dùng 1 lần, chỉ hiển thị 1 lần, tải `.txt`/in; chỉ lưu **hash HMAC** | `customer-2fa.routes.js` | Bật 2FA → trang mã dự phòng → đăng nhập bằng 1 mã → dùng lại mã đó bị từ chối |
| 3 | 🆕 **Chống phát lại mã TOTP** (mỗi bước 30 s chỉ dùng 1 lần, compare-and-set nguyên tử) | `customer-2fa.routes.js`, `admin/auth.routes.js` | Đăng nhập 2 lần liên tiếp cùng 1 mã → lần 2: "Mã này vừa được sử dụng" |
| 4 | 🆕 **Khóa bước 2FA 15 phút** sau 5 mã sai | idem | Nhập sai 5 lần → bị đẩy về trang đăng nhập |
| 5 | 🆕 **Khôi phục khi mất điện thoại**: OTP email (sau khi đã đúng mật khẩu) → tắt 2FA + đăng xuất mọi thiết bị + email cảnh báo | `customer-2fa.routes.js` | Trang 2FA → *Mất điện thoại và cả mã dự phòng?* |
| 6 | 🆕 Tắt 2FA / tạo lại mã dự phòng phải nhập **mật khẩu + mã 2FA** | idem | Thử tắt 2FA với mật khẩu sai |
| 7 | ✅ 2FA cho admin + 🆕 chống phát lại, khóa 5 lần sai, mã dự phòng cũ vẫn dùng được | `admin/auth.routes.js` | `/admin/login` |
| 8 | 🆕 **Chính sách mật khẩu đầy đủ**: 8–64 ký tự, ≤ 72 byte (giới hạn bcrypt), hoa/thường/số/ký tự đặc biệt, không lặp ≥ 4, không chứa mật khẩu phổ biến (bắt cả kiểu `P@ssw0rd`), email, họ tên | `src/services/passwordPolicy.js` | Trang đăng ký: checklist ✓/○ cập nhật khi gõ |
| 9 | 🆕 **Kiểm tra mật khẩu bị lộ** qua Have I Been Pwned (k-anonymity: chỉ gửi 5 ký tự đầu của SHA-1) | `src/services/breachedPassword.js` | Đăng ký với `P@ssw0rd123` → "đã xuất hiện 400.410 lần trong các vụ rò rỉ" |
| 10 | 🆕 **Khóa đăng nhập theo cặp (tài khoản + IP)**: kẻ tấn công chỉ tự khóa mình; ngưỡng toàn tài khoản 25 lần chống đoán phân tán | `src/services/loginThrottle.js` | Sai 5 lần ở máy A → máy A bị khóa, máy B vẫn đăng nhập được |
| 11 | 🆕 **Chống dò tài khoản**: thông báo lỗi giống hệt; luôn chạy bcrypt (hash giả) → thời gian phản hồi như nhau; đăng ký trùng email không lộ | `loginThrottle.js`, `customer.routes.js` | So sánh thông báo lỗi email có/không tồn tại |
| 12 | 🆕 **Cảnh báo đăng nhập từ thiết bị mới** (email) | `src/services/accountActivity.js` | Đăng nhập bằng trình duyệt khác |
| 13 | 🆕 **Nhật ký hoạt động đăng nhập** cho khách (thiết bị, IP che 1 phần) | `customer-profile-security.ejs` | Portal → *Hoạt động đăng nhập & bảo mật* |
| 14 | 🆕 **Điểm bảo mật tài khoản /100** + checklist việc cần làm | `customer.routes.js#buildSecurityOverview` | Đầu tab Hồ sơ & Bảo mật |
| 15 | ✅ Thu hồi phiên bằng `tokenVersion` (đổi MK / bật 2FA / "Đăng xuất mọi thiết bị") | `src/middlewares/auth.js` | Đổi mật khẩu → phiên ở trình duyệt khác bị đăng xuất |
| 16 | ✅ Admin: MK > 12 ký tự, xoay vòng 90 ngày, cấm dùng lại 5 MK gần nhất, bắt buộc 2FA | `passwordPolicy.js`, `admin/account.routes.js` | Trung tâm Bảo mật → Chính sách |

## 2. Đăng ký & email

| # | Biện pháp | File | Cách demo |
|---|---|---|---|
| 17 | 🆕 **OTP email bắt buộc** khi đăng ký; tài khoản chỉ được tạo sau khi xác minh; OTP 10 phút, 5 lần sai, dùng 1 lần (nguyên tử) | `customer.routes.js`, `src/services/emailOtpService.js` | Đăng ký → trang nhập mã |
| 18 | 🆕 **Chặn email tạm / dùng 1 lần**: 10.829 tên miền + tên miền con | `src/services/emailValidator.js`, `src/data/disposable-domains.json` | Đăng ký `x@yopmail.com` |
| 19 | 🆕 **Kiểm tra bản ghi MX** (tên miền phải nhận được thư; hỗ trợ null-MX RFC 7505; lỗi DNS tạm thời không chặn nhầm) | `emailValidator.js` | Đăng ký `x@tenmienbia123.vn` |
| 20 | 🆕 Chuẩn hóa email chống tạo nhiều TK (`a.b+x@gmail.com` = `ab@gmail.com`) | idem | — |
| 21 | 🆕 Chế độ `EMAIL_DOMAIN_POLICY=strict` (chỉ Gmail/Outlook/… + `.edu.vn`, `.gov.vn`) | idem | Đặt biến môi trường |
| 22 | 🆕 Giới hạn gửi OTP: chờ 60 s, tối đa 5 mã/email/24 h (chống spam hộp thư) | `emailOtpService.js` | Bấm gửi lại liên tục |
| 23 | 🆕 **Chống chiếm đơn đặt trước (account pre-hijacking)**: chỉ ghép đơn khách vãng lai theo email khi email đã xác minh | `customer.routes.js` | Test `security-p0.test.mjs` |

## 3. Kiểm soát truy cập (A01)

| # | Biện pháp | File |
|---|---|---|
| 24 | ✅ RBAC 4 vai trò (Admin/Manager/Editor/Staff), quyền tối thiểu, ghi log mọi lần bị từ chối | `src/middlewares/auth.js` |
| 25 | ✅ Chống IDOR vé/hóa đơn bằng cookie token HMAC + 🆕 token **có hạn dùng** (4–6 giờ, ký cả thời hạn) | `src/services/dataHelpers.js` |
| 26 | 🆕 Hủy đơn / đánh giá chỉ khi sở hữu đơn (customerId hoặc email **đã xác minh**) | `customer.routes.js` |
| 27 | 🆕 API chi tiết tour trả **DTO danh sách trắng**, tour Ẩn/Nháp → 404 (A01/API3) | `src/routes/api.routes.js` |
| 28 | ✅ `noStoreHeaders` cho portal/admin; 🆕 `no-store` cho trang mã dự phòng, QR, tải dữ liệu | — |
| 29 | ✅ Thu hồi phiên & kiểm tra trạng thái tài khoản mỗi request (cache 15 s) | `auth.js` |

## 4. Chống tấn công web (A03, A05)

| # | Biện pháp | File | Cách demo |
|---|---|---|---|
| 30 | 🆕 **CSP dùng nonce** mỗi request, **không `unsafe-inline`** cho script, `script-src-attr 'none'` (cấm `onclick=`) | `src/middlewares/security.js`, `public/js/hv-ui.js` | DevTools → Console: chèn `<img src=x onerror=alert(1)>` → bị chặn |
| 31 | 🆕 **Tailwind build tĩnh** (bỏ script CDN chạy trên production) | `tailwind.*.config.js`, `public/css/` | View source: không còn `cdn.tailwindcss.com` |
| 32 | 🆕 **SRI** (`integrity=sha384-…`) cho Chart.js từ CDN | `src/views/admin/dashboard.ejs`, `ml.ejs` | Sửa 1 ký tự hash → script không chạy |
| 33 | ✅ WAF ứng dụng: chặn SQLi / XSS / Path traversal / Command injection / quét file nhạy cảm + tự cấm IP sau 5 lần | `security.js#wafGuard` | `GET /tours?search=' OR 1=1--` → 403 |
| 34 | ✅ Lọc NoSQL injection (`$ne`, `$where`, `__proto__`…) | `security.js#noSqlSanitize` | — |
| 35 | ✅ CSRF: double-submit có ký HMAC + 🆕 so sánh hằng thời gian | `security.js#csrfProtection` | POST không token → 403 |
| 36 | ✅ Helmet: HSTS preload, X-Frame-Options, nosniff, Referrer-Policy, COOP/CORP, Permissions-Policy | `security.js` | `curl -I` |
| 37 | 🆕 Giới hạn body 100 KB (admin 2 MB), lỗi 413/400 rõ ràng | `src/app.js` | Gửi form 150 KB → 413 |
| 38 | ✅ Lọc HTML giàu định dạng (xss allow-list) cho mô tả tour/CMS | `dataHelpers.js#sanitizeRichHtml` | — |
| 39 | 🆕 Regex an toàn trước ReDoS (kiểm tra email theo từng nhãn DNS, không lồng lượng từ) | `emailValidator.js` | `npm run lint` (rule `detect-unsafe-regex`) |

## 5. Chống bot & cào dữ liệu

| # | Biện pháp | File | Cách demo |
|---|---|---|---|
| 40 | 🆕 **Token API** `X-HV-Client` (HMAC, 30 phút, **gắn với IP/dải /64**) cho `/api/tours`, `/api/ml/*` | `security.js#requireApiClientToken` | `curl /api/tours` → 401 |
| 41 | 🆕 **Link bẫy honeypot** (ẩn, cấm trong robots.txt) → bot đi theo bị cấm IP 6 giờ | `security.js#honeypotTrap` | `curl /hv-internal/catalog-export` rồi truy cập lại → 403 |
| 42 | 🆕 **Ô ẩn honeypot** trong form đăng ký / liên hệ / quên MK | `partials/honeypot-field.ejs` | Điền ô `website` → báo thành công giả, không lưu gì |
| 43 | 🆕 Rate limit tìm kiếm/API 40 lần/phút, lưu MongoDB (dùng chung mọi instance), IPv6 theo /64 | `security.js` | Gọi tìm kiếm liên tục → 429 |
| 44 | 🆕 Sửa lỗi giả mạo IP: chỉ tin `CF-Connecting-IP` từ Cloudflare/tunnel (`net.BlockList`) | `security.js#getClientIp` | Test `security-p0.test.mjs` |
| 45 | 🆕 Bộ đếm không còn bị xóa sạch khi tràn (LRU) | `security.js#pruneMap` | — |
| 46 | ✅ reCAPTCHA (đăng nhập, đăng ký, quên MK, 🆕 liên hệ) | `recaptchaService.js` | — |
| 47 | ✅ Chặn User-Agent bot AI/scanner + `X-Robots-Tag: noai` | `security.js#antiAiScraperGuard` | — |

## 6. Thanh toán (A04, A08)

| # | Biện pháp | File | Cách demo |
|---|---|---|---|
| 48 | 🆕 **QR MoMo (sandbox)** hiển thị ngay trên trang + nút mở cổng web | `src/services/qrPayments.js`, `views/public/booking-qr.ejs` | Thanh toán → *Ví MoMo — Quét mã QR* |
| 49 | 🆕 **QR ZaloPay (sandbox)**: tạo đơn ký HMAC key1, callback xác minh key2, redirect checksum | `qrPayments.js`, `api.routes.js` | *Ví ZaloPay — Quét mã QR* |
| 50 | 🆕 **VietQR (NAPAS 247 / EMVCo)** cho chuyển khoản: số tiền + nội dung điền sẵn, checksum CRC-16 | `qrPayments.js#buildVietQrPayload` | Chọn chuyển khoản → trang xác nhận có QR |
| 51 | 🆕 **Không tin trình duyệt**: trạng thái "đã trả" chỉ ghi nhận sau khi server tự tra cứu cổng | `booking.routes.js#/qr/:id/status` | Trang QR tự kiểm tra mỗi 3 s |
| 52 | ✅ **Đối soát số tiền** phía server (chặn sửa số tiền) + idempotent (IPN trùng không cộng 2 lần) | `paymentGateway.js#settleGatewayTransaction` | Test IPN sai số tiền → từ chối |
| 53 | ✅ VNPAY HMAC-SHA512, MoMo HMAC-SHA256, so sánh hằng thời gian | `paymentGateway.js` | — |
| 54 | 🆕 Link cổng thanh toán chỉ được dùng nếu thuộc **danh sách host chính thức** | `qrPayments.js#isTrustedCheckoutUrl` | — |
| 55 | ✅ SSRF: chỉ gọi host cổng thanh toán trong allow-list | `paymentGateway.js`, `qrPayments.js` | — |
| 56 | 🆕 QR hết hạn sau 15 phút, mỗi QR gắn với 1 giao dịch | `booking.routes.js` | Đồng hồ đếm ngược trên trang QR |

## 7. Mật mã & quản lý bí mật (A02)

| # | Biện pháp | File |
|---|---|---|
| 57 | 🆕 **Tách khóa theo mục đích** (HKDF-SHA256): CSRF, OTP, token booking, token API, hash IP, mã dự phòng, nhật ký… | `src/services/secrets.js` |
| 58 | 🆕 **AES-256-GCM** mã hóa khóa 2FA trong DB (lộ backup cũng không sinh được mã) | `secrets.js#encryptField` |
| 59 | 🆕 JWT ghim **HS256** + `iss` + `aud` riêng từng loại (khách / admin / chờ 2FA) | `src/middlewares/auth.js` |
| 60 | 🆕 Cookie `__Host-` trên production (Secure, Path=/, không Domain); admin `SameSite=Strict` | `src/services/cookies.js` |
| 61 | ✅ bcrypt cost 11 + 🆕 chạy **bất đồng bộ** (không chặn event loop Node.js) | routes |
| 62 | ✅ OTP lưu dạng HMAC, không lưu plaintext (🆕 bỏ nhánh so sánh plaintext cũ) | `emailService.js` |

## 8. Giám sát, toàn vẹn & ứng phó (A09)

| # | Biện pháp | File | Cách demo |
|---|---|---|---|
| 63 | 🆕 **Nhật ký kiểm toán ký HMAC** → phát hiện sửa/giả mạo trực tiếp trong DB | `security.js#writeAuditLog/verifyAuditEntry` | Sửa 1 dòng `AuditLogs` trong MongoDB → Trung tâm Bảo mật → *Kiểm tra toàn vẹn nhật ký* → báo đỏ |
| 64 | 🆕 **Báo cáo vi phạm CSP** từ trình duyệt → log `CSP_VIOLATION` | `api.routes.js#/security/csp-report` | Chèn script lạ → xem log |
| 65 | 🆕 Log có User-Agent; email cảnh báo khi bật/tắt 2FA, khôi phục, thiết bị mới, yêu cầu xóa TK | `emailService.js#sendAccountSecurityNotice` | — |
| 66 | ✅ Xuất SIEM CEF / NDJSON, cảnh báo email/webhook sự kiện nghiêm trọng | `securityAlertService.js` | Trung tâm Bảo mật → SIEM |
| 67 | ✅ Backup 14 bảng có SHA-256 + diễn tập khôi phục (dry-run) + cron | `backupService.js` | — |
| 68 | ✅ `security.txt` (RFC 9116), trang chính sách, quy trình ứng phó (SECURITY.md) | `app.js`, `docs/SECURITY_GOVERNANCE.md` | `/.well-known/security.txt` |
| 69 | 🆕 Ma trận kiểm soát OWASP trong Trung tâm Bảo mật | `views/admin/security.ejs` | `/admin/security#tuan-thu` |

## 9. Quyền riêng tư — Nghị định 13/2023/NĐ-CP

| # | Biện pháp | File |
|---|---|---|
| 70 | 🆕 **Tải xuống dữ liệu cá nhân** (JSON; không bao giờ chứa MK/khóa 2FA), cần nhập lại MK | `src/routes/customer-privacy.routes.js` |
| 71 | 🆕 **Yêu cầu xóa tài khoản** (gõ xác nhận + MK, 30 ngày có thể hủy, email thông báo) | idem |
| 72 | 🆕 Che IP / email trên giao diện; mô tả thiết bị ở mức thô (không lộ fingerprint) | `accountActivity.js` |
| 73 | 🆕 OTP / dữ liệu chờ đăng ký tự xóa sau 24 h (MongoDB TTL) | `emailOtpService.js` |

## 10. Hạ tầng & chuỗi cung ứng (A05, A06)

| # | Biện pháp | Ghi chú |
|---|---|---|
| 74 | ✅ HTTPS bắt buộc (301) + HSTS 1 năm, `includeSubDomains`, `preload` | `security.js#enforceHttps` |
| 75 | ✅ **TLS tối thiểu 1.2** (Cloudflare → Edge Certificates → Minimum TLS 1.2) | Đã kiểm chứng: TLS 1.0/1.1 bị từ chối khi bắt tay, chỉ nhận TLS 1.2/1.3 (trước đó SSL Labs chấm B vì còn nhận 1.0/1.1) |
| 76 | ✅ Production chạy trên **VPS riêng** sau **Cloudflare Tunnel**: Node chỉ nghe `127.0.0.1`, không mở cổng web ra Internet; mọi truy cập đi qua WAF/CDN Cloudflare | `server.js`, `scripts/start-cloudflare-tunnel.ps1` |
| 77 | ✅ Chống Slowloris (timeout header/request) | `server.js` |
| 78 | 🆕 **ESLint + eslint-plugin-security** (0 lỗi) trong CI | `eslint.config.js`, `.github/workflows/security-ci.yml` |
| 79 | ✅ `npm audit` production = 0 lỗ hổng, chạy CI hàng tuần | `npm run security:audit` |
| 80 | 🆕 CI kiểm tra CSS build khớp view | `security-ci.yml` |
| 81 | 🆕 Tách `admin.routes.js` 2.057 dòng → 5 router theo chức năng (dễ review bảo mật) | `src/routes/admin/` |

---

## Còn thiếu / đề xuất tiếp theo (nêu khi được hỏi "còn hạn chế gì")

1. ~~Bật TLS ≥ 1.2 trên Cloudflare~~ — **đã bật** (quét lại SSL Labs để cập nhật điểm).
2. **Mã hóa khóa 2FA của admin** như của khách (hiện admin vẫn lưu dạng thường để không làm hỏng tài khoản đang dùng).
3. **Passkey / WebAuthn** (đăng nhập không mật khẩu, chống phishing tuyệt đối).
4. **Mã hóa trường PII** (số điện thoại, hộ chiếu hành khách) ở mức field-level.
5. **Quét DAST tự động** (OWASP ZAP baseline) trong CI.
6. **Job xử lý xóa tài khoản sau 30 ngày** (hiện mới ghi nhận yêu cầu; cần cron ẩn danh hóa).
7. **Bỏ email/mật khẩu admin thật đang ghi cứng trong `tests/app.test.mjs`** → chuyển sang biến môi trường và đổi mật khẩu đó.
8. Đặt biến `FIELD_ENCRYPTION_SECRET`, `AUDIT_LOG_SECRET` riêng trên production (nếu để trống, khóa được suy ra từ `JWT_SECRET`; đổi `JWT_SECRET` sẽ làm mất khả năng giải mã khóa 2FA).

## Kịch bản demo gợi ý (10 phút)

1. **SSL Labs + header** — `curl -I https://hvtravel.qv205.site` → HSTS, CSP nonce, Permissions-Policy.
2. **Đăng ký** — email tạm bị chặn → mật khẩu `P@ssw0rd123` bị HIBP chặn → mật khẩu mạnh → OTP email.
3. **2FA** — Hồ sơ & Bảo mật → điểm 50/100 → bật 2FA bằng **khóa nhập tay** → điểm tăng → mã dự phòng.
4. **Đăng nhập** — mật khẩu đúng nhưng chưa vào được → nhập mã → thử dùng lại mã (bị chặn) → nhật ký hoạt động hiện thiết bị.
5. **Brute-force** — sai 5 lần → bị khóa ở máy này, máy khác vẫn vào được (không bị khóa ác ý).
6. **Thanh toán QR** — chọn ZaloPay/MoMo → QR + đếm ngược → trang tự xác nhận; chuyển khoản → VietQR.
7. **Chống cào** — `curl /api/tours` → 401; `curl` link bẫy → IP bị cấm.
8. **XSS** — Console chèn `onerror` → CSP chặn → log `CSP_VIOLATION` trong Trung tâm Bảo mật.
9. **Toàn vẹn nhật ký** — sửa 1 dòng AuditLogs trong MongoDB Compass → *Kiểm tra toàn vẹn* → báo bị sửa.
10. **Quyền riêng tư** — tải JSON dữ liệu cá nhân (không có mật khẩu/khóa 2FA) → yêu cầu xóa TK → hủy.

Lệnh kiểm chứng: `npm test` (73 test, toàn bộ pass) · `npm run lint` (0 lỗi) · `npm run security:audit` (0 lỗ hổng production).
