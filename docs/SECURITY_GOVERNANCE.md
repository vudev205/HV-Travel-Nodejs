# Tài liệu Quản trị An toàn Thông tin & Vận hành Bảo mật (HV-Travel Node.js)

Tài liệu này chuẩn hóa toàn bộ **10 nhóm tiêu chí bảo mật** cho nền tảng **HV-Travel Node.js**, kết hợp giữa kiểm soát kỹ thuật trong mã nguồn và quy trình quản trị – hạ tầng doanh nghiệp.

---

## 1. Chính sách HTTPS & Mã hóa Dữ liệu (Tiêu chí 1)
- **Chứng chỉ SSL/TLS:** Triển khai qua Vercel Edge (tự động cấp & gia hạn Let's Encrypt) hoặc Nginx/Cloudflare TLS 1.3 khi chạy trên máy chủ riêng.
- **Ép chuyển hướng HTTP → HTTPS:** Middleware `enforceHttps()` trong `src/middlewares/security.js` tự động chuyển hướng `301` mọi yêu cầu HTTP sang HTTPS khi `NODE_ENV=production` hoặc `FORCE_HTTPS=true`.
- **HSTS Preload:** Helmet phát header `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.
- **Chống Mixed Content:** CSP áp dụng `upgrade-insecure-requests` & `img-src 'self' https: data: blob:`; `safeImageUrl()` nâng cấp link ảnh `http://` cũ sang `https://`; toàn bộ cookie nhạy cảm đặt `HttpOnly`, `SameSite=Lax`, `Secure` ở production.

---

## 2. Chính sách Bảo mật Thông tin, Ứng cứu Sự cố (IRP) & Đào tạo Nhận thức (Tiêu chí 2 & 10)

### 2.1 Chính sách Bảo mật Thông tin (Information Security Policy)
1. **Phân loại dữ liệu:**
   - *Mật (Restricted):* Mật khẩu băm, khóa 2FA TOTP, `JWT_SECRET`, `CSRF_SECRET`, `MONGODB_URI`, `CRON_SECRET` — tuyệt đối không commit lên Git, chỉ lưu tại Environment Variables mã hóa.
   - *Nội bộ (Confidential):* Hồ sơ khách hàng (`Customers`), đơn đặt chỗ (`Bookings`), giao dịch thanh toán (`Payments`), nhật ký `AuditLogs` — chỉ truy cập theo nguyên tắc quyền tối thiểu (Least Privilege).
   - *Công khai (Public):* Danh mục tour, bài viết cẩm nang, khuyến mãi, trang `/privacy-security`.
2. **Công khai minh bạch:** Khách hàng tiếp cận đầy đủ chính sách tại `/privacy-security` và kênh báo cáo lỗ hổng tại `/.well-known/security.txt`.

### 2.2 Quy trình Báo cáo & Xử lý Sự cố Bảo mật (IRP — Chu trình 6 bước PICERL)
1. **Preparation (Chuẩn bị):** Duy trì `AuditLogs`, cảnh báo thời gian thực (`SECURITY_ALERT_EMAIL` / `SECURITY_WEBHOOK_URL`), bản sao lưu 3-2-1 và danh sách liên hệ khẩn cấp.
2. **Identification (Phát hiện):** Tiếp nhận cảnh báo từ WAF (`WAF_IP_AUTOBANNED`, `WAF_SQLI_BLOCKED`), lỗi toàn vẹn backup (`DATABASE_BACKUP_TAMPERED`), brute-force hoặc báo cáo từ người dùng.
3. **Containment (Cô lập):**
   - Chặn ngay IP tấn công tại `/admin/security` (WAF IP Blocklist) và Cloudflare Firewall.
   - Thu hồi toàn bộ phiên JWT (`Thu hồi phiên`) hoặc khóa tạm thời tài khoản bị nghi ngờ.
   - Xoay vòng ngay các secret (`JWT_SECRET`, `CSRF_SECRET`, API keys) nếu nghi lộ lọt.
4. **Eradication (Xóa bỏ nguyên nhân):** Vá lỗ hổng mã nguồn/dependency (`npm audit`), rà soát tài khoản và kiểm tra lại tính toàn vẹn dữ liệu.
5. **Recovery (Phục hồi):** Kiểm tra SHA-256 + chạy **Diễn tập phục hồi (Dry-Run)** trước khi áp dụng Restore từ bản sao lưu sạch gần nhất; theo dõi sát log sau khi khôi phục.
6. **Lessons Learned (Rút kinh nghiệm):** Lập biên bản sự cố trong vòng 72 giờ, bổ sung test hồi quy vào `tests/app.test.mjs` và cập nhật nội dung đào tạo nội bộ.

### 2.3 Chương trình Đào tạo Nhận thức & Văn hóa Bảo mật
- **Nhân sự mới (Onboarding):** Bắt buộc hoàn thành hướng dẫn sử dụng trình quản lý mật khẩu, thiết lập mật khẩu >12 ký tự và kích hoạt 2FA TOTP tại `/admin/account/security` ngay ngày đầu tiên.
- **Định kỳ hàng quý (Quarterly):** Tập huấn nhận diện email giả mạo (Phishing), kỹ nghệ xã hội (Social Engineering), quy trình báo cáo sự cố và rà soát quyền truy cập.
- **Đội ngũ kỹ thuật (6 tháng/lần):** Đào tạo bảo mật lập trình OWASP Top 10, kiểm tra quy tắc WAF và diễn tập phục hồi thảm họa (DR Drill).

---

## 3. Quy trình Cập nhật Ứng dụng & Phụ thuộc (Tiêu chí 3 & 4)
- **Tối giản bề mặt tấn công:** Giữ 12 thư viện lõi cần thiết, không cài gói không sử dụng.
- **Tự động kiểm tra hàng tuần:**
  - `.github/dependabot.yml` tự động mở PR cập nhật gói bảo mật hàng tuần.
  - `.github/workflows/security-ci.yml` chạy định kỳ mỗi thứ Hai (`npm audit --audit-level=moderate`, kiểm tra cú pháp toàn bộ mã nguồn và chạy `npm test` kiểm chứng tính tương thích trước khi phát hành).
- **Kiểm tra tổng thể toàn hệ sinh thái:** Chạy `run-security-verification.ps1` ở thư mục gốc (4 cổng kiểm định gồm cả `nodejs hv-travel`).

---

## 4. Triển khai Tường lửa Ứng dụng Web (WAF), CDN & Phòng chống DDoS (Tiêu chí 5 & 6)

### 4.1 Lớp bảo vệ sẵn có trong ứng dụng
- **Application WAF (`wafGuard`):** Chặn SQLi, XSS, NoSQLi, Path Traversal, Command Injection, thăm dò tệp nhạy cảm (`/.env`, `/.git`, `/wp-admin`, `/phpmyadmin`) và tự động chặn IP 60 phút sau 5 vi phạm (`BlockedIps`).
- **Chống DDoS phân tán:** `MongoRateLimitStore` đồng bộ hạn mức trên MongoDB `RateLimitBuckets` (chống vượt ngưỡng trên nhiều instance Vercel Serverless), kết hợp `Cache-Control` (`s-maxage` + `stale-while-revalidate`) cho Vercel Edge CDN và socket timeout chống Slowloris trong `src/server.js`.

### 4.2 Cấu hình hạ tầng CDN & Anti-DDoS chuyên nghiệp (Production Checklist)
1. **Cloudflare Proxy (Cam / Proxied) hoặc Viettel AntiDDoS:**
   - Trỏ bản ghi DNS `A`/`CNAME` qua Cloudflare (Proxy bật) để ẩn IP máy chủ gốc và lọc lưu lượng DDoS Layer 3/4/7 theo thời gian thực.
   - Bật **SSL/TLS Mode: Full (Strict)** + **Always Use HTTPS** + **Automatic HTTPS Rewrites**.
   - Kích hoạt **Cloudflare WAF Managed Ruleset (OWASP Core Ruleset)** + **Bot Fight Mode**.
   - Tạo Rate Limiting Rule ở Edge: chặn hoặc Managed Challenge khi vượt 200 req/phút trên `/` và 20 req/phút trên `/admin/login`, `/auth/*`, `/booking/*`.
   - Cấu hình **Under Attack Mode** sẵn sàng kích hoạt khi có sự cố DDoS quy mô lớn.
2. **Vercel Firewall:** Kích hoạt Vercel DDoS Mitigation & Attack Challenge Mode trong Project Settings → Security.

---

## 5. Bảo vệ Tài khoản Quản trị & Phân quyền Tối thiểu (Tiêu chí 7 & 8)

### 5.1 Ma trận Phân quyền (Least Privilege RBAC)
| Phân hệ | Admin | Manager | Editor | Staff |
|---|:---:|:---:|:---:|:---:|
| Bảng điều khiển (`/admin`) | Xem | Xem | Xem | Xem |
| Bảo mật tài khoản cá nhân (`/admin/account/security`) | Đổi MK & 2FA | Đổi MK & 2FA | Đổi MK & 2FA | Đổi MK & 2FA |
| Đơn đặt tour (Xem / Xác nhận / Hoàn thành) | Có | Có | Không | Có |
| Đơn đặt tour — Trạng thái tài chính (`Paid` / `Refunded`) | Có | Có | Không | **Chặn (403)** |
| Sản phẩm Tour (Xem) | Có | Có | Không | Có |
| Sản phẩm Tour (Tạo / Sửa giá) | Có | Có | Không | **Chặn (403)** |
| Sản phẩm Tour (Xóa mềm) | Có | **Chặn (403)** | **Chặn (403)** | **Chặn (403)** |
| Khách hàng & Đối soát thanh toán | Có | Có | **Chặn (403)** | **Chặn (403)** |
| CMS Bài viết & Nội dung trang (Tạo/Sửa) | Có | Có | Có | **Chặn (403)** |
| CMS Xóa bản ghi & Cấu hình toàn website (`siteSettings`) | Có | **Chặn (403)** | **Chặn (403)** | **Chặn (403)** |
| Mô hình ML (Xem / Huấn luyện lại) | Xem & Train | Chỉ Xem | **Chặn (403)** | **Chặn (403)** |
| Trung tâm Bảo mật, WAF, Backup/Restore, Quản lý vai trò | **Chỉ Admin** | **Chặn (403)** | **Chặn (403)** | **Chặn (403)** |

### 5.2 Quy chuẩn tài khoản & Rà soát định kỳ
- **Mật khẩu quản trị:** Tối thiểu **13 ký tự (>12 ký tự)** gồm chữ hoa, chữ thường, số và ký tự đặc biệt; cấm tái sử dụng **5 mật khẩu gần nhất**; chu kỳ thay đổi **90 ngày**.
- **MFA/2FA bắt buộc:** Bật chính sách `enforceAdmin2FA` tại `/admin/security` (hoặc `ENFORCE_ADMIN_2FA=true`) để bắt buộc mọi tài khoản nội bộ kích hoạt Google Authenticator / Authy trước khi truy cập hệ thống.
- **Đánh giá quyền định kỳ (90 ngày/lần):** Quản trị viên mở `/admin/security`, rà soát các tài khoản có cảnh báo `Không hoạt động ≥90 ngày` hoặc `Cần rà soát định kỳ`, hạ quyền/vô hiệu hóa tài khoản dư thừa và bấm **Xác nhận rà soát** (được ghi vết `ADMIN_ACCESS_REVIEWED`).

---

## 6. Chiến lược Sao lưu 3-2-1 & Diễn tập Phục hồi Dữ liệu (Tiêu chí 9)
- **3 bản sao dữ liệu:**
  1. Bản gốc đang vận hành trên MongoDB Atlas (có Replica Set 3 node + Atlas Continuous Backup).
  2. Bản sao tự động định kỳ chạy qua **Vercel Cron** (`GET /api/cron/backup` lúc 02:00 UTC hàng ngày) và **GitHub Actions** (`.github/workflows/scheduled-backup.yml`: lưu giữ **7 ngày** cho Daily, **30 ngày** cho Weekly, **90 ngày** cho Monthly).
  3. Bản sao lưu đa nơi & **ngoại tuyến (Offline / Air-gapped)**: đẩy song song qua `BACKUP_OFFSITE_WEBHOOK_URL` lên kho Cloud thứ hai (S3/R2/Azure Blob) và sao chép định kỳ hằng tuần/tháng sang ổ cứng ngoại tuyến lưu trữ tách mạng (`BACKUP_SECONDARY_DIR`).
- **Kiểm tra toàn vẹn & Diễn tập phục hồi định kỳ:**
  - Mọi tệp sao lưu đều được ký **SHA-256** trên toàn bộ 14 collection (đã tự động lược bỏ trường mật khẩu/khóa 2FA).
  - Hàng tháng (hoặc sau mỗi đợt backup tự động), chạy `npm run restore:dryrun -- <file.json>` hoặc bấm **Diễn tập Phục hồi (Dry-Run)** tại `/admin/security` để kiểm chứng khả năng đọc, khớp chữ ký và tính tương thích dữ liệu mà không ảnh hưởng hệ thống thật.

---

## 7. Giám sát Liên tục, SIEM & Audit / Pentest Định kỳ (Tiêu chí 10)
- **Ghi log tập trung:** Mọi sự kiện đăng nhập, thay đổi quyền, bị chặn RBAC `403`, chặn WAF, tạo/thanh toán đơn, sao lưu/phục hồi đều ghi vào `AuditLogs`.
- **Cảnh báo thời gian thực:** Thiết lập `SECURITY_ALERT_EMAIL` (SMTP) và/hoặc `SECURITY_WEBHOOK_URL` (Slack, Teams, Discord, hoặc SIEM HTTP Event Collector) để nhận cảnh báo ngay khi có tấn công WAF, auto-ban IP, giả mạo backup hoặc thay đổi quyền nhạy cảm.
- **Tích hợp SIEM:** Quản trị viên hoặc pipeline tự động thu thập nhật ký chuẩn **ArcSight CEF** hoặc **NDJSON** qua `GET /admin/security/logs/export?format=cef|ndjson` để nạp vào Wazuh / ELK Stack / Splunk / Datadog.
- **Lịch Audit & Pentest định kỳ:**
  - *Hàng tuần:* CI tự động chạy `npm audit` + kiểm thử bảo mật OWASP.
  - *Hàng quý:* Rà soát quyền truy cập nội bộ (Access Review) và diễn tập phục hồi DR.
  - *Hàng năm (1–2 tháng/năm):* Thuê đơn vị kiểm thử xâm nhập (Penetration Testing) độc lập đánh giá Black-box/Gray-box toàn bộ Web, API và hạ tầng Cloud.
