# HV-Travel Node.js — Enterprise Travel & E-Ticketing Platform

> **Nền tảng đặt tour du lịch, xuất vé điện tử (E-Ticket), hóa đơn VAT và cổng điều hành doanh nghiệp (Backoffice)** xây dựng bằng **Node.js, Express, EJS SSR, Tailwind CSS & MongoDB Atlas**, dùng chung cơ sở dữ liệu thời gian thực với hệ thống **HV-Travel ASP.NET Core** và tối ưu triển khai trên **Vercel Serverless**.

[![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-4.x-000000?logo=express&logoColor=white)](https://expressjs.com/)
[![MongoDB Atlas](https://img.shields.io/badge/MongoDB-Atlas%20(HV--Travel)-47A248?logo=mongodb&logoColor=white)](https://www.mongodb.com/atlas)
[![OWASP Top 10](https://img.shields.io/badge/Security-OWASP%20Top%2010-0052CC)](https://owasp.org/www-project-top-ten/)
[![Deploy with Vercel](https://img.shields.io/badge/Vercel-Serverless%20Ready-000000?logo=vercel&logoColor=white)](https://vercel.com/)

---

## Mục lục

1. [Giới thiệu dự án](#1-giới-thiệu-dự-án)
2. [Kiến trúc hệ thống](#2-kiến-trúc-hệ-thống)
3. [Tính năng nổi bật](#3-tính-năng-nổi-bật)
4. [Bảo mật theo chuẩn OWASP Top 10](#4-bảo-mật-theo-chuẩn-owasp-top-10)
5. [Cấu trúc thư mục](#5-cấu-trúc-thư-mục)
6. [Đồng bộ cơ sở dữ liệu MongoDB Atlas](#6-đồng-bộ-cơ-sở-dữ-liệu-mongodb-atlas)
7. [Danh mục tuyến đường & REST API](#7-danh-mục-tuyến-đường--rest-api)
8. [Hướng dẫn cài đặt & chạy cục bộ](#8-hướng-dẫn-cài-đặt--chạy-cục-bộ)
9. [Hướng dẫn triển khai lên Vercel](#9-hướng-dẫn-triển-khai-lên-vercel)
10. [Kiểm thử tự động](#10-kiểm-thử-tự-động)

---

## 1. Giới thiệu dự án

**HV-Travel Node.js** là phiên bản viết lại toàn diện (Full-Stack SSR + REST API) bằng **JavaScript / Node.js** cho đồ án môn **Ngôn ngữ kịch bản**, đáp ứng đầy đủ nghiệp vụ tương đương hệ thống lữ hành doanh nghiệp **ASP.NET Core HV-Travel**:

- **Khả năng tương thích dữ liệu 100%:** Kết nối thẳng vào cơ sở dữ liệu **MongoDB Atlas (`HV-Travel`)** hiện có mà không phá vỡ cấu trúc tài liệu, tự động chuyển đổi `Decimal128`, tương thích trực tiếp mã băm mật khẩu `BCrypt` từ hệ thống ASP.NET Core.
- **Thiết kế chuẩn doanh nghiệp OTA & Backoffice:**
  - Cổng khách hàng lấy cảm hứng từ hệ sinh thái OTA chuyên nghiệp (Traveloka / Vietravel), bố cục sạch, hỗ trợ chuyển đổi ngôn ngữ **Tiếng Việt / English** tức thì.
  - Cổng quản trị `/admin` thiết kế phẳng theo chuẩn **Stripe / Booking Partner Extranet** (sidebar sáng `#F8F9FB`, đường viền hairline `#E3E8EE`, nội dung căn trái tối ưu không gian bảng dữ liệu lớn).
- **Sẵn sàng cho Cloud Serverless:** Kết nối MongoDB Atlas được cache trên `global` cho môi trường serverless, phiên đăng nhập và CSRF hoàn toàn **stateless** (không phụ thuộc RAM server) giúp vận hành mượt mà trên **Vercel Functions**.

---

## 2. Kiến trúc hệ thống

```mermaid
flowchart LR
    Client["Trình duyệt Khách / Quản trị"] -->|"HTTPS + Cookie (HttpOnly JWT / CSRF / Lang)"| Vercel["Vercel Serverless / Express App"]
    subgraph App["HV-Travel Node.js (src/app.js)"]
        Sec["Security Layer\nHelmet CSP · Double-Submit CSRF · Rate Limit"]
        Auth["Auth Middleware\nStateless JWT (Admin & Customer)"]
        Routes["Express Routers\nPublic · Booking · Customer · Admin · REST API"]
        Views["EJS Server-Side Views\n24 Public Views + 12 Admin Views"]
        Sec --> Auth --> Routes --> Views
    end
    Vercel --> Sec
    Routes <-->|"MongoDB Official Driver v6\n(Serverless Connection Pool)"| Atlas[("MongoDB Atlas\nDatabase: HV-Travel\n(Dùng chung ASP.NET Core)")]
```

---

## 3. Tính năng nổi bật

### Cổng khách hàng (Public Storefront & Customer Portal)
- **Trang chủ & Tìm kiếm tour:** Thanh tìm kiếm nhanh theo điểm đến/vùng miền, khu vực tour nổi bật, mã khuyến mãi và cẩm nang du lịch.
- **Danh mục & Bộ lọc đa điều kiện (`/tours`):** Lọc theo từ khóa, vùng miền, khoảng giá, chính sách hủy miễn phí, sắp xếp theo giá/đánh giá và phân trang.
- **Chi tiết tour (`/tours/:idOrSlug`):** Thư viện ảnh an toàn có dự phòng tự động, **lịch khởi hành & trạng thái ghép đoàn trực tiếp** (`Đã đủ đoàn — Chắc chắn khởi hành` vs `Đang mở ghép đoàn · Cần thêm X khách`), lịch trình chi tiết từng ngày, hạng mục bao gồm/không bao gồm, chính sách hủy, đánh giá đã kiểm duyệt và bảng giá Người lớn / Trẻ em / Em bé / Phụ thu phòng đơn.
- **Luồng đặt tour nghiệp vụ lữ hành đầy đủ (`/booking/*`):**
  1. Chọn ngày khởi hành & **hình thức ghép đoàn** (ghép đoàn linh hoạt, chuyển nhanh 1 chạm sang ngày gần nhất đã đủ đoàn nếu ngày đang chọn ít khách, hoặc đặt đoàn riêng), nhập số **Người lớn / Trẻ em / Em bé (<2 tuổi) / Phòng đơn**, lập **Danh sách hành khách** (xuất bảo hiểm du lịch & nhận phòng) và bấm **Áp dụng mã giảm giá trực tiếp (`POST /booking/validate-coupon`)** với đơn giá tính lại **100% ở phía máy chủ**.
  2. Chọn **Đặt cọc giữ chỗ 30%** hoặc **Thanh toán toàn bộ 100%** qua **MoMo Sandbox chính chủ (`test-payment.momo.vn`, ký HMAC-SHA256 + IPN)**, **VNPAY Sandbox (`sandbox.vnpayment.vn`, ký HMAC-SHA512 + ReturnURL/IPN)**, **Thẻ test Sandbox** hoặc **Chuyển khoản ngân hàng (giữ chỗ 24 giờ)**.
  3. Tự động ghi nhận giao dịch vào `Payments`, cập nhật trạng thái `Bookings` và xuất **Vé điện tử (E-Ticket)** có **mã QR thực** + bảng danh sách hành khách cùng **Hóa đơn VAT 8%** chuẩn in PDF.
- **Tra cứu đặt chỗ công khai (`/lookup`):** Xác thực bằng cặp **Mã đơn hàng + Email/Số điện thoại**, bảo vệ bằng `paymentRateLimiter`, cấp cookie ký số HMAC tạm thời để xem vé và hóa đơn an toàn.
- **Cổng thành viên (`/portal`) & Quên mật khẩu qua OTP:** Đăng ký/đăng nhập, quên mật khẩu bằng mã OTP 6 số (`nodemailer` + collection `otp_verifications`, hết hạn 5 phút, tối đa 5 lần thử, chống dò email OWASP), giao diện chia 3 tab (Chuyến đi & checklist chuẩn bị khởi hành, Đánh giá, Hồ sơ cá nhân).
- **Mô hình Học máy Gợi ý Tour (`Biased SVD Matrix Factorization` — Cập nhật tức thì 3 tầng):** Huấn luyện thật ngay trong Node.js trên dữ liệu `Bookings` + `Reviews` thực tế của MongoDB Atlas (chia 80/20 Train/Validation, tối ưu SGD có điều chuẩn L2 & early-stopping checkpoint, lưu trọng số vào `MlModels`). Giải quyết triệt để bài toán *cold-start* và độ trễ huấn luyện bằng 3 tầng: **Tầng 1 — Content-Guided Latent Fold-In (`< 5 ms`, $O(M \cdot k)$)** chiếu ngay tour mới vào không gian vector $Q$ theo tour láng giềng cùng thành phố/vùng miền/phân khúc giá mà không phải đợi train lại; **Tầng 2 — Online SGD (`< 1 ms`, $O(k)$)** tinh chỉnh trực tiếp cặp vector $p_u, q_i$ khi phát sinh đơn đặt mới; **Tầng 3 — Full Retrain** toàn cục (`~10–30 ms` thực đo) trên `/admin/ml` có biểu đồ RMSE theo Epoch.
- **Trợ lý tư vấn nắm lịch đoàn thời gian thực & Đặt tour trực tiếp trong chat (`POST /api/ai/chat`, `POST /api/ai/book`):** Kết nối **Groq API (`openai/gpt-oss-120b`)**, nạp dữ liệu thật gồm `Tours`, `Promotions` và **lịch khởi hành + số khách ghép đoàn từng chuyến**. Khi khách chọn ngày đang ít khách (chưa đủ đoàn), trợ lý tự báo số khách hiện có và hiển thị **3 nút quyết định tương tác ngay trong chat** (chuyển sang ngày đã đủ đoàn gần nhất / vẫn đi ngày đó ghép đoàn linh hoạt / đặt đoàn riêng), sau đó mở **Phiếu đặt chỗ nhanh** (hỗ trợ cọc 30% hoặc 100%) để xác nhận tạo đơn và chuyển thẳng sang trang thanh toán; tích hợp **3 lớp chống bào token**.
- **Đa ngôn ngữ VI / EN (`/lang/:code`):** Lưu lựa chọn qua cookie `hv_lang`.
- **Tối ưu hiệu năng (Multi-Layer Cache & Solid Route-Aware Skeleton):** Cache RAM TTL có single-flight coalescing cho cả trang khách và toàn bộ tab `/admin/*`, kết hợp `Cache-Control` (`s-maxage` + `stale-while-revalidate`) cho Vercel Edge CDN và hiệu ứng Skeleton đồng bộ theo tuyến đường.

### Cổng quản trị doanh nghiệp (`/admin`)
- **Bảng điều khiển tổng quan (`/admin`):** Dải chỉ số KPI doanh thu/đơn hàng/khách hàng/sản phẩm đồng bộ thời gian thực, **biểu đồ doanh thu tương tác `Chart.js`** (lọc 7 ngày / Tháng / Năm) và bảng đơn đặt gần nhất.
- **Quản lý sản phẩm tour (`/admin/tours`):** Tìm kiếm, lọc trạng thái, thêm mới, chỉnh sửa và xóa mềm (`status: Deleted`).
- **Quản lý đơn đặt tour (`/admin/bookings`):** Thống kê theo trạng thái, tìm kiếm, phân trang, xem chi tiết lịch sử thay đổi và cập nhật trạng thái điều hành (`Pending`, `Confirmed`, `Paid`, `Completed`, `Cancelled`, `Refunded`).
- **Khách hàng, Thanh toán & Khuyến mãi:** Danh bạ khách hàng (đã lược bỏ trường mật khẩu ở tầng query), đối soát giao dịch cổng thanh toán và quản lý mã giảm giá.
- **Quản trị nội dung CMS đầy đủ theo từng trang (`/admin/cms`):** 4 phân hệ đồng bộ trực tiếp ra giao diện công khai: **Bài viết Cẩm nang (`TravelArticles`)**, **Nội dung từng trang (`contentSections` — lọc & tạo/chỉnh sửa trực tiếp Hero cho cả 7 trang `home`, `tours`, `destinations`, `promotions`, `inspiration`, `about`, `contact`)**, **Cấu hình chung Website (`siteSettings` — Hotline, Email, Địa chỉ, Giờ làm việc, Thanh thông báo đầu trang, Footer)** và **Hộp thư liên hệ (`ContactMessages`)**.
- **Phân trang chuẩn hóa toàn bộ bảng quản trị:** Phân trang đánh số (`Trước / 1 2 3 ... / Sau`) kèm bộ lọc & đếm tổng số bản ghi trên tất cả phân hệ `/admin/tours`, `/admin/bookings`, `/admin/customers`, `/admin/payments`, `/admin/promotions`, `/admin/reviews`, `/admin/cms`, `/admin/security`.
- **Kiểm duyệt đánh giá (`/admin/reviews`):** Phê duyệt hoặc từ chối nhận xét khách hàng ngay trên bảng quản trị.
- **Trung tâm Bảo mật, 2FA & Sao lưu (`/admin/security`):** Xác thực hai lớp **Admin 2FA TOTP (RFC 6238 + mã QR + 6 mã khôi phục dùng một lần)**, sao lưu & kiểm tra toàn vẹn CSDL JSON bằng chữ ký **SHA-256**, mở khóa tài khoản bị khóa và giám sát nhật ký `AuditLogs`.

---

## 4. Bảo mật theo chuẩn OWASP Top 10

| Hạng mục OWASP | Biện pháp triển khai thực tế trong dự án | Tệp nguồn |
|---|---|---|
| **A01 — Broken Access Control** | Phân tách phiên `hv_node_admin` và `hv_node_customer`, phân quyền **RBAC `requireRole('admin')`** cho Backup/Xóa/Bảo mật, chống **IDOR** trên thanh toán/vé/hóa đơn bằng chữ ký **HMAC-SHA256** (`hv_bk_<id>`), chặn đánh giá giả mạo bằng xác minh sở hữu đơn hàng phía server. | [src/middlewares/auth.js](src/middlewares/auth.js), [src/routes/booking.routes.js](src/routes/booking.routes.js) |
| **A02 — Cryptographic Failures** | Mật khẩu băm **BCrypt (cost 11)** tương thích ASP.NET Core, JWT ký số lưu trong cookie `HttpOnly` + `SameSite=Lax` + `Secure` (production), lọc bỏ mật khẩu khi xuất Backup, so sánh chữ ký theo thời gian hằng `crypto.timingSafeEqual`. | [src/middlewares/auth.js](src/middlewares/auth.js), [src/services/backupService.js](src/services/backupService.js) |
| **A03 — Injection & XSS** | Middleware toàn cục **`noSqlSanitize`** chặn đệ quy toán tử MongoDB (`$ne`, `$gt`, `$where`...), escape regex khi tìm kiếm, tự động escape đầu ra EJS và lọc nội dung HTML giàu định dạng qua bộ lọc allowlist `xss`. | [src/middlewares/security.js](src/middlewares/security.js), [src/services/dataHelpers.js](src/services/dataHelpers.js) |
| **A04 — Insecure Design** | Tính toán giá tour, khấu trừ mã ưu đãi và giới hạn số lượng hành khách **100% ở phía máy chủ** (không tin cậy tổng tiền gửi từ trình duyệt). | [src/routes/booking.routes.js](src/routes/booking.routes.js) |
| **A05 — Security Misconfiguration** | Thiết lập **Helmet** với **Content-Security-Policy (CSP)**, `Referrer-Policy`, `Cache-Control: no-store` cho mọi trang `/admin/*` & `/portal`, ẩn stack trace chi tiết ở môi trường production. | [src/middlewares/security.js](src/middlewares/security.js), [src/app.js](src/app.js) |
| **A06 — Vulnerable Components** | Sử dụng thư viện phiên bản hiện hành thuần CommonJS, không phụ thuộc gói cũ bị lỗ hổng đã biết. | [package.json](package.json) |
| **A07 — Auth Failures, 2FA, Anti-DDoS & Anti-Scraper** | Xác thực hai lớp **Admin 2FA TOTP (RFC 6238)** + mã dự phòng, **Double-Submit Signed HMAC CSRF** (`hv_csrf`), **giới hạn tần suất đa tầng** (toàn site 180 req/phút chống DDoS, thanh toán/đặt chỗ/tra cứu 15 req/15p, bot AI 6 req/phút + 35 req/giờ + **khóa đồng thời 1 req/IP** + **chặn nhồi `history[]` giả** + **hạn mức token & lượt hỏi theo từng IP/ngày lưu bền vững trên MongoDB `AiQuotaUsage`** chống mở nhiều tab/hội thoại đốt token), chặn AI crawler/scraper (`robots.txt` + `X-Robots-Tag: noai, noimageai` + 403), khóa tài khoản 15p sau 5 lần sai, thu hồi JWT bằng `tokenVersion`. | [src/middlewares/security.js](src/middlewares/security.js), [src/services/totpService.js](src/services/totpService.js), [public/robots.txt](public/robots.txt) |
| **A08 — Data Integrity & Backup DR** | Sao lưu CSDL JSON toàn bộ 10 collection kèm chữ ký **SHA-256 checksum** (`POST /admin/security/backup/download` & `npm run backup`) + công cụ xác minh toàn vẹn (`POST /admin/security/backup/verify`) phát hiện mọi chỉnh sửa trái phép. | [src/services/backupService.js](src/services/backupService.js), [scripts/backup-db.js](scripts/backup-db.js) |
| **A09 — Logging & Monitoring** | Ghi nhật ký kiểm toán tập trung vào `AuditLogs`, **cảnh báo thời gian thực (Email SMTP / Webhook)**, **xuất log chuẩn SIEM (`NDJSON` / `ArcSight CEF` / `JSON`)**, chặn IP & lọc cảnh báo trên `/admin/security`. | [src/middlewares/security.js](src/middlewares/security.js), [src/services/securityAlertService.js](src/services/securityAlertService.js), [src/views/admin/security.ejs](src/views/admin/security.ejs) |
| **A10 — SSRF Defense** | Hàm `isSafeExternalHttpsUrl()` chặn giao thức không phải `https://`, `localhost`, dải IP nội bộ RFC1918 & metadata cloud (`169.254.169.254`), khóa host gọi AI vào allowlist `api.groq.com`. | [src/middlewares/security.js](src/middlewares/security.js), [src/services/groqAi.js](src/services/groqAi.js) |

> Xem đầy đủ tài liệu quy trình quản trị 10 tiêu chí bảo mật (HTTPS, Chính sách & IRP, Cập nhật phụ thuộc, WAF, Anti-DDoS/CDN, Bảo vệ tài khoản quản trị >12 ký tự/90 ngày/2FA bắt buộc, Least-Privilege RBAC, Sao lưu 3-2-1 & Restore Dry-Run, SIEM & Audit định kỳ) tại [SECURITY.md](SECURITY.md) và [docs/SECURITY_GOVERNANCE.md](docs/SECURITY_GOVERNANCE.md).

---

## 5. Cấu trúc thư mục

```text
HV-Travel-Nodejs/
├── api/
│   └── index.js                # Entrypoint cho Vercel Serverless Function
├── src/
│   ├── app.js                  # Cấu hình Express, Helmet, CSRF, Auth, Routes & Error Handler
│   ├── server.js               # Khởi chạy HTTP server cục bộ (Local Dev)
│   ├── config/
│   │   └── db.js               # MongoClient serverless connection pool & ObjectId helper
│   ├── middlewares/
│   │   ├── auth.js             # Quản lý phiên JWT HttpOnly (Admin & Customer) + RBAC
│   │   ├── i18n.js             # Đa ngôn ngữ VI / EN qua cookie hv_lang
│   │   └── security.js         # Helmet CSP, HMAC CSRF, Rate Limiter, AuditLogs
│   ├── services/
│   │   └── dataHelpers.js      # Decimal128, định dạng VND/ngày, lọc XSS allowlist, HMAC booking token
│   ├── routes/
│   │   ├── public.routes.js    # Trang chủ, tour, điểm đến, khuyến mãi, cẩm nang, tra cứu, liên hệ
│   │   ├── booking.routes.js   # Tạo đơn, tính giá server, thanh toán, vé điện tử, hóa đơn VAT
│   │   ├── customer.routes.js  # Đăng nhập/đăng ký khách hàng & cổng thành viên /portal
│   │   ├── admin.routes.js     # Bảng điều khiển & toàn bộ nghiệp vụ quản trị /admin
│   │   └── api.routes.js       # JSON REST API (/api/health, /api/tours, /api/dashboard/revenue)
│   └── views/
│       ├── partials/           # Header, Footer, Tour Card, Payment Partner SVG Logos
│       ├── public/             # 20 giao diện khách hàng, đặt tour, E-Ticket, VAT Invoice, Portal
│       └── admin/              # 10 giao diện quản trị chuẩn doanh nghiệp
├── tests/
│   └── app.test.mjs            # Bộ kiểm thử tích hợp & bảo mật OWASP (Node Test Runner)
├── .env.example                # Mẫu biến môi trường (không chứa thông tin nhạy cảm)
├── package.json
└── vercel.json                 # Cấu hình rewrite & includeFiles cho Vercel Serverless
```

---

## 6. Đồng bộ cơ sở dữ liệu MongoDB Atlas

Hệ thống đọc/ghi trực tiếp trên database **`HV-Travel`** dùng chung với nền tảng ASP.NET Core:

| Collection | Vai trò nghiệp vụ |
|---|---|
| `Tours` | Danh mục tour, lịch trình từng ngày, điểm đến, giá theo độ tuổi (`Decimal128`), chỗ trống |
| `Bookings` | Đơn đặt tour, thông tin hành khách, nhật ký sự kiện (`events`, `historyLog`), giao dịch thanh toán |
| `Customers` | Tài khoản khách hàng (BCrypt `password` / `passwordHash`), điểm thưởng & phân khúc |
| `Users` | Tài khoản quản trị (`Admin`, `Manager`, `Staff`), trạng thái khóa đăng nhập sai |
| `Payments` | Lịch sử giao dịch VNPAY, MoMo, thẻ quốc tế và chuyển khoản ngân hàng |
| `Promotions` | Chiến dịch khuyến mãi, hạn mức lượt dùng (`usageCount` / `usageLimit`) và đơn tối thiểu |
| `Reviews` | Đánh giá xác thực từ đơn hàng và trạng thái kiểm duyệt (`Pending` / `Approved` / `Rejected`) |
| `TravelArticles` | Bài viết cẩm nang du lịch |
| `ContactMessages` | Yêu cầu tư vấn & báo giá đoàn từ trang Liên hệ |
| `AuditLogs` | Nhật ký kiểm toán bảo mật đa nền tảng (`ASP.NET` & `NodeJS-Web`) |

---

## 7. Danh mục tuyến đường & REST API

### JSON REST API
| Method | Endpoint | Quyền truy cập | Mô tả |
|---|---|---|---|
| `GET` | `/api/ping` | Công khai | Kiểm tra khởi chạy Serverless, trạng thái view EJS, biến môi trường và cache |
| `GET` | `/api/health` | Công khai | Kiểm tra trạng thái server và ping MongoDB Atlas |
| `GET` | `/api/tours?limit=20` | Công khai | Danh sách tour mở bán kèm giá và ảnh chuẩn hóa (có Vercel Edge Cache) |
| `GET` | `/api/tours/:idOrSlug` | Công khai | Chi tiết đầy đủ một sản phẩm tour |
| `POST` | `/api/ai/chat` | Công khai (CSRF + AI Burst/Hourly/Token Guard) | Trợ lý tư vấn tour thật từ MongoDB, hỗ trợ trả về phiếu đặt chỗ nhanh |
| `POST` | `/api/ai/book` | Công khai (CSRF + Payment Rate Limit) | Tạo đơn đặt tour trực tiếp ngay từ khung chat trợ lý và cấp quyền thanh toán |
| `POST` | `/booking/validate-coupon` | Công khai (CSRF + Payment Rate Limit) | Kiểm tra mã khuyến mãi trực tiếp và tính mức giảm giá từ máy chủ |
| `GET` | `/api/ml/status` | Công khai | Trạng thái phiên bản, siêu tham số và chỉ số RMSE/MAE/HitRate@4 của mô hình SVD |
| `POST` | `/api/ml/recommend` | Công khai (CSRF) | Suy luận Top tour gợi ý cá nhân hóa (SVD User Vector + Session Fold-in) |
| `GET` | `/api/payments/vnpay-ipn` | Cổng VNPAY (HMAC-SHA512) | IPN đối soát giao dịch VNPAY Sandbox/Production (chống sửa số tiền + idempotent) |
| `POST` | `/api/payments/momo-ipn` | Cổng MoMo (HMAC-SHA256) | Webhook IPN xác thực giao dịch MoMo v2 Sandbox/Production |
| `GET` | `/api/dashboard/revenue?range=week\|month\|year` | Admin JWT | Dữ liệu doanh thu tổng hợp cho biểu đồ `Chart.js` |

### Tuyến đường giao diện chính
- **Khách hàng:** `/`, `/tours`, `/tours/:idOrSlug`, `/destinations`, `/promotions`, `/inspiration`, `/inspiration/:slug`, `/lookup`, `/about`, `/contact`, `/auth/login`, `/auth/register`, `/portal`
- **Đặt chỗ & Chứng từ:** `/booking/create/:tourId`, `/booking/payment/:id`, `/booking/success/:id`, `/booking/eticket/:id`, `/booking/invoice/:id`
- **Quản trị:** `/admin/login`, `/admin`, `/admin/tours`, `/admin/tours/create`, `/admin/tours/:id/edit`, `/admin/bookings`, `/admin/bookings/:id`, `/admin/customers`, `/admin/payments`, `/admin/promotions`, `/admin/reviews`, `/admin/security`

---

## 8. Hướng dẫn cài đặt & chạy cục bộ

### Yêu cầu môi trường
- **Node.js** `>= 18.0.0` (khuyến nghị Node.js 20+ / 24 LTS)
- Chuỗi kết nối **MongoDB Atlas** (`MONGODB_URI`) tới database `HV-Travel`

### Các bước thực hiện

```bash
# 1. Clone repository
git clone https://github.com/vudev205/HV-Travel-Nodejs.git
cd HV-Travel-Nodejs

# 2. Cài đặt thư viện
npm install

# 3. Tạo tệp cấu hình môi trường
cp .env.example .env
```

Cập nhật các biến môi trường trong tệp `.env`:

```env
MONGODB_URI=mongodb+srv://<username>:<password>@<cluster>.mongodb.net/HV-Travel?retryWrites=true&w=majority
MONGODB_DB=HV-Travel
JWT_SECRET=<chuoi-ngau-nhien-toi-thieu-32-ky-tu>
CSRF_SECRET=<chuoi-ngau-nhien-toi-thieu-32-ky-tu>
PORT=3000
NODE_ENV=development
```

Khởi chạy ứng dụng:

```bash
# Chạy chế độ phát triển (tự động tải lại khi sửa mã nguồn)
npm run dev

# Hoặc chạy tiêu chuẩn
npm start
```

Truy cập:
- Trang khách hàng: `http://localhost:3000`
- Cổng quản trị: `http://localhost:3000/admin`
- Kiểm tra kết nối DB: `http://localhost:3000/api/health`

---

## 9. Hướng dẫn triển khai lên Vercel

Dự án đã được cấu hình sẵn cho **Vercel Serverless** với [vercel.json](vercel.json) và [api/index.js](api/index.js) (bao gồm `includeFiles: "src/views/**"` để đóng gói đầy đủ template EJS).

### Triển khai trực tiếp từ Vercel Dashboard
1. Truy cập [vercel.com/new](https://vercel.com/new) và chọn **Import Git Repository** -> chọn repo **`HV-Travel-Nodejs`**.
2. Giữ nguyên **Framework Preset: Other** và **Root Directory: `./`**.
3. Mở mục **Environment Variables** và thêm 5 biến sau:
   - `MONGODB_URI`: Chuỗi kết nối MongoDB Atlas (đảm bảo đã mở Network Access `0.0.0.0/0` trên MongoDB Atlas để Vercel Serverless kết nối được).
   - `MONGODB_DB`: `HV-Travel`
   - `JWT_SECRET`: Chuỗi bí mật ngẫu nhiên (64 ký tự hex)
   - `CSRF_SECRET`: Chuỗi bí mật ngẫu nhiên (64 ký tự hex)
   - `GROQ_API_KEY`: API key từ [console.groq.com](https://console.groq.com/) cho Trợ lý AI (tùy chọn `GROQ_MODEL=openai/gpt-oss-120b`)
   - `EMAIL_USER`: Địa chỉ Gmail gửi OTP đặt lại mật khẩu (dùng chung với `HV-Travel API`)
   - `EMAIL_PASSWORD`: Mật khẩu ứng dụng Gmail (App Password 16 ký tự)
   - `NODE_ENV`: `production`
4. Nhấn **Deploy** và kiểm tra endpoint `/api/health` sau khi build hoàn tất.

---

## 10. Kiểm thử tự động

Chạy bộ kiểm thử tích hợp & bảo mật OWASP bằng **Node.js Built-in Test Runner** (không cần thư viện test ngoài):

```bash
npm test
```

Phạm vi kiểm thử (`tests/app.test.mjs` — **22/22 test cases**):
- Kết nối thực tế tới MongoDB Atlas `HV-Travel`, kiểm tra HTTP security headers (`CSP`, `X-Content-Type-Options`, `X-Robots-Tag: noai`) và render HTTP 200 cho toàn bộ trang công khai + chi tiết tour
- Chặn tấn công **OWASP Top 10**: IDOR (`403`), CSRF (`403`), NoSQL injection sanitizer, SSRF URL allowlist, Admin `no-store`, sao lưu JSON + phát hiện giả mạo chữ ký **SHA-256**
- Kiểm thử **Admin 2FA TOTP (RFC 6238)** + mã dự phòng, **Anti-AI-Scraper** (`/robots.txt` + chặn `GPTBot` `403`), **chống bào token AI** (>500 ký tự `400`, chống lặp `429`) và **đặt tour trực tiếp qua bot** (`POST /api/ai/book`)
- Kiểm thử **nghiệp vụ lữ hành cốt lõi**: lịch khởi hành & gợi ý ghép đoàn, tính giá Người lớn/Trẻ em/Em bé/Phòng đơn/Cọc 30%, kiểm tra mã khuyến mãi trực tiếp (`POST /booking/validate-coupon`)
- Kiểm thử luồng đăng nhập Admin & render HTTP 200 toàn bộ 21 tuyến quản trị (bao gồm `/admin/cms?tab=settings`, `/admin/ml`, `/admin/security`) + API doanh thu + mô hình Biased SVD ML + Quên mật khẩu OTP

---

## Giấy phép & Học thuật

Dự án được phát triển phục vụ học phần **Ngôn ngữ kịch bản** (HV-Travel Full-Stack Node.js Edition).
