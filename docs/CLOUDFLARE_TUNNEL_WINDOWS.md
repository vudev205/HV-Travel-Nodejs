# Hướng dẫn chạy HV-Travel Node.js trên Windows + Subdomain qua Cloudflare Tunnel

> **Ưu điểm:** Miễn phí 100%, không cần Vercel/VPS, không cần mở port router, ẩn hoàn toàn IP máy tính gốc (`127.0.0.1:3000`), và tự động có **HTTPS (TLS 1.3) + HSTS + Cloudflare CDN + Cloud WAF + Anti-DDoS** trên subdomain của bạn (ví dụ: `travel.tenmiencuaban.com`).

---

## Bước 1 — Tạo Tunnel trên Cloudflare Zero Trust (nhanh nhất, 2 phút)

1. Đảm bảo tên miền chính (`tenmiencuaban.com`) đã gắn vào tài khoản **Cloudflare** (trạng thái **Active**).
2. Vào **Cloudflare Dashboard** → chọn **Zero Trust** (hoặc truy cập `https://one.dash.cloudflare.com`) → **Networks** → **Tunnels** → bấm **Create a tunnel**.
3. Chọn **Cloudflared** → đặt tên tunnel (ví dụ: `hv-travel-win`) → bấm **Save tunnel**.
4. Ở bước **Install and run a connector**, copy chuỗi **Token** dài ngay sau `--token` (ví dụ `eyJhIjoi...`).
   *(Máy Windows của bạn đã cài sẵn `cloudflared`, không cần cài lại).*
5. Chuyển sang tab **Public Hostname** → bấm **Add a public hostname**:
   - **Subdomain:** `travel` *(hoặc tên bạn muốn, ví dụ `hvtravel`, `booking`)*
   - **Domain:** chọn `tenmiencuaban.com`
   - **Service Type:** `HTTP`
   - **URL:** `127.0.0.1:3000`
   - Bấm **Save hostname** — Cloudflare sẽ **tự động tạo bản ghi DNS CNAME (Proxied — mây cam)** cho `travel.tenmiencuaban.com`!

---

## Bước 2 — Điền cấu hình vào `.env` và khởi chạy 1 lệnh duy nhất

Mở tệp `.env` trong thư mục `nodejs hv-travel` và thêm/cập nhật:

```env
CLOUDFLARE_TUNNEL_TOKEN=eyJhIjoi...<dán-token-ở-bước-1>
TRUST_CLOUDFLARE=true
FORCE_HTTPS=true
ENFORCE_ADMIN_2FA=true
ENFORCE_PASSWORD_ROTATION=true
SECURITY_ALERT_EMAIL=email-cua-ban@gmail.com
```

Khởi chạy đồng thời **HV-Travel Node.js (khóa chặt chỉ nghe `127.0.0.1:3000`)** + **Cloudflare Tunnel**:

```powershell
cd "e:\Backup Win 10 13-04-2026\HV-Travel\nodejs hv-travel"
npm.cmd run tunnel:start
```

Hoặc truyền trực tiếp token:

```powershell
.\scripts\start-cloudflare-tunnel.ps1 -Token "eyJhIjoi..."
```

Mở trình duyệt truy cập **`https://travel.tenmiencuaban.com`** (và kiểm tra `https://travel.tenmiencuaban.com/api/health`)!

*(Lưu ý: Nếu muốn tự chạy nền mỗi khi bật Windows, chỉ cần chạy 1 lần lệnh với quyền Administrator: `cloudflared service install <TOKEN>` và chạy Node.js bằng PM2/Task Scheduler).*

---

## Bước 3 — Bật đầy đủ lớp bảo vệ trên Cloudflare Dashboard (đạt chuẩn 10/10 tiêu chí)

Trong trang quản lý tên miền `tenmiencuaban.com` trên Cloudflare:

1. **SSL/TLS → Edge Certificates:**
   - Bật **Always Use HTTPS**
   - Bật **Automatic HTTPS Rewrites**
   - Bật **HTTP Strict Transport Security (HSTS)** (`max-age: 12 months`, `Include subdomains`, `Preload`)
   - **Minimum TLS Version:** `TLS 1.2`
2. **Security → Bots:**
   - Bật **Bot Fight Mode** (miễn phí).
3. **Security → WAF → Custom rules (gói Free được 5 rules):**
   - Tạo 1 rule tên `Block Sensitive Probes & Bad Bots` cho `Hostname equals travel.tenmiencuaban.com`: chặn đường dẫn chứa `/.env`, `/.git`, `/wp-admin`, `/phpmyadmin` → Action: **Block**.
4. **Security → WAF → Rate limiting rules (gói Free được 1 rule):**
   - Áp dụng cho `Hostname equals travel.tenmiencuaban.com` và URI Path bắt đầu bằng `/admin/login` hoặc `/auth/` → vượt `20 requests / 10 seconds` → Action: **Block** (hoặc **Managed Challenge**).
5. **Security → DDoS:**
   - Mặc định Cloudflare tự chống DDoS Layer 3/4/7 miễn phí. Khi cần demo chống DDoS mạnh, bật **Under Attack Mode** ngay trên trang Overview.
6. **Kiểm tra nhận IP thật (`CF-Connecting-IP`):**
   - Mã nguồn `src/middlewares/security.js` đã tự động đọc `CF-Connecting-IP` khi đi qua Cloudflare Tunnel, nên **WAF Auto-Ban**, **IP Blocklist**, **Rate Limiter** và **AuditLogs / SIEM** đều ghi nhận và chặn đúng IP thật của khách truy cập.

---

## Bước 4 — Lịch Sao lưu tự động trên Windows (thay Vercel Cron)

Do không deploy Vercel, bạn có 2 cách giữ sao lưu tự động định kỳ:
1. **GitHub Actions (khuyên dùng — chạy 24/7 kể cả khi tắt máy tính):** Đẩy code lên GitHub và thêm Secret `MONGODB_URI` trong Repo Settings → workflow `.github/workflows/scheduled-backup.yml` tự chạy Ngày/Tuần/Tháng.
2. **Windows Task Scheduler (lưu trực tiếp ra ổ đĩa máy tính + ổ cứng ngoài `BACKUP_SECONDARY_DIR`):**
   ```powershell
   schtasks /create /tn "HVTravel-Daily-Backup" /tr "cmd /c cd /d \"E:\Backup Win 10 13-04-2026\HV-Travel\nodejs hv-travel\" && node scripts\backup-db.js --tier=daily" /sc daily /st 09:00
   ```
