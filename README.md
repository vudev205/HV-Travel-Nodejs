# HV Travel — Node.js Enterprise Web Platform (Express + EJS + MongoDB Atlas)

Phiên bản **Node.js Full-Stack** tương đương hệ thống **HV Travel ASP.NET Core**, phục vụ đồ án môn **Ngôn ngữ kịch bản**, sử dụng chung cơ sở dữ liệu **MongoDB Atlas (`HV-Travel`)** và tối ưu triển khai **Vercel Serverless**.

## Kiến trúc & Công nghệ

- **Runtime & Framework:** Node.js 20+, Express 4, EJS Server-Side Rendering (SSR), Tailwind CSS, Chart.js.
- **Database:** MongoDB Atlas (`mongodb` Official Driver v6) kết nối chung database `HV-Travel` với hệ thống ASP.NET Core (`Tours`, `Bookings`, `Customers`, `Users`, `Payments`, `Promotions`, `Reviews`, `TravelArticles`, `ContactMessages`, `AuditLogs`).
- **Bảo mật OWASP Top 10:**
  - `helmet` với Content-Security-Policy (CSP) & HTTP security headers.
  - Double-Submit Signed HMAC CSRF (`hv_csrf`) trên toàn bộ POST form.
  - Stateless `HttpOnly` JWT session (`hv_node_admin`, `hv_node_customer`) tương thích hash BCrypt hiện có trong `Users` & `Customers`.
  - Anti-IDOR HMAC booking proof cookie bảo vệ thanh toán, vé điện tử và hóa đơn VAT.
  - Tính giá tour & kiểm tra mã giảm giá hoàn toàn phía máy chủ (Server-Side Authoritative Pricing).
  - Lọc HTML đầu ra bằng `sanitize-html` chống XSS và ghi nhận `AuditLogs`.
  - Giới hạn tốc độ yêu cầu (`express-rate-limit`) và khóa tạm tài khoản quản trị khi đăng nhập sai 5 lần.

## Phân hệ chức năng

1. **Cổng khách hàng (Public Storefront):** Trang chủ, Danh sách & lọc tour đa điều kiện, Chi tiết tour, Điểm đến theo vùng miền, Mã ưu đãi, Cẩm nang du lịch, Tra cứu đặt chỗ công khai, Đặt tour trực tuyến → Thanh toán → Vé điện tử (E-Ticket) & Hóa đơn VAT, Cổng thành viên (`/portal`), Chuyển đổi ngôn ngữ VI/EN.
2. **Cổng quản trị (Admin Backoffice `/admin`):** Bảng điều khiển KPI + Biểu đồ doanh thu (`Chart.js`), CRUD Sản phẩm Tour, Quản lý & cập nhật trạng thái Đơn đặt chỗ, Khách hàng, Đối soát thanh toán, Khuyến mãi, Kiểm duyệt đánh giá, Trung tâm Bảo mật & Nhật ký kiểm toán.
3. **JSON REST API:** `/api/health`, `/api/tours`, `/api/tours/:idOrSlug`, `/api/dashboard/revenue`.

## Chạy cục bộ (Local Development)

```bash
cp .env.example .env
# Điền MONGODB_URI, MONGODB_DB=HV-Travel, JWT_SECRET, CSRF_SECRET vào .env
npm install
npm test
npm start
```

Mở trình duyệt tại `http://localhost:3000` (trang khách) hoặc `http://localhost:3000/admin` (quản trị).

## Triển khai lên Vercel

Dự án đã cấu hình sẵn `vercel.json` và Serverless entry `api/index.js`.

```bash
npx vercel login
npx vercel --prod
```

Thiết lập các biến môi trường trên **Vercel Project Settings -> Environment Variables**:
- `MONGODB_URI`
- `MONGODB_DB` = `HV-Travel`
- `JWT_SECRET`
- `CSRF_SECRET`
- `NODE_ENV` = `production`
