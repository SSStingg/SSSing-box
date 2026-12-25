[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box là một bảng điều khiển proxy sing-box tự lưu trữ, chỉ gồm một trang: quản lý tất cả các node proxy của bạn từ một trang duy nhất. Cài đặt chỉ với một cú nhấp, thiết lập chỉ với một cú nhấp, thiết kế tối giản — các node đi kèm với các thiết lập sẵn tối ưu (VLESS + Reality + TCP + xtls-rprx-vision và nhiều hơn nữa), vì vậy không cần phải tinh chỉnh thủ công. Chỉ cần cài đặt là dùng được ngay.

Được xây dựng trên lõi sing-box, nó hỗ trợ 13 giao thức, định tuyến chuỗi chỉ với một cú nhấp (nối chuỗi proxy nhiều chặng) và các đăng ký cho các client sing-box (Hiddify, sing-box, Karing) cùng Clash / Mihomo. Giao diện bảng điều khiển có sẵn bằng 16 ngôn ngữ.

## Cài đặt chỉ với một cú nhấp

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

Sau khi cài đặt, nó sẽ in ra URL của bảng điều khiển, tên người dùng và mật khẩu (được tạo tự động).

![Home](docs/screenshots/1-home.png)
![Add node](docs/screenshots/2-add.png)
![Chain routing](docs/screenshots/3-chain.png)
![Panel settings](docs/screenshots/4-settings.png)

## Định tuyến chuỗi (nhiều chặng chỉ với một cú nhấp)

Một node A (điểm vào) với nhiều node B (B1 / B2 / B3, cộng với một node B dự phòng tùy chọn), chế độ truyền thẳng trực tiếp toàn cục và khả năng chuyển đổi node A. Tên chuỗi được bao gồm trong cả ba định dạng đăng ký. Snell và ShadowTLS cũng có thể là node B — chỉ cần dán một liên kết một dòng `shadowtls://` từ một bảng điều khiển khác thẳng vào ô node B.

## Các giao thức được hỗ trợ

VLESS, Hysteria2, VMess, Shadowsocks, SOCKS5, HTTP, Trojan, WireGuard, TUIC, AnyTLS, Naive, Snell, ShadowTLS (với Reality / WS / H2 / HTTPUpgrade / Cloudflare và các phương thức truyền tải khác).

Đăng ký có ba định dạng: mặc định là một danh sách liên kết thuần, `?format=singbox` cho một JSON sing-box (Hiddify / sing-box / Karing) và `?format=clash` cho một YAML Mihomo. ShadowTLS cũng có một liên kết một dòng `shadowtls://` (dán nó vào một bảng điều khiển khác làm node B). WireGuard chỉ được cung cấp trong JSON sing-box và YAML Clash.

## Ngôn ngữ

Bảng điều khiển hỗ trợ 16 ngôn ngữ: Tiếng Trung giản thể, Tiếng Trung phồn thể, Tiếng Anh, Tiếng Hàn, Tiếng Nga, Tiếng Ba Tư, Tiếng Thổ Nhĩ Kỳ, Tiếng Miến Điện, Tiếng Việt, Tiếng Tây Ban Nha, Tiếng Pháp, Tiếng Nhật, Tiếng Ả Rập, Tiếng Hindi, Tiếng Indonesia và Tiếng Thái. Theo mặc định, nó theo ngôn ngữ trình duyệt của bạn; bạn có thể chuyển đổi thủ công trên các trang đăng nhập, thiết lập lần đầu và cài đặt, và lựa chọn sẽ được ghi nhớ. Tiếng Ba Tư và tiếng Ả Rập sử dụng bố cục từ phải sang trái đầy đủ. Menu SSH hỗ trợ cùng 16 ngôn ngữ đó; install.sh có sẵn bằng tiếng Trung và tiếng Anh.

## Menu SSH

```bash
sssingbox
```

## Gỡ cài đặt

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

Nếu bạn đã có install.sh ở máy cục bộ, `bash install.sh uninstall` cũng hoạt động tương tự.

## Xây dựng từ mã nguồn

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

Một bản xây dựng không có phiên bản sẽ trở thành bản dựng dev, và các bản cập nhật trực tuyến sẽ từ chối các bản dựng dev. Để đóng dấu một phiên bản, hãy xây dựng với `-ldflags "-X sssingbox/internal/version.Version=<tag>"`.

## Lịch sử phiên bản

### v1.0.7 (2026-12-26)

- Sau reverse proxy, danh tính máy khách ưu tiên chặng cuối X-Forwarded-For hơn X-Real-IP, để X-Real-IP được chuyển tiếp không thể giả mạo nhằm vượt giới hạn đăng nhập hoặc niềm tin 2FA.
- Yêu cầu qua proxy không có tiêu đề IP máy khách dùng chung nhóm sentinel, khóa 2 phút thay vì 60, để lỗi của một người không khóa tất cả.
- Đăng nhập và bước 2FA yêu cầu yêu cầu cùng nguồn (chống CSRF đăng nhập).

### v1.0.6 (2026-12-25)

- Siết chặt niềm tin loopback sau reverse proxy cục bộ, gắn thông tin xác thực tạm thời 2FA với IP máy khách và thêm chống phát lại TOTP.
- Sửa trang gzip cũ sau khi đổi đường dẫn panel, liên kết SS base64 chuẩn và chuyển đổi sai ngụy trang Xray TCP+HTTP (nay báo không hỗ trợ).
- Cảnh báo: chuỗi hiện có tham chiếu nút B ngụy trang TCP+HTTP sẽ lỗi ở lần Apply tiếp theo (cấu hình cũ vẫn chạy). Reverse proxy phải giữ Host và ghi đè X-Real-IP, nếu không yêu cầu thay đổi có thể trả 403.

## Thông báo pháp lý

<small>SSSing-box là một bảng điều khiển quản lý proxy sing-box, chỉ được cung cấp cho việc học tập, nghiên cứu và kiểm thử an ninh mạng.<br>Dự án này không cung cấp hoặc khuyến khích việc vượt qua kiểm duyệt mạng, trốn tránh việc phát hiện, hoặc truy cập trái phép nội dung bị hạn chế. Người dùng phải tuân thủ luật pháp và quy định của quốc gia hoặc khu vực của họ, và chịu toàn bộ trách nhiệm về việc sử dụng dự án này của chính họ.<br>Theo luật pháp và quy định của Trung Quốc đại lục, dự án này nghiêm cấm người dùng tại Trung Quốc đại lục triển khai hoặc sử dụng nó. Nếu bạn là cư dân của Trung Quốc đại lục, vui lòng không triển khai hoặc sử dụng dự án này.<br>Dự án này được cung cấp "nguyên trạng", không có bất kỳ bảo đảm rõ ràng hay ngụ ý nào. Tác giả không chịu trách nhiệm về bất kỳ hậu quả nào phát sinh từ việc sử dụng nó.</small>
