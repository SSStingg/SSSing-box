[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box adalah panel proksi sing-box satu halaman yang di-host sendiri: kelola semua node proksi Anda dari satu halaman. Instalasi satu klik, penyiapan satu klik, minimalis dalam desain — node dilengkapi preset optimal (VLESS + Reality + TCP + xtls-rprx-vision dan lainnya), sehingga tidak ada yang perlu disesuaikan secara manual. Instal dan langsung berfungsi.

Dibangun di atas inti sing-box, panel ini mendukung 13 protokol, perutean berantai satu klik (perantaian proksi multi-hop), dan langganan untuk klien sing-box (Hiddify, sing-box, Karing) serta Clash / Mihomo. Antarmuka panel tersedia dalam 16 bahasa.

## Instalasi satu klik

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

Setelah instalasi, panel mencetak URL panel, nama pengguna, dan kata sandi (dibuat secara otomatis).

![Beranda](docs/screenshots/1-home.png)
![Tambah node](docs/screenshots/2-add.png)
![Perutean berantai](docs/screenshots/3-chain.png)
![Pengaturan panel](docs/screenshots/4-settings.png)

## Perutean berantai (multi-hop satu klik)

Satu node A (pintu masuk) dengan beberapa node B (B1 / B2 / B3, ditambah node B cadangan opsional), penerusan langsung global, dan pergantian node A. Nama rantai disertakan dalam ketiga format langganan. Snell dan ShadowTLS juga dapat menjadi node B — tempel tautan satu baris `shadowtls://` dari panel lain langsung ke kotak node B.

## Protokol yang didukung

VLESS, Hysteria2, VMess, Shadowsocks, SOCKS5, HTTP, Trojan, WireGuard, TUIC, AnyTLS, Naive, Snell, ShadowTLS (dengan Reality / WS / H2 / HTTPUpgrade / Cloudflare dan transport lainnya).

Langganan tersedia dalam tiga format: daftar tautan biasa secara default, `?format=singbox` untuk JSON sing-box (Hiddify / sing-box / Karing), dan `?format=clash` untuk YAML Mihomo. ShadowTLS juga memiliki tautan satu baris `shadowtls://` (tempel ke panel lain sebagai node B). WireGuard hanya disediakan dalam JSON sing-box dan YAML Clash.

## Bahasa

Panel mendukung 16 bahasa: Tionghoa Sederhana, Tionghoa Tradisional, Inggris, Korea, Rusia, Persia, Turki, Burma, Vietnam, Spanyol, Prancis, Jepang, Arab, Hindi, Indonesia, dan Thai. Secara default panel mengikuti bahasa peramban Anda; Anda dapat beralih secara manual di halaman masuk, penyiapan pertama, dan pengaturan, dan pilihan tersebut akan diingat. Bahasa Persia dan Arab menggunakan tata letak kanan-ke-kiri secara penuh. Menu SSH mendukung 16 bahasa yang sama; install.sh tersedia dalam bahasa Tionghoa dan Inggris.

## Menu SSH

```bash
sssingbox
```

## Copot pemasangan

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

Jika Anda sudah memiliki install.sh secara lokal, `bash install.sh uninstall` berfungsi dengan cara yang sama.

## Bangun dari sumber

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

Build tanpa versi akan menjadi build dev, dan pembaruan daring menolak build dev. Untuk mencantumkan versi, bangun dengan `-ldflags "-X sssingbox/internal/version.Version=<tag>"`.

## Riwayat versi

### v1.0.7 (2026-12-26)

- Di belakang reverse proxy, identitas klien kini mengutamakan hop terakhir X-Forwarded-For daripada X-Real-IP, sehingga X-Real-IP yang diteruskan tidak dapat dipalsukan untuk melewati batas login atau kepercayaan 2FA.
- Permintaan proxy tanpa header IP klien berbagi grup sentinel dengan kunci 2 menit, bukan 60, agar kegagalan satu orang tidak mengunci semua.
- Login dan langkah 2FA memerlukan permintaan asal yang sama (perlindungan CSRF login).

### v1.0.6 (2026-12-25)

- Kepercayaan loopback di belakang reverse proxy lokal diperketat, kredensial sementara 2FA diikat ke IP klien, dan perlindungan replay TOTP ditambahkan.
- Memperbaiki halaman gzip usang setelah mengganti jalur panel, tautan SS base64 standar, dan konversi salah kamuflase Xray TCP+HTTP (kini dilaporkan tidak didukung).
- Peringatan: rantai yang ada yang merujuk node B kamuflase TCP+HTTP akan gagal pada Apply berikutnya (konfigurasi lama tetap berjalan). Reverse proxy harus mempertahankan Host dan menimpa X-Real-IP, jika tidak permintaan perubahan dapat mengembalikan 403.

## Pemberitahuan hukum

<small>SSSing-box adalah panel manajemen proksi sing-box, yang disediakan hanya untuk pembelajaran, penelitian, dan pengujian keamanan jaringan.<br>Proyek ini tidak menyediakan atau mendorong pengelakan sensor jaringan, penghindaran deteksi, atau akses ilegal ke konten yang dibatasi. Pengguna harus mematuhi hukum dan peraturan negara atau wilayah mereka, dan menanggung tanggung jawab penuh atas penggunaan proyek ini oleh mereka sendiri.<br>Berdasarkan hukum dan peraturan Tiongkok daratan, proyek ini secara tegas melarang pengguna di Tiongkok daratan untuk menerapkan atau menggunakannya. Jika Anda adalah penduduk Tiongkok daratan, mohon jangan menerapkan atau menggunakan proyek ini.<br>Proyek ini disediakan "apa adanya", tanpa jaminan tersurat maupun tersirat apa pun. Penulis tidak bertanggung jawab atas segala konsekuensi yang timbul dari penggunaannya.</small>
