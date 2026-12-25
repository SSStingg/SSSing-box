[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box is a self-hosted, single-page sing-box proxy panel: manage all your proxy nodes from one page. One-click install, one-click setup, minimal by design — nodes ship with optimal presets (VLESS + Reality + TCP + xtls-rprx-vision and more), so there is nothing to tune by hand. Install it and it just works.

Built on the sing-box core, it supports 13 protocols, one-click chain routing (multi-hop proxy chaining), and subscriptions for sing-box clients (Hiddify, sing-box, Karing) and Clash / Mihomo. The panel interface is available in 16 languages.

## One-click install

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

After installation it prints the panel URL, username and password (auto-generated).

![Home](docs/screenshots/1-home.png)
![Add node](docs/screenshots/2-add.png)
![Chain routing](docs/screenshots/3-chain.png)
![Panel settings](docs/screenshots/4-settings.png)

## Chain routing (one-click multi-hop)

One A node (entry) with multiple B nodes (B1 / B2 / B3, plus an optional fallback B), global direct passthrough, and A-node switching. Chain names are included in all three subscription formats. Snell and ShadowTLS can also be B nodes — paste a `shadowtls://` single-line link from another panel straight into the B-node box.

## Supported protocols

VLESS, Hysteria2, VMess, Shadowsocks, SOCKS5, HTTP, Trojan, WireGuard, TUIC, AnyTLS, Naive, Snell, ShadowTLS (with Reality / WS / H2 / HTTPUpgrade / Cloudflare and other transports).

Subscriptions come in three formats: a plain link list by default, `?format=singbox` for a sing-box JSON (Hiddify / sing-box / Karing), and `?format=clash` for a Mihomo YAML. ShadowTLS also has a single-line `shadowtls://` link (paste it into another panel as a B node). WireGuard is only served in the sing-box JSON and Clash YAML.

## Languages

The panel supports 16 languages: Simplified Chinese, Traditional Chinese, English, Korean, Russian, Persian, Turkish, Burmese, Vietnamese, Spanish, French, Japanese, Arabic, Hindi, Indonesian and Thai. It follows your browser language by default; you can switch manually on the login, first-run setup and settings pages, and the choice is remembered. Persian and Arabic use a full right-to-left layout. The SSH menu supports the same 16 languages; install.sh is available in Chinese and English.

## SSH menu

```bash
sssingbox
```

## Uninstall

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

If you already have install.sh locally, `bash install.sh uninstall` works the same.

## Build from source

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

A build without a version comes out as a dev build, and online updates refuse dev builds. To stamp a version, build with `-ldflags "-X sssingbox/internal/version.Version=<tag>"`.

## Changelog

### v1.0.7 (2026-12-26)

- Behind a reverse proxy, the client identity now prefers the last X-Forwarded-For hop over X-Real-IP, so a passed-through X-Real-IP can no longer be spoofed to bypass login rate limiting or 2FA trust.
- Requests arriving through a proxy without any client-IP header share a sentinel bucket whose lockout is now 2 minutes instead of 60, so one person's failed logins cannot lock out everyone behind the proxy.
- Login and the 2FA step now require a same-origin request (login CSRF protection).

### v1.0.6 (2026-12-25)

- Hardened loopback trust behind a local reverse proxy, bound 2FA temporary credentials to the client IP, and added TOTP replay protection.
- Fixed stale gzip panel pages after changing the panel path, standard-base64 Shadowsocks links, and Xray TCP+HTTP camouflage being silently misconverted (now reported as unsupported).
- Warning: existing chains that reference a TCP+HTTP camouflage B node will fail the next Apply (the old config keeps running) until that chain or B node is replaced. Behind a reverse proxy, preserve the Host header and overwrite X-Real-IP, otherwise change requests may return 403.

## Legal notice

<small>SSSing-box is a sing-box proxy management panel, provided for network security learning, research and testing only.<br>This project does not provide or encourage bypassing network censorship, evading detection, or illegally accessing restricted content. Users must comply with the laws and regulations of their country or region, and bear full responsibility for their own use of this project.<br>Under the laws and regulations of mainland China, this project expressly prohibits users in mainland China from deploying or using it. If you are a resident of mainland China, please do not deploy or use this project.<br>This project is provided "as is", without any express or implied warranty. The author assumes no liability for any consequences arising from its use.</small>
