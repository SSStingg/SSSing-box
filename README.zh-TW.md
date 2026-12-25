[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box 是一款自架的單頁 sing-box 代理面板：在同一個頁面管理你的所有代理節點。一鍵安裝、一鍵設定，設計極簡——節點內建最佳預設（VLESS + Reality + TCP + xtls-rprx-vision 等），無需手動調校。裝好就能用。

它以 sing-box 核心為基礎，支援 13 種協定、一鍵鏈式路由（多跳代理串接），並提供 sing-box 用戶端（Hiddify、sing-box、Karing）與 Clash / Mihomo 的訂閱。面板介面提供 16 種語言。

## 一鍵安裝

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

安裝完成後會印出面板網址、使用者名稱與密碼（自動產生）。

![首頁](docs/screenshots/1-home.png)
![新增節點](docs/screenshots/2-add.png)
![鏈式路由](docs/screenshots/3-chain.png)
![面板設定](docs/screenshots/4-settings.png)

## 鏈式路由（一鍵多跳）

一個 A 節點（入口）搭配多個 B 節點（B1 / B2 / B3，另有可選的備援 B），支援全域直連透傳與 A 節點切換。三種訂閱格式都包含鏈路名稱。Snell 與 ShadowTLS 也可作為 B 節點——把其他面板的 `shadowtls://` 單行連結直接貼進 B 節點欄位即可。

## 支援的協定

VLESS、Hysteria2、VMess、Shadowsocks、SOCKS5、HTTP、Trojan、WireGuard、TUIC、AnyTLS、Naive、Snell、ShadowTLS（搭配 Reality / WS / H2 / HTTPUpgrade / Cloudflare 等傳輸方式）。

訂閱提供三種格式：預設為純連結清單，`?format=singbox` 為 sing-box JSON（Hiddify / sing-box / Karing），`?format=clash` 為 Mihomo YAML。ShadowTLS 另有單行 `shadowtls://` 連結（可貼到其他面板作為 B 節點）。WireGuard 僅提供於 sing-box JSON 與 Clash YAML 中。

## 語言

面板支援 16 種語言：簡體中文、繁體中文、英文、韓文、俄文、波斯文、土耳其文、緬甸文、越南文、西班牙文、法文、日文、阿拉伯文、印地文、印尼文與泰文。預設跟隨瀏覽器語言；可在登入頁、首次設定頁與設定頁手動切換，選擇會被記住。波斯文與阿拉伯文採用完整的由右至左版面。SSH 選單支援相同的 16 種語言；install.sh 提供中文與英文。

## SSH 選單

```bash
sssingbox
```

## 解除安裝

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

如果你本機已有 install.sh，執行 `bash install.sh uninstall` 效果相同。

## 從原始碼建置

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

未標記版本的建置會成為開發版（dev build），線上更新會拒絕開發版。如要標記版本，請以 `-ldflags "-X sssingbox/internal/version.Version=<tag>"` 建置。

## 版本記錄

### v1.0.7（2026-12-26）

- 反向代理後用戶端身分優先取 X-Forwarded-For 末跳而非 X-Real-IP，透傳的 X-Real-IP 無法再偽造繞過登入限流或 2FA 信任。
- 反向代理不帶用戶端 IP 頭的請求共享哨兵桶，鎖定時間由 60 分鐘降為 2 分鐘，一人輸錯不再鎖死全部反向代理使用者。
- 登入與 2FA 步驟須同源請求（防登入 CSRF）。

### v1.0.6（2026-12-25）

- 強化本機反向代理後的回環信任，2FA 臨時憑證綁定用戶端 IP，新增 TOTP 防重放。
- 修復改面板路徑後 gzip 舊頁面、標準 base64 SS 連結、Xray TCP+HTTP 偽裝被誤轉（現回報不支援）。
- 警告：既有鏈引用 TCP+HTTP 偽裝 B 節點時下次 Apply 會報錯（舊設定續跑）；反向代理須保留 Host 並覆寫 X-Real-IP，否則變更請求可能 403。

## 法律聲明

<small>SSSing-box 是一款 sing-box 代理管理面板，僅供網路安全學習、研究與測試使用。<br>本專案不提供、也不鼓勵繞過網路審查、規避偵測或非法存取受限內容。使用者必須遵守所在國家或地區的法律法規，並對自己使用本專案的行為負全部責任。<br>依據中國大陸的法律法規，本專案明確禁止中國大陸境內使用者部署或使用本專案。如果你是中國大陸居民，請勿部署或使用本專案。<br>本專案以「現況」提供，不附帶任何明示或默示的擔保。作者對使用本專案所產生的任何後果不承擔任何責任。</small>
