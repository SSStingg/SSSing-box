[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box は、セルフホスト型のシングルページ sing-box プロキシパネルです。すべてのプロキシノードを 1 ページから管理できます。ワンクリックインストール、ワンクリックセットアップ、ミニマルな設計 — ノードには最適なプリセット（VLESS + Reality + TCP + xtls-rprx-vision など）があらかじめ用意されているため、手作業で調整するものはありません。インストールするだけで、すぐに使えます。

sing-box コア上に構築され、13 種類のプロトコル、ワンクリックのチェーンルーティング（マルチホップのプロキシチェーン）、および sing-box クライアント（Hiddify、sing-box、Karing）と Clash / Mihomo 向けのサブスクリプションに対応しています。パネルインターフェースは 16 言語で利用できます。

## ワンクリックインストール

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

インストール後、パネルの URL、ユーザー名、パスワード（自動生成）が表示されます。

![Home](docs/screenshots/1-home.png)
![Add node](docs/screenshots/2-add.png)
![Chain routing](docs/screenshots/3-chain.png)
![Panel settings](docs/screenshots/4-settings.png)

## チェーンルーティング（ワンクリックのマルチホップ）

1 つの A ノード（入口）と複数の B ノード（B1 / B2 / B3、および任意のフォールバック B）、グローバルな直接パススルー、A ノードの切り替えに対応しています。チェーン名は 3 つのサブスクリプション形式すべてに含まれます。Snell と ShadowTLS も B ノードにできます — 別のパネルからの `shadowtls://` の 1 行リンクを、B ノードの入力欄にそのまま貼り付けてください。

## 対応プロトコル

VLESS、Hysteria2、VMess、Shadowsocks、SOCKS5、HTTP、Trojan、WireGuard、TUIC、AnyTLS、Naive、Snell、ShadowTLS（Reality / WS / H2 / HTTPUpgrade / Cloudflare などのトランスポート付き）。

サブスクリプションは 3 つの形式で提供されます。デフォルトはプレーンなリンクリスト、`?format=singbox` は sing-box JSON（Hiddify / sing-box / Karing）、`?format=clash` は Mihomo YAML です。ShadowTLS には 1 行の `shadowtls://` リンクもあります（別のパネルに B ノードとして貼り付けてください）。WireGuard は sing-box JSON と Clash YAML でのみ提供されます。

## 言語

パネルは 16 言語に対応しています。簡体字中国語、繁体字中国語、英語、韓国語、ロシア語、ペルシャ語、トルコ語、ビルマ語、ベトナム語、スペイン語、フランス語、日本語、アラビア語、ヒンディー語、インドネシア語、タイ語です。デフォルトではブラウザの言語に従います。ログイン、初回セットアップ、設定の各ページで手動で切り替えることができ、選択は記憶されます。ペルシャ語とアラビア語は完全な右から左へのレイアウトを使用します。SSH メニューも同じ 16 言語に対応しています。install.sh は中国語と英語で利用できます。

## SSH メニュー

```bash
sssingbox
```

## アンインストール

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

すでに install.sh をローカルに持っている場合は、`bash install.sh uninstall` でも同じように動作します。

## ソースからビルド

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

バージョンなしでビルドすると dev ビルドになり、オンラインアップデートは dev ビルドを拒否します。バージョンを刻印するには、`-ldflags "-X sssingbox/internal/version.Version=<tag>"` を付けてビルドしてください。

## バージョン履歴

### v1.0.7 (2026-12-26)

- リバースプロキシ背後では、クライアント識別は X-Real-IP より X-Forwarded-For の最終ホップを優先します。転送された X-Real-IP を偽装してログイン制限や 2FA 信頼を回避できません。
- クライアント IP ヘッダーのないプロキシ経由リクエストは共有センチネルに集約され、ロックは 60 分から 2 分になりました。一人の失敗で全員がロックされません。
- ログインと 2FA 手順には同一オリジンリクエストが必要です（ログイン CSRF 対策）。

### v1.0.6 (2026-12-25)

- ローカルリバースプロキシ背後の loopback 信頼を強化し、2FA 一時認証情報をクライアント IP に結び付け、TOTP リプレイ防止を追加しました。
- パネルパス変更後の古い gzip ページ、標準 base64 SS リンク、Xray TCP+HTTP 偽装の誤変換（現在は未対応と報告）を修正しました。
- 警告：TCP+HTTP 偽装 B ノードを参照する既存チェーンは次回 Apply で失敗します（旧設定は継続）。リバースプロキシは Host を保持し X-Real-IP を上書きしてください。そうしないと変更リクエストが 403 を返す場合があります。

## 法的通知

<small>SSSing-box は sing-box プロキシ管理パネルであり、ネットワークセキュリティの学習、研究、テストのみを目的として提供されます。<br>本プロジェクトは、ネットワーク検閲の回避、検出の回避、または制限されたコンテンツへの違法なアクセスを提供したり、奨励したりするものではありません。ユーザーは自国または地域の法律および規制を遵守し、本プロジェクトの自己の使用について全責任を負わなければなりません。<br>中国本土の法律および規制に基づき、本プロジェクトは中国本土のユーザーが本プロジェクトをデプロイまたは使用することを明示的に禁止します。中国本土の居住者である場合は、本プロジェクトをデプロイしたり使用したりしないでください。<br>本プロジェクトは、明示的または黙示的な保証を一切伴わず、「現状のまま」提供されます。作者は、その使用から生じるいかなる結果についても責任を負いません。</small>
