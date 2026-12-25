[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

单页面代理面板（SingBox 极简代理面板）：一个页面管全部节点，基于 sing-box 内核，支持 13 种协议，面板界面支持 16 种语言。

**预设最佳配置，一键安装，一键配置，一键链式分流，极简。** 节点默认就是最优档位（VLESS + Reality + TCP + xtls-rprx-vision 等），不用一个个参数调；装完就能用，不用再配。

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

装完直接打印面板地址、账号、密码（自动生成）。

![主页](docs/screenshots/1-home.png)
![添加节点](docs/screenshots/2-add.png)
![链式](docs/screenshots/3-chain.png)
![面板设置](docs/screenshots/4-settings.png)

## 链式分流（一键多跳）

一个 A 节点（入口）配多个 B 节点（B1 / B2 / B3，外加可选兜底 B），全局直通、A 节点切换；三种订阅格式都带链名。Snell、ShadowTLS 也能做 B 节点，另一台面板的 `shadowtls://` 单行链接直接粘进 B 节点框就能用。

## 支持的协议

VLESS、Hysteria2、VMess、Shadowsocks、SOCKS5、HTTP、Trojan、WireGuard、TUIC、AnyTLS、Naive、Snell、ShadowTLS（含 Reality / WS / H2 / HTTPUpgrade / CF 等搭建方式）。

订阅分三种格式：默认链接列表，`?format=singbox` 给 Hiddify / sing-box / Karing 的 JSON，`?format=clash` 给 mihomo 的 YAML；ShadowTLS 也有单行 shadowtls:// 链接（可直接粘贴到另一台面板做 B 节点），WireGuard 仅在 Sing-box JSON 与 Clash YAML 中下发。

## 多语言

面板支持 16 种语言：简体中文、繁体中文、英文、韩语、俄语、波斯语、土耳其语、缅甸语、越南语、西班牙语、法语、日语、阿拉伯语、印地语、印尼语、泰语。默认跟随浏览器语言，也可在登录页、初始化页和设置页手动切换并记住选择；波斯语、阿拉伯语为完整的从右到左布局。SSH 菜单支持同样的 16 种语言，install.sh 提供中英双语。

## SSH 菜单

```bash
sssingbox
```

## 卸载

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # 数据目录保留，彻底删除：rm -rf /var/lib/sssingbox
```

本地已有 install.sh 时，`bash install.sh uninstall` 也一样。

## 自己编译

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

不带版本号编译出来是 dev 版，在线更新会拒绝 dev 版；需要版本号时编译加 `-ldflags "-X sssingbox/internal/version.Version=<标签>"`。

## 版本记录

### v1.0.7（2026-12-26）

- 反代后客户端身份优先取 X-Forwarded-For 末跳而非 X-Real-IP，透传的 X-Real-IP 无法再伪造绕过登录限流或 2FA 信任。
- 反代不带客户端 IP 头的请求共享哨兵桶，锁定时间由 60 分钟降为 2 分钟，一人输错不再锁死全部反代用户。
- 登录与 2FA 步骤须同源请求（防登录 CSRF）。

### v1.0.6（2026-12-25）

- 强化本机反代后的回环信任，2FA 临时凭证绑定客户端 IP，增加 TOTP 防重放。
- 修复改面板路径后 gzip 旧页面、标准 base64 SS 链接、Xray TCP+HTTP 伪装被误转（现报不支持）。
- 预警：存量链引用 TCP+HTTP 伪装 B 节点时下次 Apply 会报错（旧配置续跑），须换链或换 B 节点；反代须保留 Host 并覆盖 X-Real-IP，否则变更请求可能 403。

## 法律声明

<small>本项目（SSSing-box）是一个 sing-box 代理管理面板，仅供网络安全学习、研究与测试使用。<br>本项目不提供、不鼓励任何绕过网络审查、规避检测、非法访问受限内容的行为。使用者应当遵守所在国家和地区的法律法规，并自行承担使用本项目的一切责任。<br>根据中国大陆地区相关法律法规，本项目明确禁止中国大陆地区用户部署与使用。如您是中国大陆居民，请勿部署或使用本项目。<br>本项目按“现状”提供，作者不提供任何明示或暗示的担保，不对使用本项目造成的任何后果承担责任。</small>
