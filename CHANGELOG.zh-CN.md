[English](CHANGELOG.md)

# 版本记录

## 1.0.7（2026-12-26）

- 反代后客户端身份键优先取 X-Forwarded-For 末跳而非 X-Real-IP。透传客户端 X-Real-IP 的反代无法再伪造登录限流与 2FA 信任所用的身份。反代须以追加方式写 X-Forwarded-For（`$proxy_add_x_forwarded_for`）此条才成立。
- 反代不带客户端 IP 头的请求共享哨兵身份桶，锁定时间由 60 分钟降为 2 分钟，一人登录失败不再锁死全部反代用户。
- 登录与 2FA 步骤须同源请求（防登录 CSRF）。

## 1.0.6（2026-12-25）

- 强化本机反代后的回环信任：特权只认直连回环且无转发头；身份键（登录限流、2FA 信任、临时凭证绑定）仅在回环对端时读 X-Real-IP / X-Forwarded-For 末跳，非法或回环值落哨兵键；外网伪造头忽略。
- 2FA 临时凭证绑定客户端 IP，TOTP 动态码防重放。
- 修复改面板路径后 gzip 旧页面、标准 base64 SS 链接、Xray TCP+HTTP 伪装被误转（现 16 语言报不支持，Snell obfs=http 不受影响）。
- 预警：存量链引用 TCP+HTTP 伪装 B 节点时下次 Apply 会报错（旧配置续跑），须换链或换 B 节点；反代须保留 Host 并覆盖 X-Real-IP，否则变更请求可能 403。
- 小修复：install.sh 自检真执行、登出须 POST+同源、公网 IP 严格校验、新装随机面板路径 8 位（存量不轮换）、401 带 code、restart 跳转/等待、核心 runner 退避重试+日志、端口占用 fail-closed、Reality 缺 pbk 拦截、dokodemo 启用拦截、删除 online 死字段。

## 1.0.5（2026-12-25）

- 面板多语言：16 种语言——简体中文、繁体中文、英文、韩语、俄语、波斯语、土耳其语、缅甸语、越南语、西班牙语、法语、日语、阿拉伯语、印地语、印尼语、泰语。默认跟随浏览器语言，登录页、初始化页、设置页可手动切换并记住；缺译先回退英文、再回退简体中文。API 报错信息同步本地化，用户数据（节点名、备注）不翻译不改动。
- 波斯语、阿拉伯语全站从右到左布局，含登录页、节点表、表单、链式分流与域名清单编辑器。
- SSH 菜单支持同样的 16 种语言；install.sh 提供中英双语。
- 多语言实测修三处：69 条译文占位符参数语序串位、订阅重置令牌实际已换却报错、域名编辑器占位符显示 HTML 实体。

## 1.0.4（2026-12-24）

- 链式分流域名清单编辑器：点击展开大编辑器，带搜索、行号和右侧 A-Z 首字母索引；「自动排序」勾选（默认不勾）勾上立即排序、保存也自动去重排序（符号→数字→字母），不勾保留原顺序和 `# AI类` 等分类注释行、右侧索引不显示。精确域名模式：勾选后选中行行首加 `=`，只匹配该域名本身、子域名不分流；不勾为后缀覆盖（本身+全部子域名）。两种模式可同组混用，均经真实流量实测。

- 登录提示说人话：密码错提示「密码错误」，用户名错提示「用户名错误」，用户名不存在提示「用户名不存在」（都错时分别提示），并显示还剩几次；前端不再把具体错误吞成「未登录」，2FA 动态码错、改密码旧密码错也显示原文。
- 防爆破锁定 15 分钟改 60 分钟：同一 IP 连续输错 5 次锁定 60 分钟，密码错与动态码错共用计数，输对密码不能清零绕过动态码限流。
- 2FA 信任 IP 改长期：同一 IP 二步验证只过第一次，后续登录免输动态码；已有的未过期信任登录后自动转长期。旧 2FA 绑定升级后原样保留可用。
- 回滚补洞：配置能过 check、但内核一启动就崩时，现在验同一进程连续存活满 3 秒才算应用成功，崩了自动回滚；已回滚 / 回滚失败 / 无上一份配置三种结局分清报错，不再谎称已回滚或无上一份可回滚。
- 2FA 接口不再吞错：密钥文件损坏时拒绝重生覆盖、直接报错且不发二维码，旧绑定与恢复码不动；开通保存失败不发恢复码。
- 代码审查 20 项修复：面板 TLS/请求头超时（慢握手不再长期占连接）；ACME 账户密钥损坏拒绝静默覆盖、域名列表分页查找、状态轮询加上限；Snell 缺 Host 改随机 SNI、不再回退 bing.com；install.sh 端口数字/范围校验、JSON 转义补全控制字符；更新包流式下载解包、不再整包入内存，更新失败不再卡在「运行中」；公网 IP 分片采集与系统信息下溢保护、PublicIP 防重复请求；证书残留清理与过期校验、Cloudflare Token 原子写入、上传大小限制；SS IPv6 与 Trojan 链接修正、端口范围校验与 Clash hop 归一化；日志裁剪加锁、数据库迁移错误检查、证书续期定时改 ticker、链式删表残留复查。

## 1.0.3（2026-11-23）

- 链式分流：单 A 多 B 分流（B1/B2/B3 + 可选兜底 B）、全局直通、A 节点切换；订阅三种格式均带链名。
- 链式静默降级全部改成报错：分流组引用的 B 节点不存在、兜底 B 节点不存在、全局直通的 B 节点不存在、入口 A 节点不存在时，应用配置直接失败并报明原因（旧配置继续跑），不再静默关链、跳组或改走直连；损坏的分流配置不再吞掉，ListChains 读到损坏的 routes JSON 时返回错误。
- Snell 可做 B 节点：ParseBLink 支持面板自己的 snell:// 链接（version=4 认作 v5，version=6 认作 v6；v5 的 HTTP 混淆进 obfs_mode/obfs_host）；sing-box 出站不认 version 5 与 obfs 字段，面板 v5 写线路版 4、v6 写 6。
- ShadowTLS 可做 B 节点：面板自定 shadowtls:// 链接格式（version/handshake/ss-method 省略时默认 3/gateway.icloud.com/2022-blake3-aes-128-gcm；内层 SS 密码必填）；SingBoxBOutbound 生成 SS 出站 + shadowtls detour 出站两个；本机 ShadowTLS 入站的分享链接改成单行 shadowtls://（可直接粘贴到另一台面板做 B 节点）；B 节点导入框支持 shadowtls://（9 种协议）；坏链接在解析或转换时即报错。
- Carbon 审查 21 项修复：面板双监听器改成异步首包探测；写锁不再包住全部列表接口；内核安装的流量统计器改用已加锁的 Reset；流量统计按“协议:端口”分键（SS 计 TCP+UDP 双份；Snell 归 TCP——实测其监听与数据面都是 TCP）；删 B 节点回归修复（分流链只剩最后一组且有兜底 B 时退化成 direct 走兜底）；Clash 订阅补外部 B 节点；ACME 按 RFC 8555 修；Clash“自动选择”分组不再是孤儿；sing-box 订阅 HY2 补 server_ports；自签证书域名/IP 变化时重签；安装脚本 .cli-credentials 写前转义 + umask、卸载清全部 sssingbox-* nft 表；前端 B 节点支持 snell://、登出后停掉延迟轮询、HY2 限速留空可清零；流量重置清全部当日记录。
- 测试中发现的两处追加修复：HY2 跳端口 nft 脚本 output 链的 priority dstnat 在 nft 里非法，改数字 -100；应用失败回滚后重应用一次（回滚后立即重应用把内核同步回库的状态）。
- Carbon 审查 6 项修复：SS 端口冲突补 UDP（新增 ProtocolsShareTransport，按传输层交集判断）；首次初始化跳转（doSetup 拿到 panel_path 后跳到新路径）；PublicIP/PublicIPv6 加锁；流量限额自动停用加锁（checkQuota 拆分，PUT 不死锁）；前端 ShadowTLS 展示同步（多行判断只剩 wireguard 与 naive）；首次登录加载顺序（refreshAll 先加载证书再渲染）。
- 4 处默认参数优化（只影响新建节点/新签证书）：WireGuard MTU 1420→1280（IPv6 最小 MTU，全网零分片；MTU 是渲染时常量，所有 WG 节点下次应用后都是 1280）；Snell v5 混淆 Host 不再默认 bing.com，改为 SNI 池随机取（bing.com / www.bing.com 永不入选）；ShadowTLS 握手站默认仍为 gateway.icloud.com，面板表单与 CLI 菜单各加随机推荐（/api/sni-random 支持多个 exclude 参数）；自签证书 RSA 2048→ECDSA P-256（老 RSA 证书仍复用，不重签）。
- README 订阅说明同步：ShadowTLS 也有单行 shadowtls:// 链接，WireGuard 仅在 Sing-box JSON 与 Clash YAML 中下发。

## 1.0.2

- 安全修复（严重）：不存在的用户凭固定占位口令可获得管理会话。`dummyHash` 以前是用源码里写死的固定明文算的 bcrypt 哈希，拿同一个明文去比对必然通过；现改成启动时用 `crypto/rand` 现抽 32 字节随机数算哈希，明文无人知晓，永远比对不上。另加纵深防御：登录里 bcrypt 比对通过后，若该用户不存在仍返回 401、不发会话（bcrypt 必须先跑完再判，避免时序上枚举账号）。新增回归测试 `TestLoginUnknownUserDummyHash`。
- 审计结论：登录限流、2FA（一次性临时凭证、fail-closed、恢复码哈希+一次性）、会话（过期清理、记住登录 7 天轮换）、改密码验旧密码、回环限定、订阅 token 定长比较、CLI 凭证 0600 均无问题；`/api/setup` 仅无用户时可用（已知 H2，按既定策略保留）。

## 1.0.1

- 新协议 Snell、ShadowTLS（共 13 种）：Snell 默认 v5（客户端按 v4 拨号）、v6 可手动切；ShadowTLS 只做 v3，strict 模式强制开，握手站默认 gateway.icloud.com，内层 SS2022 走 127.0.0.1 回环。
- HY2/TUIC 端口建议跳过 443：国内运营商会拦 UDP 443，默认建议 8443；手动填 443 时前端红字提醒（只提醒，不禁止）。
- 订阅三种格式：`?format=singbox` 给完整 sing-box 客户端 JSON（Hiddify / sing-box / Karing，全部协议）、`?format=clash` 给 mihomo YAML、默认 base64 链接列表；`?format=` 优先，没给时按 User-Agent 自动识别（Hiddify 先于 ClashMeta 判断）。
- 客户端匹配修复：SS 链接改 SIP002 形态（旧整段 base64 在 Hiddify 里解析成死节点）；HY2/TUIC/AnyTLS 链接加 security=tls；ShadowTLS 载体出站加 Hiddify 的 `§hide§` 标记（列表里不再显示两个）；链接列表去掉 ShadowTLS 行（ss+plugin 形式在 sing-box 系与 mihomo 里都跑不通）；HY2 限速进订阅 JSON 时转数字；双栈机器的 v6 订阅行不再混进多行文本。
- 端口占用按协议分开查：TCP 与 UDP 端口是两套编号，建 HY2/TUIC/WireGuard 节点（改端口、端口建议也一样）时不再被 TCP 占用拦住，只查 UDP；面板里已有的 TCP 节点也不会拦住同端口的 UDP 节点（反过来也一样）。

## 1.0

首版发布：

- 单页面板，11 种入站协议（VLESS、Hysteria2、VMess、Trojan、TUIC、AnyTLS、Naive、Shadowsocks、SOCKS5、HTTP、WireGuard），一键入站、月+总双向用量。
- 在线更新：面板更新强制 sha256 校验、真 semver 比较（跳过 draft/prerelease）、并发守卫、冒烟 10 秒超时+版本精确比对；内核下载冒烟看退出码、自报版本须等于要装的 tag。
- 更新回滚轻量：只用一个固定名备份文件 `sssingbox.bak`，新版启动成功立即删掉，平时零备份；启动失败拷回旧版再退出。
- 登录安全：同一 IP 连续失败 5 次锁 15 分钟；2FA（TOTP，密钥 AES-256-GCM 加密存库）、2FA 临时凭证一次性；密码 72 字节上限；改密码验旧密码；记住登录 7 天轮换；2FA 信任 IP 30 天过期。
- 2FA 密钥损坏时登录直接拒绝（fail-closed），不再静默放行；状态接口如实报 broken；本机回环登录不受影响（SSH 菜单恢复口）；空哈希账号可用本机 CLI（`sssingbox admin reset`）修复；SSH 菜单提供 2FA 降级准备（密钥转回明文）。
- 法律声明：README 底部、面板首页底部小字、首次登录弹窗（按钮“已知晓，本人非中国大陆居民”）。
