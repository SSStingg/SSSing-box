[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box는 셀프 호스팅 방식의 단일 페이지 sing-box 프록시 패널입니다. 하나의 페이지에서 모든 프록시 노드를 관리할 수 있습니다. 원클릭 설치, 원클릭 설정, 최소한의 설계 — 노드에는 최적의 프리셋(VLESS + Reality + TCP + xtls-rprx-vision 등)이 기본으로 포함되어 있어 수동으로 조정할 것이 없습니다. 설치하면 바로 작동합니다.

sing-box 코어를 기반으로 13가지 프로토콜, 원클릭 체인 라우팅(멀티홉 프록시 체이닝), 그리고 sing-box 클라이언트(Hiddify, sing-box, Karing)와 Clash / Mihomo용 구독을 지원합니다. 패널 인터페이스는 16개 언어로 제공됩니다.

## 원클릭 설치

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

설치가 끝나면 패널 URL, 사용자 이름, 비밀번호(자동 생성)가 출력됩니다.

![홈](docs/screenshots/1-home.png)
![노드 추가](docs/screenshots/2-add.png)
![체인 라우팅](docs/screenshots/3-chain.png)
![패널 설정](docs/screenshots/4-settings.png)

## 체인 라우팅(원클릭 멀티홉)

A 노드(입구) 하나에 여러 B 노드(B1 / B2 / B3, 선택 사항인 폴백 B 포함)를 연결할 수 있으며, 전역 직접 패스스루와 A 노드 전환을 지원합니다. 체인 이름은 세 가지 구독 형식 모두에 포함됩니다. Snell과 ShadowTLS도 B 노드가 될 수 있습니다 — 다른 패널의 `shadowtls://` 한 줄 링크를 B 노드 입력란에 그대로 붙여 넣으면 됩니다.

## 지원 프로토콜

VLESS, Hysteria2, VMess, Shadowsocks, SOCKS5, HTTP, Trojan, WireGuard, TUIC, AnyTLS, Naive, Snell, ShadowTLS(Reality / WS / H2 / HTTPUpgrade / Cloudflare 등 전송 방식 포함).

구독은 세 가지 형식으로 제공됩니다. 기본값은 일반 링크 목록이며, `?format=singbox`는 sing-box JSON(Hiddify / sing-box / Karing), `?format=clash`는 Mihomo YAML입니다. ShadowTLS에는 한 줄짜리 `shadowtls://` 링크도 있습니다(다른 패널에 B 노드로 붙여 넣을 수 있습니다). WireGuard는 sing-box JSON과 Clash YAML에서만 제공됩니다.

## 언어

패널은 중국어 간체, 중국어 번체, 영어, 한국어, 러시아어, 페르시아어, 튀르키예어, 미얀마어, 베트남어, 스페인어, 프랑스어, 일본어, 아랍어, 힌디어, 인도네시아어, 태국어 등 16개 언어를 지원합니다. 기본값은 브라우저 언어를 따르며, 로그인 페이지, 최초 설정 페이지, 설정 페이지에서 수동으로 전환할 수 있고 선택은 저장됩니다. 페르시아어와 아랍어는 완전한 오른쪽에서 왼쪽으로 읽는 레이아웃을 사용합니다. SSH 메뉴도 동일한 16개 언어를 지원하며, install.sh는 중국어와 영어로 제공됩니다.

## SSH 메뉴

```bash
sssingbox
```

## 제거

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

로컬에 install.sh가 이미 있다면 `bash install.sh uninstall`을 실행해도 동일합니다.

## 소스에서 빌드

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

버전이 없는 빌드는 개발 빌드(dev build)가 되며, 온라인 업데이트는 개발 빌드를 거부합니다. 버전을 지정하려면 `-ldflags "-X sssingbox/internal/version.Version=<tag>"`를 사용해 빌드하세요.

## 변경 기록

### v1.0.7 (2026-12-26)

- 리버스 프록시 뒤에서는 클라이언트 식별이 X-Real-IP보다 X-Forwarded-For의 마지막 홉을 우선합니다. 전달된 X-Real-IP를 위조해 로그인 제한이나 2FA 신뢰를 우회할 수 없습니다.
- 클라이언트 IP 헤더가 없는 프록시 요청은 공유 센티널 그룹을 쓰며 잠금은 60분에서 2분으로 줄었습니다. 한 사람의 실패가 모두를 잠그지 않습니다.
- 로그인과 2FA 단계는 동일 출처 요청이 필요합니다(로그인 CSRF 보호).

### v1.0.6 (2026-12-25)

- 로컬 리버스 프록시 뒤 루프백 신뢰를 강화하고 2FA 임시 자격 증명을 클라이언트 IP에 바인딩했으며 TOTP 재생 방지를 추가했습니다.
- 패널 경로 변경 후 오래된 gzip 페이지, 표준 base64 SS 링크, Xray TCP+HTTP 위장의 잘못된 변환(이제 미지원으로 보고)을 수정했습니다.
- 경고: TCP+HTTP 위장 B 노드를 참조하는 기존 체인은 다음 Apply에서 실패합니다(기존 설정은 계속 실행). 리버스 프록시는 Host를 유지하고 X-Real-IP를 덮어써야 하며, 그렇지 않으면 변경 요청이 403을 반환할 수 있습니다.

## 법적 고지

<small>SSSing-box는 sing-box 프록시 관리 패널로, 네트워크 보안 학습, 연구 및 테스트 목적으로만 제공됩니다.<br>이 프로젝트는 네트워크 검열 우회, 탐지 회피, 제한된 콘텐츠에 대한 불법 접근을 제공하거나 장려하지 않습니다. 사용자는 자신이 속한 국가 또는 지역의 법률과 규정을 준수해야 하며, 이 프로젝트 사용에 대한 모든 책임은 사용자 본인에게 있습니다.<br>중국 본토의 법률과 규정에 따라, 이 프로젝트는 중국 본토 내 사용자가 이 프로젝트를 배포하거나 사용하는 것을 명시적으로 금지합니다. 중국 본토 거주자라면 이 프로젝트를 배포하거나 사용하지 마십시오.<br>이 프로젝트는 명시적이든 묵시적이든 어떠한 보증도 없이 "있는 그대로" 제공됩니다. 저자는 이 프로젝트 사용으로 인해 발생하는 어떠한 결과에 대해서도 책임을 지지 않습니다.</small>
