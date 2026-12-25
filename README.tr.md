[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box, kendi sunucunuzda barındırılan tek sayfalık bir sing-box proxy panelidir: tüm proxy düğümlerinizi tek sayfadan yönetin. Tek tıklamayla kurulum, tek tıklamayla yapılandırma, tasarım gereği sade — düğümler en iyi hazır ayarlarla gelir (VLESS + Reality + TCP + xtls-rprx-vision ve daha fazlası), bu yüzden elle ayarlanacak hiçbir şey yoktur. Kurun, çalışsın.

sing-box çekirdeği üzerine inşa edilmiştir; 13 protokolü, tek tıklamayla zincir yönlendirmeyi (çok aşamalı proxy zinciri) ve sing-box istemcileri (Hiddify, sing-box, Karing) ile Clash / Mihomo için abonelikleri destekler. Panel arayüzü 16 dilde kullanılabilir.

## Tek tıklamayla kurulum

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

Kurulumdan sonra panel URL'sini, kullanıcı adını ve parolayı (otomatik oluşturulur) yazdırır.

![Ana sayfa](docs/screenshots/1-home.png)
![Düğüm ekle](docs/screenshots/2-add.png)
![Zincir yönlendirme](docs/screenshots/3-chain.png)
![Panel ayarları](docs/screenshots/4-settings.png)

## Zincir yönlendirme (tek tıklamayla çok aşamalı)

Bir A düğümü (giriş) ile birden çok B düğümü (B1 / B2 / B3, ayrıca isteğe bağlı bir yedek B), genel doğrudan geçiş ve A düğümü değiştirme. Zincir adları üç abonelik biçiminin tümüne dahildir. Snell ve ShadowTLS de B düğümü olabilir — başka bir panelden alınan tek satırlık bir `shadowtls://` bağlantısını doğrudan B düğümü kutusuna yapıştırın.

## Desteklenen protokoller

VLESS, Hysteria2, VMess, Shadowsocks, SOCKS5, HTTP, Trojan, WireGuard, TUIC, AnyTLS, Naive, Snell, ShadowTLS (Reality / WS / H2 / HTTPUpgrade / Cloudflare ve diğer taşıma yöntemleriyle).

Abonelikler üç biçimde gelir: varsayılan olarak düz bir bağlantı listesi, sing-box JSON'u (Hiddify / sing-box / Karing) için `?format=singbox` ve Mihomo YAML'ı için `?format=clash`. ShadowTLS'nin ayrıca tek satırlık bir `shadowtls://` bağlantısı vardır (başka bir panele B düğümü olarak yapıştırın). WireGuard yalnızca sing-box JSON'unda ve Clash YAML'ında sunulur.

## Diller

Panel 16 dili destekler: Basitleştirilmiş Çince, Geleneksel Çince, İngilizce, Korece, Rusça, Farsça, Türkçe, Birmanca, Vietnamca, İspanyolca, Fransızca, Japonca, Arapça, Hintçe, Endonezce ve Tayca. Varsayılan olarak tarayıcı dilinizi izler; giriş, ilk kurulum ve ayarlar sayfalarında elle değiştirebilirsiniz ve seçim hatırlanır. Farsça ve Arapça tam sağdan sola düzeni kullanır. SSH menüsü aynı 16 dili destekler; install.sh Çince ve İngilizce olarak kullanılabilir.

## SSH menüsü

```bash
sssingbox
```

## Kaldırma

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

install.sh zaten yerelinizde varsa, `bash install.sh uninstall` da aynı şekilde çalışır.

## Kaynaktan derleme

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

Sürümü olmayan bir derleme, geliştirme derlemesi (dev build) olur ve çevrimiçi güncellemeler geliştirme derlemelerini reddeder. Sürüm damgalamak için `-ldflags "-X sssingbox/internal/version.Version=<tag>"` ile derleyin.

## Sürüm geçmişi

### v1.0.7 (2026-12-26)

- Ters proxy arkasında istemci kimliği artık X-Real-IP yerine X-Forwarded-For'un son atlamasını tercih eder; iletilen X-Real-IP taklit edilerek giriş sınırı veya 2FA güveni aşılamaz.
- İstemci IP başlığı olmayan proxy istekleri ortak bir nöbetçi grup paylaşır ve kilit 60 yerine 2 dakikadır; bir kişinin hatası herkesi kilitlemez.
- Giriş ve 2FA adımı aynı kaynaklı istek gerektirir (giriş CSRF koruması).

### v1.0.6 (2026-12-25)

- Yerel ters proxy arkasında loopback güveni sertleştirildi, 2FA geçici kimlik bilgileri istemci IP'sine bağlandı ve TOTP tekrar koruması eklendi.
- Panel yolu değişince eski gzip sayfaları, standart base64 SS bağlantıları ve Xray TCP+HTTP kamuflajının yanlış dönüşümü (artık desteklenmiyor olarak bildiriliyor) düzeltildi.
- Uyarı: TCP+HTTP kamuflajlı B düğümüne başvuran mevcut zincirler sonraki Apply'da hata verir (eski yapılandırma çalışmaya devam eder). Ters proxy Host'u korumalı ve X-Real-IP'yi üzerine yazmalıdır; aksi halde değişiklik istekleri 403 dönebilir.

## Yasal bildirim

<small>SSSing-box, yalnızca ağ güvenliği öğrenimi, araştırması ve testi için sağlanan bir sing-box proxy yönetim panelidir.<br>Bu proje, ağ sansürünü aşmayı, tespitten kaçmayı veya kısıtlı içeriğe yasa dışı erişimi sağlamaz ya da teşvik etmez. Kullanıcılar, ülkelerinin veya bölgelerinin yasa ve yönetmeliklerine uymak zorundadır ve bu projeyi kendi kullanımlarından tamamen kendileri sorumludur.<br>Ana kara Çin'in yasa ve yönetmelikleri uyarınca bu proje, ana kara Çin'deki kullanıcıların bu projeyi dağıtmasını veya kullanmasını açıkça yasaklar. Ana kara Çin sakiniyseniz lütfen bu projeyi dağıtmayın veya kullanmayın.<br>Bu proje, açık veya zımni hiçbir garanti olmaksızın "olduğu gibi" sağlanmaktadır. Yazar, kullanımından doğan hiçbir sonuçtan sorumluluk kabul etmez.</small>
