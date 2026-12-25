[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box es un panel proxy de sing-box autoalojado y de una sola página: gestiona todos tus nodos proxy desde una sola página. Instalación con un clic, configuración con un clic, minimalista por diseño: los nodos vienen con ajustes preestablecidos óptimos (VLESS + Reality + TCP + xtls-rprx-vision y más), así que no hay nada que ajustar a mano. Instálalo y funciona sin más.

Construido sobre el núcleo de sing-box, admite 13 protocolos, enrutamiento en cadena con un clic (encadenamiento de proxies de múltiples saltos) y suscripciones para clientes de sing-box (Hiddify, sing-box, Karing) y Clash / Mihomo. La interfaz del panel está disponible en 16 idiomas.

## Instalación con un clic

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

Después de la instalación, muestra la URL del panel, el nombre de usuario y la contraseña (generados automáticamente).

![Home](docs/screenshots/1-home.png)
![Add node](docs/screenshots/2-add.png)
![Chain routing](docs/screenshots/3-chain.png)
![Panel settings](docs/screenshots/4-settings.png)

## Enrutamiento en cadena (múltiples saltos con un clic)

Un nodo A (entrada) con múltiples nodos B (B1 / B2 / B3, además de un nodo B de reserva opcional), paso directo global y cambio de nodo A. Los nombres de las cadenas se incluyen en los tres formatos de suscripción. Snell y ShadowTLS también pueden ser nodos B: pega un enlace de una sola línea `shadowtls://` de otro panel directamente en el cuadro del nodo B.

## Protocolos admitidos

VLESS, Hysteria2, VMess, Shadowsocks, SOCKS5, HTTP, Trojan, WireGuard, TUIC, AnyTLS, Naive, Snell, ShadowTLS (con Reality / WS / H2 / HTTPUpgrade / Cloudflare y otros transportes).

Las suscripciones vienen en tres formatos: una lista de enlaces simple por defecto, `?format=singbox` para un JSON de sing-box (Hiddify / sing-box / Karing) y `?format=clash` para un YAML de Mihomo. ShadowTLS también tiene un enlace de una sola línea `shadowtls://` (pégalo en otro panel como nodo B). WireGuard solo se sirve en el JSON de sing-box y en el YAML de Clash.

## Idiomas

El panel admite 16 idiomas: chino simplificado, chino tradicional, inglés, coreano, ruso, persa, turco, birmano, vietnamita, español, francés, japonés, árabe, hindi, indonesio y tailandés. Sigue el idioma de tu navegador por defecto; puedes cambiarlo manualmente en las páginas de inicio de sesión, configuración inicial y ajustes, y la elección se recuerda. El persa y el árabe usan un diseño completo de derecha a izquierda. El menú SSH admite los mismos 16 idiomas; install.sh está disponible en chino e inglés.

## Menú SSH

```bash
sssingbox
```

## Desinstalar

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

Si ya tienes install.sh localmente, `bash install.sh uninstall` funciona igual.

## Compilar desde el código fuente

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

Una compilación sin versión resulta en una compilación de desarrollo (dev), y las actualizaciones en línea rechazan las compilaciones de desarrollo. Para marcar una versión, compila con `-ldflags "-X sssingbox/internal/version.Version=<tag>"`.

## Historial de versiones

### v1.0.7 (2026-12-26)

- Tras un proxy inverso, la identidad del cliente prefiere el último salto de X-Forwarded-For sobre X-Real-IP, para que un X-Real-IP reenviado no pueda falsificarse y saltar el límite de inicio de sesión o la confianza 2FA.
- Las solicitudes por proxy sin cabecera de IP comparten un grupo centinela con bloqueo de 2 minutos en vez de 60, para que los fallos de una persona no bloqueen a todos.
- El inicio de sesión y el paso 2FA requieren una solicitud del mismo origen (protección CSRF de inicio de sesión).

### v1.0.6 (2026-12-25)

- Se endureció la confianza loopback tras un proxy inverso local, las credenciales temporales 2FA se vincularon a la IP del cliente y se añadió protección contra repetición TOTP.
- Se corrigieron las páginas gzip obsoletas tras cambiar la ruta del panel, los enlaces SS en base64 estándar y la conversión incorrecta del camuflaje Xray TCP+HTTP (ahora se informa como no compatible).
- Aviso: las cadenas existentes que referencian un nodo B con camuflaje TCP+HTTP fallarán en el próximo Apply (la configuración anterior seguirá funcionando). El proxy inverso debe conservar Host y sobrescribir X-Real-IP; de lo contrario, las solicitudes de cambio pueden devolver 403.

## Aviso legal

<small>SSSing-box es un panel de gestión de proxies de sing-box, proporcionado únicamente para el aprendizaje, la investigación y las pruebas de seguridad de redes.<br>Este proyecto no proporciona ni fomenta eludir la censura de red, evadir la detección ni acceder ilegalmente a contenido restringido. Los usuarios deben cumplir con las leyes y regulaciones de su país o región, y asumir la plena responsabilidad por su propio uso de este proyecto.<br>Según las leyes y regulaciones de China continental, este proyecto prohíbe expresamente a los usuarios de China continental desplegarlo o utilizarlo. Si eres residente de China continental, por favor no despliegues ni utilices este proyecto.<br>Este proyecto se proporciona "tal cual", sin ninguna garantía expresa o implícita. El autor no asume ninguna responsabilidad por las consecuencias derivadas de su uso.</small>
