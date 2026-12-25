[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box est un panneau de proxy sing-box auto-hébergé et monopage : gérez tous vos nœuds proxy depuis une seule page. Installation en un clic, configuration en un clic, minimaliste par conception — les nœuds sont livrés avec des préréglages optimaux (VLESS + Reality + TCP + xtls-rprx-vision et plus encore), il n'y a donc rien à régler à la main. Installez-le et il fonctionne tout simplement.

Construit sur le noyau sing-box, il prend en charge 13 protocoles, le routage en chaîne en un clic (chaînage de proxys à sauts multiples) et les abonnements pour les clients sing-box (Hiddify, sing-box, Karing) et Clash / Mihomo. L'interface du panneau est disponible en 16 langues.

## Installation en un clic

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

Après l'installation, il affiche l'URL du panneau, le nom d'utilisateur et le mot de passe (générés automatiquement).

![Home](docs/screenshots/1-home.png)
![Add node](docs/screenshots/2-add.png)
![Chain routing](docs/screenshots/3-chain.png)
![Panel settings](docs/screenshots/4-settings.png)

## Routage en chaîne (sauts multiples en un clic)

Un nœud A (entrée) avec plusieurs nœuds B (B1 / B2 / B3, plus un nœud B de secours facultatif), un passage direct global et le changement de nœud A. Les noms des chaînes sont inclus dans les trois formats d'abonnement. Snell et ShadowTLS peuvent également être des nœuds B — collez un lien sur une seule ligne `shadowtls://` provenant d'un autre panneau directement dans le champ du nœud B.

## Protocoles pris en charge

VLESS, Hysteria2, VMess, Shadowsocks, SOCKS5, HTTP, Trojan, WireGuard, TUIC, AnyTLS, Naive, Snell, ShadowTLS (avec Reality / WS / H2 / HTTPUpgrade / Cloudflare et d'autres transports).

Les abonnements sont proposés en trois formats : une simple liste de liens par défaut, `?format=singbox` pour un JSON sing-box (Hiddify / sing-box / Karing) et `?format=clash` pour un YAML Mihomo. ShadowTLS dispose également d'un lien sur une seule ligne `shadowtls://` (collez-le dans un autre panneau comme nœud B). WireGuard n'est servi que dans le JSON sing-box et le YAML Clash.

## Langues

Le panneau prend en charge 16 langues : chinois simplifié, chinois traditionnel, anglais, coréen, russe, persan, turc, birman, vietnamien, espagnol, français, japonais, arabe, hindi, indonésien et thaï. Il suit par défaut la langue de votre navigateur ; vous pouvez en changer manuellement sur les pages de connexion, de configuration initiale et de paramètres, et le choix est mémorisé. Le persan et l'arabe utilisent une mise en page complète de droite à gauche. Le menu SSH prend en charge les mêmes 16 langues ; install.sh est disponible en chinois et en anglais.

## Menu SSH

```bash
sssingbox
```

## Désinstallation

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

Si vous avez déjà install.sh en local, `bash install.sh uninstall` fonctionne de la même manière.

## Compiler à partir des sources

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

Une compilation sans version donne une compilation de développement (dev), et les mises à jour en ligne refusent les compilations de développement. Pour inscrire une version, compilez avec `-ldflags "-X sssingbox/internal/version.Version=<tag>"`.

## Historique des versions

### v1.0.7 (2026-12-26)

- Derrière un proxy inverse, l'identité client préfère le dernier saut X-Forwarded-For à X-Real-IP, afin qu'un X-Real-IP transmis ne puisse plus être falsifié pour contourner la limite de connexion ou la confiance 2FA.
- Les requêtes via proxy sans en-tête IP client partagent un groupe sentinelle verrouillé 2 minutes au lieu de 60, pour que les échecs d'une personne ne bloquent pas tout le monde.
- La connexion et l'étape 2FA exigent une requête de même origine (protection CSRF de connexion).

### v1.0.6 (2026-12-25)

- Confiance loopback durcie derrière un proxy inverse local, identifiants temporaires 2FA liés à l'IP du client et protection anti-rejeu TOTP ajoutée.
- Correction des pages gzip obsolètes après changement du chemin du panneau, des liens SS en base64 standard et de la conversion incorrecte du camouflage Xray TCP+HTTP (désormais signalé comme non pris en charge).
- Avertissement : les chaînes existantes référençant un nœud B en camouflage TCP+HTTP échoueront au prochain Apply (l'ancienne configuration continue). Le proxy inverse doit conserver Host et écraser X-Real-IP, sinon les requêtes de modification peuvent renvoyer 403.

## Avis juridique

<small>SSSing-box est un panneau de gestion de proxy sing-box, fourni uniquement à des fins d'apprentissage, de recherche et de test en matière de sécurité des réseaux.<br>Ce projet ne fournit ni n'encourage le contournement de la censure du réseau, l'évasion de la détection ou l'accès illégal à du contenu restreint. Les utilisateurs doivent se conformer aux lois et règlements de leur pays ou de leur région, et assumer l'entière responsabilité de leur propre utilisation de ce projet.<br>En vertu des lois et règlements de la Chine continentale, ce projet interdit expressément aux utilisateurs de Chine continentale de le déployer ou de l'utiliser. Si vous résidez en Chine continentale, veuillez ne pas déployer ni utiliser ce projet.<br>Ce projet est fourni « en l'état », sans aucune garantie expresse ou implicite. L'auteur n'assume aucune responsabilité pour les conséquences découlant de son utilisation.</small>
