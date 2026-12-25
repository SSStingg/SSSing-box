[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | [فارسی](README.fa.md) | [Türkçe](README.tr.md) | [မြန်မာ](README.my.md) | [Tiếng Việt](README.vi.md) | [Español](README.es.md) | [Français](README.fr.md) | [日本語](README.ja.md) | [العربية](README.ar.md) | [हिन्दी](README.hi.md) | [Bahasa Indonesia](README.id.md) | [ไทย](README.th.md)

# SSSing-box

SSSing-box هي لوحة تحكم ذاتية الاستضافة لبروكسي sing-box من صفحة واحدة: أدِر جميع عُقد البروكسي الخاصة بك من صفحة واحدة. تثبيت بنقرة واحدة، وإعداد بنقرة واحدة، وبساطة في التصميم — تأتي العُقد بإعدادات مسبقة مثالية (VLESS + Reality + TCP + xtls-rprx-vision وغيرها)، فلا حاجة إلى ضبط أي شيء يدويًا. ثبّتها وستعمل مباشرة.

وهي مبنية على نواة sing-box، وتدعم 13 بروتوكولًا، والتوجيه المتسلسل بنقرة واحدة (ربط البروكسي متعدد القفزات)، والاشتراكات لعملاء sing-box (Hiddify وsing-box وKaring) وClash / Mihomo. واجهة اللوحة متاحة بـ16 لغة.

## التثبيت بنقرة واحدة

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash
```

بعد التثبيت، تطبع عنوان URL للوحة واسم المستخدم وكلمة المرور (المُولَّدة تلقائيًا).

![الصفحة الرئيسية](docs/screenshots/1-home.png)
![إضافة عقدة](docs/screenshots/2-add.png)
![التوجيه المتسلسل](docs/screenshots/3-chain.png)
![إعدادات اللوحة](docs/screenshots/4-settings.png)

## التوجيه المتسلسل (متعدد القفزات بنقرة واحدة)

عقدة A واحدة (نقطة الدخول) مع عدة عُقد B (B1 / B2 / B3، بالإضافة إلى عقدة B احتياطية اختيارية)، وتمرير مباشر شامل، وتبديل عقدة A. تُضمَّن أسماء السلاسل في جميع صيغ الاشتراك الثلاث. يمكن أيضًا أن تكون Snell وShadowTLS عُقد B — الصق رابط `shadowtls://` من سطر واحد من لوحة أخرى مباشرة في مربع عقدة B.

## البروتوكولات المدعومة

VLESS وHysteria2 وVMess وShadowsocks وSOCKS5 وHTTP وTrojan وWireGuard وTUIC وAnyTLS وNaive وSnell وShadowTLS (مع Reality / WS / H2 / HTTPUpgrade / Cloudflare ووسائل نقل أخرى).

تأتي الاشتراكات بثلاث صيغ: قائمة روابط عادية افتراضيًا، و`?format=singbox` للحصول على JSON خاص بـsing-box (Hiddify / sing-box / Karing)، و`?format=clash` للحصول على YAML خاص بـMihomo. لدى ShadowTLS أيضًا رابط `shadowtls://` من سطر واحد (الصقه في لوحة أخرى كعقدة B). تُقدَّم WireGuard فقط في JSON الخاص بـsing-box وYAML الخاص بـClash.

## اللغات

تدعم اللوحة 16 لغة: الصينية المبسطة، والصينية التقليدية، والإنجليزية، والكورية، والروسية، والفارسية، والتركية، والبورمية، والفيتنامية، والإسبانية، والفرنسية، واليابانية، والعربية، والهندية، والإندونيسية، والتايلاندية. تتبع لغة المتصفح افتراضيًا؛ ويمكنك التبديل يدويًا في صفحات تسجيل الدخول والإعداد الأول والإعدادات، ويُحفَظ الاختيار. تستخدم الفارسية والعربية تخطيطًا كاملًا من اليمين إلى اليسار. تدعم قائمة SSH اللغات الـ16 نفسها؛ وinstall.sh متاح بالصينية والإنجليزية.

## قائمة SSH

```bash
sssingbox
```

## إلغاء التثبيت

```bash
curl -fsSL https://raw.githubusercontent.com/SSStingg/SSSing-box/main/install.sh | bash -s uninstall   # data directory is kept; to remove everything: rm -rf /var/lib/sssingbox
```

إذا كان لديك install.sh محليًا بالفعل، فإن `bash install.sh uninstall` يعمل بالطريقة نفسها.

## البناء من المصدر

```bash
go build -o sssingbox .
./sssingbox -data /var/lib/sssingbox -port 18081
```

البناء بدون إصدار يخرج كبناء تطويري (dev)، وترفض التحديثات عبر الإنترنت البناءات التطويرية. لختم إصدار، ابنِ باستخدام `-ldflags "-X sssingbox/internal/version.Version=<tag>"`.

## إشعار قانوني

<small>SSSing-box هي لوحة لإدارة بروكسي sing-box، ومقدَّمة فقط لتعلم أمن الشبكات والبحث والاختبار.<br>لا يقدّم هذا المشروع ولا يشجّع على تجاوز الرقابة على الشبكة، أو التهرب من الكشف، أو الوصول غير القانوني إلى المحتوى المقيَّد. يجب على المستخدمين الامتثال لقوانين ولوائح بلدهم أو منطقتهم، ويتحملون المسؤولية الكاملة عن استخدامهم لهذا المشروع.<br>بموجب قوانين ولوائح الصين القارية، يحظر هذا المشروع صراحةً على المستخدمين في الصين القارية نشره أو استخدامه. إذا كنت مقيمًا في الصين القارية، فلا تنشر هذا المشروع ولا تستخدمه.<br>يُقدَّم هذا المشروع "كما هو"، دون أي ضمان صريح أو ضمني. لا يتحمل المؤلف أي مسؤولية عن أي عواقب ناشئة عن استخدامه.</small>
