// SSSing-box 面板多语言运行时：以简体中文原文为 key，
// 缺译回退英文、再回退中文原文，绝不显示 key 名或空白。
// 语言包按语言拆在 i18n/<code>.js，只加载当前语言与英文回退。
(function(){
  var LANGS = [
    {code:'zh-CN', native:'简体中文', rtl:false},
    {code:'zh-TW', native:'繁體中文', rtl:false},
    {code:'en', native:'English', rtl:false},
    {code:'ko', native:'한국어', rtl:false},
    {code:'ru', native:'Русский', rtl:false},
    {code:'fa', native:'فارسی', rtl:true},
    {code:'tr', native:'Türkçe', rtl:false},
    {code:'my', native:'မြန်မာ', rtl:false},
    {code:'vi', native:'Tiếng Việt', rtl:false},
    {code:'es', native:'Español', rtl:false},
    {code:'fr', native:'Français', rtl:false},
    {code:'ja', native:'日本語', rtl:false},
    {code:'ar', native:'العربية', rtl:true},
    {code:'hi', native:'हिन्दी', rtl:false},
    {code:'id', native:'Bahasa Indonesia', rtl:false},
    {code:'th', native:'ไทย', rtl:false}
  ];
  var STORE_KEY = 'sssingbox_lang';
  function normalize(tag){
    if (!tag) return '';
    tag = String(tag).replace(/_/g,'-');
    var lower = tag.toLowerCase();
    if (lower==='zh-tw'||lower==='zh-hk'||lower==='zh-mo'||lower.indexOf('zh-hant')===0) return 'zh-TW';
    if (lower.indexOf('zh')===0) return 'zh-CN';
    var primary = lower.split('-')[0];
    for (var i=0;i<LANGS.length;i++) if (LANGS[i].code===primary) return primary;
    return '';
  }
  function detect(){
    try {
      var saved = localStorage.getItem(STORE_KEY);
      if (saved && normalize(saved)) return normalize(saved);
    } catch(e){}
    var navs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language];
    for (var i=0;i<navs.length;i++){
      var code = normalize(navs[i]);
      if (code) return code;
    }
    return 'en';
  }
  var current = detect();

  function dictFor(code){ return (window.I18N_DICTS && window.I18N_DICTS[code]) || null; }
  var fragCache = {};
  function fragList(code){
    if (fragCache[code]) return fragCache[code];
    var d = dictFor(code), list = [];
    if (d) for (var k in d) if (k.length >= 2 && k.indexOf('{') < 0 && k.indexOf('%') < 0) list.push(k);
    list.sort(function(a,b){ return b.length - a.length; });
    fragCache[code] = list;
    return list;
  }
  function lookupIn(code, zh){
    var d = dictFor(code);
    if (!d) return null;
    if (d[zh]) return d[zh];
    var trimmed = zh.trim();
    if (trimmed !== zh && d[trimmed]){
      return zh.slice(0, zh.indexOf(trimmed)) + d[trimmed] + zh.slice(zh.indexOf(trimmed) + trimmed.length);
    }
    // 片段替换：拼接型文案逐段换
    var out = zh, frags = fragList(code);
    for (var i=0;i<frags.length;i++){
      if (out.indexOf(frags[i]) >= 0) out = out.split(frags[i]).join(d[frags[i]]);
    }
    return out !== zh ? out : null;
  }
  function lookup(zh){
    if (current === 'zh-CN') return zh;
    return lookupIn(current, zh) || lookupIn('en', zh) || zh;
  }
  // T(中文原文, 参数...)：{0} {1} 占位符替换
  window.T = function(zh){
    var out = lookup(zh);
    for (var i=1;i<arguments.length;i++){
      out = out.split('{'+(i-1)+'}').join(String(arguments[i]));
    }
    return out;
  };
  window.panelLang = function(){ return current; };
  window.PANEL_LANGS = LANGS;

  // ---- 静态 DOM 翻译（index.html 文案与未包裹的残留文本）----
  var originals = new WeakMap();
  var CJK = /[\u4e00-\u9fff]/;
  function translateText(text){
    var lead = text.match(/^\s*/)[0], trail = text.match(/\s*$/)[0];
    var core = text.slice(lead.length, text.length - trail.length || undefined);
    if (!core || !CJK.test(core)) return text;
    var out = lookup(core);
    if (out !== core) return lead + out + trail;
    // 模板型：key 带 {0}，文本里是实际值
    var d = dictFor(current) || dictFor('en');
    if (d){
      for (var key in d){
        if (key.indexOf('{0}') < 0) continue;
        var parts = key.split(/\{\d+\}/);
        var re = new RegExp('^' + parts.map(function(p){return p.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');}).join('(.+?)') + '$');
        var m = core.match(re);
        if (m){
          var tmpl = d[key];
          for (var i=1;i<m.length;i++) tmpl = tmpl.split('{'+(i-1)+'}').join(m[i]);
          return lead + tmpl + trail;
        }
      }
    }
    return text;
  }
  function applyI18n(root){
    if (!root) root = document.body;
    if (!root) return;
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: function(node){
        var p = node.parentNode;
        if (!p || p.tagName==='SCRIPT' || p.tagName==='STYLE' || p.tagName==='TEXTAREA') return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    var nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach(function(node){
      var rec = originals.get(node);
      if (!rec){ rec = {orig: node.nodeValue, last: node.nodeValue}; originals.set(node, rec); }
      // 节点内容被程序改过（与原文和上次译文都不同）时以新内容为原文
      if (node.nodeValue !== rec.orig && node.nodeValue !== rec.last){
        rec.orig = node.nodeValue;
      }
      var out = current === 'zh-CN' ? rec.orig : translateText(rec.orig);
      rec.last = out;
      if (node.nodeValue !== out) node.nodeValue = out;
    });
    // 登录/创建/2FA 按钮文案会被忙碌态替换成当前语言文本，文本节点原文丢失；
    // 按 data-i18n-label（中文原文）重刷，忙碌中（有转圈）不打扰
    root.querySelectorAll('[data-i18n-label]').forEach(function(el){
      if (!el.querySelector('.btn-spin')) el.textContent = window.T(el.dataset.i18nLabel);
    });
    root.querySelectorAll('[placeholder],[title]').forEach(function(el){
      ['placeholder','title'].forEach(function(attr){
        if (!el.hasAttribute(attr)) return;
        var store = 'i18nOrig' + attr;
        if (!el.dataset[store]) el.dataset[store] = el.getAttribute(attr);
        var orig = el.dataset[store];
        var out = current === 'zh-CN' ? orig : translateText(orig);
        if (el.getAttribute(attr) !== out) el.setAttribute(attr, out);
      });
    });
    document.title = window.T('SSSing-box · 多协议代理面板');
  }
  window.applyI18n = applyI18n;

  function applyLangMeta(){
    var meta = LANGS.filter(function(l){return l.code===current;})[0] || LANGS[0];
    document.documentElement.lang = current;
    document.documentElement.dir = meta.rtl ? 'rtl' : 'ltr';
  }
  function loadDict(code, cb){
    if (code === 'zh-CN' || dictFor(code)){ cb(); return; }
    var sc = document.createElement('script');
    sc.src = (window.PANEL_BASE || '') + '/i18n/' + code + '.js?v=' + (window.APP_VERSION || '');
    sc.onload = cb; sc.onerror = cb;
    document.head.appendChild(sc);
  }
  window.setPanelLang = function(code){
    var n = normalize(code);
    if (!n) return;
    current = n;
    try { localStorage.setItem(STORE_KEY, current); } catch(e){}
    loadDict(current, function(){
      loadDict('en', function(){
        applyLangMeta();
        document.querySelectorAll('select.lang-select').forEach(function(sel){ sel.value = current; });
        applyI18n(document.body);
        if (typeof window.onPanelLangChange === 'function') window.onPanelLangChange(current);
      });
    });
  };
  // 填充语言下拉（选项用语言自称，不翻译）
  window.fillLangSelects = function(){
    document.querySelectorAll('select.lang-select').forEach(function(sel){
      if (!sel.options.length){
        LANGS.forEach(function(l){
          var o = document.createElement('option');
          o.value = l.code; o.textContent = l.native;
          sel.appendChild(o);
        });
      }
      sel.value = current;
    });
  };

  applyLangMeta();
  // 同步加载当前语言+英文回退词典，保证登录页首屏就是目标语言
  if (document.readyState === 'loading' && current !== 'zh-CN'){
    var base = (window.PANEL_BASE || '') + '/i18n/';
    var v = '?v=' + (window.APP_VERSION || '');
    document.write('<script src="' + base + current + '.js' + v + '"><\/script>');
    if (current !== 'en') document.write('<script src="' + base + 'en.js' + v + '"><\/script>');
  }
  document.addEventListener('DOMContentLoaded', function(){
    window.fillLangSelects();
    applyI18n(document.body);
  });
})();
