package i18n

import (
	"net/http"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"zh-CN": "zh-CN", "zh": "zh-CN", "zh-TW": "zh-TW", "zh-HK": "zh-TW",
		"zh-Hant": "zh-TW", "en-US": "en", "ko_KR.UTF-8": "ko", "fa-IR": "fa",
		"ar_EG": "ar", "pt-BR": "", "": "", "C": "",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q)=%q want %q", in, got, want)
		}
	}
}

func TestTranslateExactAndFallback(t *testing.T) {
	if got := Translate("en", "保存"); got != "Save" {
		t.Errorf("en 保存 = %q", got)
	}
	if got := Translate("zh-CN", "节点"); got != "节点" {
		t.Errorf("zh-CN should passthrough, got %q", got)
	}
	// 未知文案原样返回，绝不空白/key
	if got := Translate("en", "这条文案不存在于语言包xyz"); got == "" {
		t.Error("unknown should not be empty")
	}
	// 每种语言核心词都有译文且不残留中文（繁体除外）
	for _, l := range Langs {
		if l.Code == "zh-CN" || l.Code == "zh-TW" || l.Code == "ja" {
			continue
		}
		got := Translate(l.Code, "保存")
		if got == "保存" || got == "" {
			t.Errorf("%s 保存未译: %q", l.Code, got)
		}
	}
}

func TestTranslateTemplate(t *testing.T) {
	// %s 模板：后端 fmt 后的消息
	got := Translate("en", "账号 admin 不存在")
	if strings.Contains(got, "不存在") || !strings.Contains(got, "admin") {
		t.Errorf("template translate = %q", got)
	}
	// {0} 模板
	got = Translate("en", "第 2 组未选择落地 B 节点")
	if strings.Contains(got, "未选择") || !strings.Contains(got, "2") {
		t.Errorf("{0} template translate = %q", got)
	}
}

func TestFromRequest(t *testing.T) {
	r, _ := http.NewRequest("GET", "/api/me", nil)
	r.Header.Set("Accept-Language", "ko-KR,ko;q=0.9,en;q=0.8")
	if got := FromRequest(r); got != "ko" {
		t.Errorf("Accept-Language ko = %q", got)
	}
	r.Header.Set("X-Panel-Lang", "fa")
	if got := FromRequest(r); got != "fa" {
		t.Errorf("X-Panel-Lang fa = %q", got)
	}
	r2, _ := http.NewRequest("GET", "/api/me", nil)
	if got := FromRequest(r2); got != "en" {
		t.Errorf("default = %q want en", got)
	}
}

func TestTranslateReorderedPercentArgs(t *testing.T) {
	// 译文语序调换（%[2]q 在 %[1]d 前）时值不能串位
	got := Translate("en", `第 2 组的 IP "10.0.0.1" 格式无效`)
	if got != `Invalid IP format "10.0.0.1" in group 2` {
		t.Errorf("reordered %% args = %q", got)
	}
	got = Translate("ru", `节点 node1 的端口段 "100-200" 无效：bad range`)
	if !strings.Contains(got, `"100-200"`) || !strings.Contains(got, "node1") || strings.Index(got, `"100-200"`) > strings.Index(got, "node1") {
		t.Errorf("ru reordered %% args = %q", got)
	}
	// Trf 走 fmt.Sprintf，%[n] 原生支持
	SetLang("en")
	defer SetLang("zh-CN")
	got = Trf("第 %d 组的 IP %q 格式无效", 3, "1.2.3.4")
	if got != `Invalid IP format "1.2.3.4" in group 3` {
		t.Errorf("Trf reordered = %q", got)
	}
}
