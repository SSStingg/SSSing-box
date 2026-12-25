// Package i18n 提供面板多语言：以简体中文原文为 key 的语言包，
// 缺译回退英文、再回退中文原文，绝不显示 key 名或空白。
// 语言包 JSON 由文案清单生成（dicts/<code>.json），zh-CN 为原文不需包。
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed dicts/*.json
var dictFS embed.FS

// Lang 一种界面语言。
type Lang struct {
	Code   string
	Native string // 语言自称，切换器里原样显示
	RTL    bool
}

// Langs 全部支持的语言（顺序即切换器顺序）。
var Langs = []Lang{
	{"zh-CN", "简体中文", false},
	{"zh-TW", "繁體中文", false},
	{"en", "English", false},
	{"ko", "한국어", false},
	{"ru", "Русский", false},
	{"fa", "فارسی", true},
	{"tr", "Türkçe", false},
	{"my", "မြန်မာ", false},
	{"vi", "Tiếng Việt", false},
	{"es", "Español", false},
	{"fr", "Français", false},
	{"ja", "日本語", false},
	{"ar", "العربية", true},
	{"hi", "हिन्दी", false},
	{"id", "Bahasa Indonesia", false},
	{"th", "ไทย", false},
}

var supported = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range Langs {
		m[l.Code] = true
	}
	return m
}()

// Normalize 把任意语言标记（浏览器/Accept-Language/LANG 环境变量）
// 归一到支持的语言代码；不支持返回 ""。
func Normalize(tag string) string {
	tag = strings.TrimSpace(strings.ReplaceAll(tag, "_", "-"))
	if tag == "" {
		return ""
	}
	// 去掉 .UTF-8、@modifier、;q=0.9 等后缀
	for _, sep := range []string{".", "@", ";"} {
		if i := strings.Index(tag, sep); i >= 0 {
			tag = tag[:i]
		}
	}
	lower := strings.ToLower(tag)
	switch {
	case lower == "zh-tw" || lower == "zh-hk" || lower == "zh-mo" || strings.HasPrefix(lower, "zh-hant"):
		return "zh-TW"
	case strings.HasPrefix(lower, "zh"):
		return "zh-CN"
	}
	primary := lower
	if i := strings.Index(primary, "-"); i >= 0 {
		primary = primary[:i]
	}
	if supported[primary] {
		return primary
	}
	if supported[tag] {
		return tag
	}
	return ""
}

// FromAcceptLanguage 解析 Accept-Language 头，取第一个支持的语言。
func FromAcceptLanguage(h string) string {
	for _, part := range strings.Split(h, ",") {
		if code := Normalize(part); code != "" {
			return code
		}
	}
	return ""
}

// FromRequest：前端显式语言头优先，其次 Accept-Language，最后英文。
func FromRequest(r *http.Request) string {
	if code := Normalize(r.Header.Get("X-Panel-Lang")); code != "" {
		return code
	}
	if code := FromAcceptLanguage(r.Header.Get("Accept-Language")); code != "" {
		return code
	}
	return "en"
}

// ---- 语言包加载 ----

type pack struct {
	dict     map[string]string
	patterns []pattern // 带 {0} 或 %s 等占位符的模板
	frags    []string  // 无占位符的短语，按长度降序做片段替换
}

type pattern struct {
	re   *regexp.Regexp
	tmpl string
	args []int // 捕获组顺序对应的占位符序号（% 格式按出现顺序）
}

var (
	packsOnce sync.Once
	packs     = map[string]*pack{}
)

var placeholderRe = regexp.MustCompile(`\{(\d+)\}|%(?:\[(\d+)\])?[#0\- +]*\d*(?:\.\d+)?[vTtbcdoOqxXUeEfFgGspw%]`)

func loadPacks() {
	for _, l := range Langs {
		if l.Code == "zh-CN" {
			continue
		}
		raw, err := dictFS.ReadFile("dicts/" + l.Code + ".json")
		if err != nil {
			continue
		}
		var dict map[string]string
		if err := json.Unmarshal(raw, &dict); err != nil {
			continue
		}
		p := &pack{dict: dict}
		for zh, tr := range dict {
			if placeholderRe.MatchString(zh) {
				if pat, ok := compilePattern(zh, tr); ok {
					p.patterns = append(p.patterns, pat)
				}
			} else if len([]rune(zh)) >= 2 {
				p.frags = append(p.frags, zh)
			}
		}
		// 长模板/长片段优先，避免短的先吃掉
		sort.Slice(p.patterns, func(i, j int) bool {
			return len(p.patterns[i].re.String()) > len(p.patterns[j].re.String())
		})
		sort.Slice(p.frags, func(i, j int) bool { return len(p.frags[i]) > len(p.frags[j]) })
		packs[l.Code] = p
	}
}

func compilePattern(zh, tr string) (pattern, bool) {
	var b strings.Builder
	b.WriteString("^")
	var args []int
	rest := zh
	seq := 0
	for {
		loc := placeholderRe.FindStringSubmatchIndex(rest)
		if loc == nil {
			b.WriteString(regexp.QuoteMeta(rest))
			break
		}
		b.WriteString(regexp.QuoteMeta(rest[:loc[0]]))
		ph := rest[loc[0]:loc[1]]
		if ph == "%%" {
			b.WriteString("%")
		} else {
			b.WriteString("(.+?)")
			if loc[2] >= 0 {
				n, _ := strconv.Atoi(rest[loc[2]:loc[3]])
				args = append(args, n)
			} else if loc[4] >= 0 {
				// key 里写了 %[n] 显式序号（1 起）
				n, _ := strconv.Atoi(rest[loc[4]:loc[5]])
				args = append(args, n-1)
				seq++
			} else {
				args = append(args, seq)
				seq++
			}
		}
		rest = rest[loc[1]:]
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return pattern{}, false
	}
	return pattern{re: re, tmpl: tr, args: args}, true
}

func (p *pack) translate(msg string) (string, bool) {
	if tr, ok := p.dict[msg]; ok && tr != "" {
		return tr, true
	}
	if trimmed := strings.TrimSpace(msg); trimmed != msg {
		if tr, ok := p.dict[trimmed]; ok && tr != "" {
			i := strings.Index(msg, trimmed)
			return msg[:i] + tr + msg[i+len(trimmed):], true
		}
	}
	for _, pat := range p.patterns {
		m := pat.re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		vals := map[int]string{}
		for i, argIdx := range pat.args {
			if i+1 < len(m) {
				// 参数本身可能是中文文案（如 %s 处填的是「密码错误」），递归译
				v := m[i+1]
				if tr, ok := p.translate(v); ok {
					v = tr
				} else {
					for _, frag := range p.frags {
						if strings.Contains(v, frag) {
							v = strings.ReplaceAll(v, frag, p.dict[frag])
						}
					}
				}
				vals[argIdx] = v
			}
		}
		// 译文模板里占位符可能是 {n} 或 % 动词，按出现顺序替换
		seq := 0
		out := placeholderRe.ReplaceAllStringFunc(pat.tmpl, func(ph string) string {
			if ph == "%%" {
				return "%"
			}
			if strings.HasPrefix(ph, "{") {
				n, _ := strconv.Atoi(ph[1 : len(ph)-1])
				if v, ok := vals[n]; ok {
					return v
				}
				return ph
			}
			if strings.HasPrefix(ph, "%[") {
				// 译文语序调换时用 %[n] 显式序号指回原参数（1 起）
				end := strings.Index(ph, "]")
				n, _ := strconv.Atoi(ph[2:end])
				seq++
				if v, ok := vals[n-1]; ok {
					return v
				}
				return ph
			}
			v, ok := vals[seq]
			seq++
			if ok {
				return v
			}
			return ph
		})
		return out, true
	}
	return "", false
}

// Translate 把一条中文消息译成目标语言：精确 → 模板 → 片段替换；
// 目标语言缺译回退英文，再不行原样返回中文。
func Translate(code, msg string) string {
	if msg == "" || code == "zh-CN" {
		return msg
	}
	packsOnce.Do(loadPacks)
	if p := packs[code]; p != nil {
		if out, ok := p.translate(msg); ok {
			return out
		}
		// 片段替换：拼接型消息（如 "中文" + 详情）逐段换
		out := msg
		for _, frag := range p.frags {
			if strings.Contains(out, frag) {
				out = strings.ReplaceAll(out, frag, p.dict[frag])
			}
		}
		if out != msg {
			return out
		}
	}
	if code != "en" {
		if p := packs["en"]; p != nil {
			if out, ok := p.translate(msg); ok {
				return out
			}
		}
	}
	return msg
}

// ---- CLI 全局语言 ----

var (
	mu      sync.RWMutex
	cliLang = "zh-CN"
)

// SetLang 设置 CLI 当前语言（归一失败保持不变）。
func SetLang(code string) {
	if n := Normalize(code); n != "" {
		mu.Lock()
		cliLang = n
		mu.Unlock()
	}
}

// Current 返回 CLI 当前语言代码。
func Current() string {
	mu.RLock()
	defer mu.RUnlock()
	return cliLang
}

// Tr 按 CLI 当前语言翻译一条中文文案（格式串占位符原样保留在译文里）。
func Tr(zh string) string {
	return Translate(Current(), zh)
}

// init：CLI/启动日志语言从环境取（SSSINGBOX_LANG 优先，其次 LC_ALL/LANG），
// 没设或不支持保持简体中文（与旧版行为一致）。
func init() {
	for _, key := range []string{"SSSINGBOX_LANG", "LC_ALL", "LANG"} {
		if v := os.Getenv(key); v != "" {
			if n := Normalize(v); n != "" {
				cliLang = n
			}
			break
		}
	}
}

// Trf 翻译带 % 占位符的格式串并填充参数。
func Trf(zh string, args ...interface{}) string {
	return fmt.Sprintf(Tr(zh), args...)
}
