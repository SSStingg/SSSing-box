package proxy

import (
	"strings"
	"testing"
)

func TestExactDomainParseAndRules(t *testing.T) {
	domains, cidrs, err := ParseChainList("=google.com\nyoutube.com\n=Gemini.Google.com\n1.1.1.0/24\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 3 || domains[0] != "=google.com" || domains[1] != "youtube.com" {
		t.Fatalf("domains=%v cidrs=%v", domains, cidrs)
	}
	rules := SingBoxChainRules([]ChainInput{{
		InboundTag: "in-a",
		Routes:     []ChainRouteInput{{OutboundTag: "chain-b1", List: "=google.com\nyoutube.com\n1.1.1.0/24"}},
	}})
	var sawSuffix, sawExact, sawCIDR bool
	for _, r := range rules {
		if v, ok := r["domain_suffix"]; ok {
			sawSuffix = true
			if got := v.([]string); len(got) != 1 || got[0] != "youtube.com" {
				t.Fatalf("domain_suffix=%v", got)
			}
		}
		if v, ok := r["domain"]; ok {
			sawExact = true
			if got := v.([]string); len(got) != 1 || got[0] != "google.com" {
				t.Fatalf("domain=%v", got)
			}
		}
		if _, ok := r["ip_cidr"]; ok {
			sawCIDR = true
		}
	}
	if !sawSuffix || !sawExact || !sawCIDR {
		t.Fatalf("rules=%v", rules)
	}
	// 旧清单无 = 前缀：只生成 domain_suffix，行为不变
	old := SingBoxChainRules([]ChainInput{{InboundTag: "in-a", OutboundTag: "b", List: "google.com"}})
	for _, r := range old {
		if _, ok := r["domain"]; ok {
			t.Fatalf("old list must not emit exact domain rule: %v", r)
		}
	}
	if _, _, err := ParseChainList("=1.2.3.4\n"); err == nil {
		t.Fatal("exact IP should be rejected")
	}
	if _, _, err := ParseChainList("=\n"); err == nil {
		t.Fatal("empty exact should be rejected")
	}
}

func TestExactDomainConflicts(t *testing.T) {
	ok := [][]ChainRouteSpec{
		// 精确父 + 后缀子：不相交
		{{BNodeID: "b1", List: "=google.com"}, {BNodeID: "b2", List: "gemini.google.com"}},
		// 精确父 + 精确子
		{{BNodeID: "b1", List: "=google.com"}, {BNodeID: "b2", List: "=gemini.google.com"}},
		// 同组混用
		{{BNodeID: "b1", List: "=google.com\nyoutube.com"}},
	}
	for i, routes := range ok {
		if _, err := ValidateAndNormalizeRoutes(routes); err != nil {
			t.Errorf("ok case %d rejected: %v", i, err)
		}
	}
	bad := [][]ChainRouteSpec{
		{{BNodeID: "b1", List: "google.com"}, {BNodeID: "b2", List: "=gemini.google.com"}},
		{{BNodeID: "b1", List: "=google.com"}, {BNodeID: "b2", List: "google.com"}},
		{{BNodeID: "b1", List: "=google.com"}, {BNodeID: "b2", List: "=google.com"}},
		{{BNodeID: "b1", List: "gemini.google.com"}, {BNodeID: "b2", List: "google.com"}},
	}
	for i, routes := range bad {
		if _, err := ValidateAndNormalizeRoutes(routes); err == nil {
			t.Errorf("bad case %d accepted", i)
		}
	}
	norm, err := ValidateAndNormalizeRoutes([]ChainRouteSpec{{BNodeID: "b1", List: "=Google.com\ngoogle.com\n"}})
	if err == nil {
		t.Fatalf("same group exact+suffix same domain should conflict, norm=%v", norm)
	}
	if !strings.Contains(err.Error(), "第 1 组内") || strings.Contains(err.Error(), "第 1 组与第 1 组") || !strings.Contains(err.Error(), `"=google.com"`) {
		t.Fatalf("same-group conflict wording unclear: %v", err)
	}
	_, err = ValidateAndNormalizeRoutes([]ChainRouteSpec{{BNodeID: "b1", List: "1.1.1.0/24\n1.1.1.1\n"}})
	if err == nil || !strings.Contains(err.Error(), "第 1 组内 IP/网段") {
		t.Fatalf("same-group CIDR conflict wording unclear: %v", err)
	}
}
