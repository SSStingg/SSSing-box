package proxy

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSnellStableHostNotBing(t *testing.T) {
	a := StableSnellObfsHost("seed1")
	if a == "" || a == "bing.com" || a != StableSnellObfsHost("seed1") {
		t.Fatalf("stable host 异常 %q", a)
	}
	p, err := ParseBLink("snell://psk123@203.0.113.10:10019?version=5&obfs=http#x")
	if err != nil {
		t.Fatal(err)
	}
	if p.Outbound["obfs_host"] == "bing.com" || p.Outbound["obfs_host"] == "" {
		t.Fatalf("snell 兜底 host 异常 %v", p.Outbound["obfs_host"])
	}
}

func TestParseSSIPv6AndPortRange(t *testing.T) {
	up := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw"))
	p, err := ParseBLink("ss://" + up + "@2001:db8::1:8388#x")
	if err != nil {
		t.Fatal(err)
	}
	_ = p
	if _, err := ParseBLink("ss://" + up + "@203.0.113.1:99999#x"); err == nil {
		t.Fatal("超范围端口应拒绝")
	}
}

func TestTrojanLinkPasswordUserinfo(t *testing.T) {
	l := TrojanLink("203.0.113.1", 443, "s.example", TrojanConfig{Password: "p@ss:w", Mode: "reality", PublicKey: "k", ShortID: "ab"}, "n")
	if strings.Contains(l, "trojan://:") || !strings.Contains(l, "trojan://p%40ss%3Aw@") {
		t.Fatalf("trojan 链接异常 %s", l)
	}
}

func TestRenderHopSkipsInvalid(t *testing.T) {
	s := RenderHopScript([]HopRule{{Start: 0, End: 10, ToPort: 443}, {Start: 20000, End: 20010, ToPort: 8443}})
	if strings.Contains(s, "dport 0-10") || !strings.Contains(s, "dport 20000-20010") {
		t.Fatalf("hop 渲染校验异常:\n%s", s)
	}
}

func TestClashHopNormalized(t *testing.T) {
	p, err := ClashProxy("hy2", `{"password":"pw","hop_ports":"20000 - 40000"}`, "203.0.113.1", 8443, "s.example", "HY2")
	if err != nil {
		t.Fatal(err)
	}
	if p["ports"] != "20000-40000" {
		t.Fatalf("ports 未归一化 %v", p["ports"])
	}
}
