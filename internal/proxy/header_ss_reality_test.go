package proxy

// 修复组B回归测试：
// 3) Xray tcp+header type http 伪装解析/转换两层报不支持，Snell obfs http 不误拦；
// 4) parseSS 标准 base64（共享 helper，含 BNodeHostPort）；
// 低危) reality 缺 pbk 拦截、dokodemo 启用拦截。

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const testUUID = "11111111-2222-3333-4444-555555555555"

func TestParseTCPHeaderHTTPRejected(t *testing.T) {
	links := []string{
		"vless://" + testUUID + "@203.0.113.10:443?type=tcp&headerType=http&host=example.com&path=%2F#x",
		"trojan://pass@203.0.113.10:443?type=tcp&headerType=http&host=example.com#x",
		"vmess://" + b64Encode(`{"ps":"x","add":"203.0.113.10","port":443,"id":"`+testUUID+`","aid":0,"net":"tcp","type":"http","host":"example.com","path":"/"}`),
	}
	for _, link := range links {
		if _, err := ParseBLink(link); err == nil || !strings.Contains(err.Error(), "headerType=http") {
			t.Errorf("tcp+http 伪装应报不支持: %s err=%v", link, err)
		}
	}
	// headerType=none / type=none 是普通 tcp，不能误拦。
	okLinks := []string{
		"vless://" + testUUID + "@203.0.113.10:443?type=tcp&headerType=none&security=none#x",
		"trojan://pass@203.0.113.10:443?type=tcp&headerType=none#x",
		"vmess://" + b64Encode(`{"ps":"x","add":"203.0.113.10","port":443,"id":"`+testUUID+`","aid":0,"net":"tcp","type":"none"}`),
	}
	for _, link := range okLinks {
		if _, err := ParseBLink(link); err != nil {
			t.Errorf("普通 tcp 不应被拦: %s err=%v", link, err)
		}
	}
}

func TestConvertTCPHeaderHTTPRejected(t *testing.T) {
	// 存量配置（解析层拦截上线前存入的）转换时也要报不支持，
	// sing-box 与 clash 两条路都不能再把 http 伪装头误转成 h2 传输。
	tcpSettings := `"streamSettings":{"network":"tcp","security":"none","tcpSettings":{"header":{"type":"http","request":{"headers":{"Host":["example.com"]},"path":["/"]}}}}`
	cases := []struct{ protocol, config string }{
		{"vless", `{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.10","port":443,"users":[{"id":"` + testUUID + `","encryption":"none"}]}]},` + tcpSettings + `}`},
		{"vmess", `{"protocol":"vmess","settings":{"vnext":[{"address":"203.0.113.10","port":443,"users":[{"id":"` + testUUID + `","alterId":0,"security":"auto"}]}]},` + tcpSettings + `}`},
		{"trojan", `{"protocol":"trojan","settings":{"servers":[{"address":"203.0.113.10","port":443,"password":"pass"}]},` + tcpSettings + `}`},
	}
	for _, c := range cases {
		if _, err := SingBoxBOutbound(c.protocol, c.config, "b"); err == nil || !strings.Contains(err.Error(), "headerType=http") {
			t.Errorf("%s sing-box 转换应报不支持, err=%v", c.protocol, err)
		}
		if _, err := ClashBProxy(c.protocol, c.config, "b"); err == nil || !strings.Contains(err.Error(), "headerType=http") {
			t.Errorf("%s clash 转换应报不支持, err=%v", c.protocol, err)
		}
	}
}

func TestSnellObfsHTTPNotBlocked(t *testing.T) {
	// Snell obfs=http 是正经混淆，与 Xray tcp 伪装头无关，三层都不能误拦。
	pb, err := ParseBLink("snell://psk12345678@203.0.113.10:10019?version=5&obfs=http&obfs-host=example.com#x")
	if err != nil {
		t.Fatalf("snell obfs=http 解析被误拦: %v", err)
	}
	cfg, _ := json.Marshal(pb.Outbound)
	obs, err := SingBoxBOutbound("snell", string(cfg), "b")
	if err != nil || obs[0]["obfs_mode"] != "http" {
		t.Fatalf("snell obfs=http sing-box 转换异常: obs=%v err=%v", obs, err)
	}
	p, err := ClashBProxy("snell", string(cfg), "b")
	if err != nil {
		t.Fatalf("snell obfs=http clash 转换被误拦: %v", err)
	}
	opts, _ := p["obfs-opts"].(map[string]interface{})
	if opts["mode"] != "http" || opts["host"] != "example.com" {
		t.Fatalf("snell clash obfs-opts 异常: %v", p)
	}
}

func ssServer(t *testing.T, link string) map[string]interface{} {
	t.Helper()
	pb, err := ParseBLink(link)
	if err != nil {
		t.Fatalf("ss 解析失败 %s: %v", link, err)
	}
	settings, _ := pb.Outbound["settings"].(map[string]interface{})
	servers, _ := settings["servers"].([]interface{})
	if len(servers) != 1 {
		t.Fatalf("ss servers 异常: %v", pb.Outbound)
	}
	srv, _ := servers[0].(map[string]interface{})
	return srv
}

func TestParseSSStandardBase64(t *testing.T) {
	// 标准 base64 含 / 与 == 填充（整段形与 userinfo 形各一），
	// 以前只试 URL-safe，这类链接一律解码失败。
	wholeStd := "ss://YWVzLTI1Ni1nY206cEBzc34xMDA/PkAyMDMuMC4xMTMuMTA6ODM4OA==#x"
	srv := ssServer(t, wholeStd)
	if srv["method"] != "aes-256-gcm" || srv["password"] != "p@ss~100?>" || srv["address"] != "203.0.113.10" || srv["port"] != 8388 {
		t.Fatalf("整段标准 base64 解析异常: %v", srv)
	}
	userinfoStd := "ss://YWVzLTI1Ni1nY206cEBzc34xMDA/Pg==@203.0.113.10:8388#x"
	srv = ssServer(t, userinfoStd)
	if srv["password"] != "p@ss~100?>" || srv["address"] != "203.0.113.10" || srv["port"] != 8388 {
		t.Fatalf("userinfo 标准 base64 解析异常: %v", srv)
	}
	// 无填充标准 base64 含 +。
	rawStd := "ss://YWVzLTEyOC1nY206cHd+MD8+eEAyMDMuMC4xMTMuMTE6ODM4OQ#x"
	srv = ssServer(t, rawStd)
	if srv["method"] != "aes-128-gcm" || srv["password"] != "pw~0?>x" || srv["port"] != 8389 {
		t.Fatalf("无填充标准 base64 解析异常: %v", srv)
	}
	// 百分号编码的标准 base64 userinfo（%2F %3D）。
	pct := "ss://YWVzLTI1Ni1nY206cEBzc34xMDA%2FPg%3D%3D@203.0.113.10:8388#x"
	if srv = ssServer(t, pct); srv["password"] != "p@ss~100?>" {
		t.Fatalf("百分号编码 userinfo 解析异常: %v", srv)
	}
	// URL-safe 老链接照常。
	urlSafe := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw@203.0.113.10:8388")) + "#x"
	if srv = ssServer(t, urlSafe); srv["password"] != "pw" || srv["port"] != 8388 {
		t.Fatalf("URL-safe 解析异常: %v", srv)
	}
	// BNodeHostPort 同 helper：整段标准形与 userinfo 含 / 形都要抠对。
	for _, link := range []string{wholeStd, userinfoStd, rawStd} {
		h, port, err := BNodeHostPort(link)
		if err != nil || h == "" || port == 0 {
			t.Errorf("BNodeHostPort 标准 base64 失败 %s: %s:%d err=%v", link, h, port, err)
		}
	}
	if h, port, err := BNodeHostPort(userinfoStd); err != nil || h != "203.0.113.10" || port != 8388 {
		t.Errorf("BNodeHostPort userinfo 标准形 = %s:%d err=%v", h, port, err)
	}
}

func TestRealityMissingPBKRejected(t *testing.T) {
	links := []string{
		"vless://" + testUUID + "@203.0.113.10:443?type=tcp&security=reality&sni=example.com#x",
		"trojan://pass@203.0.113.10:443?type=tcp&security=reality&sni=example.com#x",
		"vmess://" + b64Encode(`{"ps":"x","add":"203.0.113.10","port":443,"id":"`+testUUID+`","aid":0,"net":"tcp","tls":"reality","sni":"example.com"}`),
	}
	for _, link := range links {
		if _, err := ParseBLink(link); err == nil || !strings.Contains(err.Error(), "pbk") {
			t.Errorf("reality 缺 pbk 解析应拦截: %s err=%v", link, err)
		}
	}
	// 带 pbk 正常。
	if _, err := ParseBLink("vless://" + testUUID + "@203.0.113.10:443?type=tcp&security=reality&sni=example.com&pbk=PUBKEY#x"); err != nil {
		t.Errorf("reality 带 pbk 不应被拦: %v", err)
	}
	// 存量配置转换层拦截（sing-box 与 clash）。
	cfg := `{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.10","port":443,"users":[{"id":"` + testUUID + `","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"example.com","shortId":"abcd"}}}`
	if _, err := SingBoxBOutbound("vless", cfg, "b"); err == nil || !strings.Contains(err.Error(), "pbk") {
		t.Errorf("reality 缺 pbk sing-box 转换应拦截, err=%v", err)
	}
	if _, err := ClashBProxy("vless", cfg, "b"); err == nil || !strings.Contains(err.Error(), "pbk") {
		t.Errorf("reality 缺 pbk clash 转换应拦截, err=%v", err)
	}
}

func TestValidateInboundEnableDokodemo(t *testing.T) {
	if err := ValidateInboundEnable("dokodemo"); err == nil {
		t.Fatal("dokodemo 启用应被拦截")
	}
	for _, p := range []string{"vless", "vmess", "trojan", "ss", "wireguard", "snell", ""} {
		if err := ValidateInboundEnable(p); err != nil {
			t.Errorf("%s 启用不应被拦: %v", p, err)
		}
	}
}
