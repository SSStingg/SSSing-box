package server

// 回环硬化：特权只认直连回环（无转发头）；身份键经回环反代读真实 IP，
// 非法/回环转发值落哨兵键；2FA tmp 绑签发身份；gzip 缓存键 name+ETag。

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func reqWith(remote string, headers map[string]string) *http.Request {
	r := httptest.NewRequest("POST", "/api/login", nil)
	r.RemoteAddr = remote
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func postAs(t *testing.T, handler func(http.ResponseWriter, *http.Request), path, body, remote string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.RemoteAddr = remote
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestIdentityKeyAndPrivilege(t *testing.T) {
	cases := []struct {
		name     string
		remote   string
		headers  map[string]string
		wantKey  string
		wantPriv bool
	}{
		{"直连回环", "127.0.0.1:1234", nil, "127.0.0.1", true},
		{"直连回环IPv6", "[::1]:1234", nil, "::1", true},
		{"外网直连", "203.0.113.9:1234", nil, "203.0.113.9", false},
		{"外网伪造XFF与X-Real-IP一律忽略", "203.0.113.9:1234",
			map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}, "203.0.113.9", false},
		{"反代X-Real-IP", "127.0.0.1:1234",
			map[string]string{"X-Real-IP": "198.51.100.7"}, "198.51.100.7", false},
		{"反代XFF取最后一跳", "127.0.0.1:1234",
			map[string]string{"X-Forwarded-For": "10.0.0.1, 198.51.100.8"}, "198.51.100.8", false},
		{"XFF优先于X-Real-IP", "127.0.0.1:1234",
			map[string]string{"X-Real-IP": "198.51.100.7", "X-Forwarded-For": "198.51.100.8"}, "198.51.100.8", false},
		{"反代只透传X-Real-IP仍可用", "127.0.0.1:1234",
			map[string]string{"X-Real-IP": "198.51.100.7"}, "198.51.100.7", false},
		{"X-Real-IP非法但XFF可用取XFF", "127.0.0.1:1234",
			map[string]string{"X-Real-IP": "not-an-ip", "X-Forwarded-For": "198.51.100.8"}, "198.51.100.8", false},
		{"反代IPv6真实IP", "127.0.0.1:1234",
			map[string]string{"X-Forwarded-For": "2001:db8::1"}, "2001:db8::1", false},
		{"X-Real-IP非法落哨兵", "127.0.0.1:1234",
			map[string]string{"X-Real-IP": "not-an-ip"}, identitySentinelKey, false},
		{"XFF最后一跳回环落哨兵", "127.0.0.1:1234",
			map[string]string{"X-Forwarded-For": "198.51.100.8, 127.0.0.1"}, identitySentinelKey, false},
		{"XFF最后一跳unknown落哨兵", "127.0.0.1:1234",
			map[string]string{"X-Forwarded-For": "198.51.100.8, unknown"}, identitySentinelKey, false},
		{"只有X-Forwarded-Proto落哨兵", "127.0.0.1:1234",
			map[string]string{"X-Forwarded-Proto": "https"}, identitySentinelKey, false},
	}
	for _, c := range cases {
		r := reqWith(c.remote, c.headers)
		if got := identityKeyOf(r); got != c.wantKey {
			t.Errorf("%s：identityKeyOf=%q，想要 %q", c.name, got, c.wantKey)
		}
		if got := isPrivilegedLoopback(r); got != c.wantPriv {
			t.Errorf("%s：isPrivilegedLoopback=%v，想要 %v", c.name, got, c.wantPriv)
		}
	}
	// 任一转发头出现都取消直连回环特权。
	for _, h := range forwardingHeaders {
		r := reqWith("127.0.0.1:1234", map[string]string{h: "x"})
		if isPrivilegedLoopback(r) {
			t.Errorf("带 %s 头不应有回环特权", h)
		}
	}
}

func TestPanelGate_ProxiedLoopbackNotPrivileged(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	_ = s.app.Store.SetSetting("panel_path", "abc12")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok:" + r.URL.Path)) })
	gate := s.panelPathGate(next)
	get := func(path, remote string, headers map[string]string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = remote
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		gate.ServeHTTP(rec, req)
		return rec.Code
	}
	proxied := map[string]string{"X-Real-IP": "198.51.100.7"}
	// 直连回环绕过防扫路径门；经反代（带转发头）裸路径照样 404，带前缀才进。
	if code := get("/api/me", "127.0.0.1:1234", nil); code != 200 {
		t.Fatalf("直连回环应绕过路径门，得到 %d", code)
	}
	if code := get("/api/me", "127.0.0.1:1234", proxied); code != 404 {
		t.Fatalf("反代请求裸路径应 404，得到 %d", code)
	}
	if code := get("/abc12/api/me", "127.0.0.1:1234", proxied); code != 200 {
		t.Fatalf("反代请求带正确前缀应放行，得到 %d", code)
	}
	// 面板关闭时反代请求按外网挡，直连回环仍能进（SSH 菜单再打开）。
	_ = s.app.Store.SetSetting("panel_disabled", "1")
	if code := get("/abc12/api/me", "127.0.0.1:1234", proxied); code != 403 {
		t.Fatalf("面板关闭时反代请求应 403，得到 %d", code)
	}
	if code := get("/api/me", "127.0.0.1:1234", nil); code != 200 {
		t.Fatalf("面板关闭时直连回环应放行，得到 %d", code)
	}
}

func TestCheckSameOrigin_ProxiedLoopbackNotPrivileged(t *testing.T) {
	cross := map[string]string{"Origin": "https://evil.example"}
	if !checkSameOrigin(reqWith("127.0.0.1:1234", cross)) {
		t.Fatal("直连回环应放行 CSRF 校验")
	}
	proxiedCross := map[string]string{"Origin": "https://evil.example", "X-Real-IP": "198.51.100.7"}
	if checkSameOrigin(reqWith("127.0.0.1:1234", proxiedCross)) {
		t.Fatal("反代请求跨站 Origin 应拦截")
	}
	proxiedSame := map[string]string{"Origin": "http://example.com", "X-Real-IP": "198.51.100.7"}
	if !checkSameOrigin(reqWith("127.0.0.1:1234", proxiedSame)) {
		t.Fatal("反代请求同源 Origin 应放行")
	}
}

func TestLogin2FA_ProxiedRealIPIdentityAndTrust(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	forgetTOTPReplay("JBSWY3DPEHPK3PXP") // 防重放进程级，固定密钥跨用例先清记账
	_ = s.app.Store.SetSetting("totp_secret", "JBSWY3DPEHPK3PXP")
	login := `{"username":"u1","password":"oldpass123"}`

	// 直连回环跳 2FA（CLI/SSH 菜单不受影响）。
	rec := postAs(t, s.handleLogin, "/api/login", login, "127.0.0.1:1234", nil)
	if ok, msg := decodeOK(t, rec); !ok || strings.Contains(rec.Body.String(), "need_2fa") {
		t.Fatalf("直连回环应跳 2FA 直接登录：ok=%v %s", ok, msg)
	}
	// 经反代的真实 IP 不跳 2FA。
	proxied := map[string]string{"X-Real-IP": "198.51.100.7"}
	rec = postAs(t, s.handleLogin, "/api/login", login, "127.0.0.1:1234", proxied)
	tmp := mustTmp(t, rec)
	code, err := totpCodeAt("JBSWY3DPEHPK3PXP", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = postAs(t, s.handleLogin2FA, "/api/login/2fa", `{"tmp":"`+tmp+`","code":"`+code+`"}`, "127.0.0.1:1234", proxied)
	if ok, msg := decodeOK(t, rec); !ok {
		t.Fatalf("反代同身份兑换应成功：%s", msg)
	}
	// 信任记在真实 IP 上，不是 127.0.0.1。
	if !s.totpIPVerified("198.51.100.7") {
		t.Fatal("2FA 信任应记真实 IP")
	}
	if s.totpIPVerified("127.0.0.1") {
		t.Fatal("2FA 信任不应记回环地址")
	}
	// 同真实 IP 再登录免 2FA；换一个真实 IP 仍要 2FA。
	rec = postAs(t, s.handleLogin, "/api/login", login, "127.0.0.1:1234", proxied)
	if strings.Contains(rec.Body.String(), "need_2fa") {
		t.Fatal("已验证真实 IP 再登录不应要 2FA")
	}
	rec = postAs(t, s.handleLogin, "/api/login", login, "127.0.0.1:1234",
		map[string]string{"X-Forwarded-For": "198.51.100.99"})
	_ = mustTmp(t, rec)
}

func TestLogin2FA_TmpBoundToIdentity(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	_ = s.app.Store.SetSetting("totp_secret", "JBSWY3DPEHPK3PXP")
	login := `{"username":"u1","password":"oldpass123"}`
	issuer := map[string]string{"X-Real-IP": "198.51.100.7"}
	other := map[string]string{"X-Real-IP": "198.51.100.8"}

	rec := postAs(t, s.handleLogin, "/api/login", login, "127.0.0.1:1234", issuer)
	tmp := mustTmp(t, rec)
	code, err := totpCodeAt("JBSWY3DPEHPK3PXP", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"tmp":"` + tmp + `","code":"` + code + `"}`
	// 别的身份拿对码兑换：按过期文案拒绝，不计限流。
	rec = postAs(t, s.handleLogin2FA, "/api/login/2fa", body, "127.0.0.1:1234", other)
	if rec.Code != 401 {
		t.Fatalf("身份不匹配兑换应 401，得到 %d", rec.Code)
	}
	if _, msg := decodeOK(t, rec); msg != "验证已过期，请重新登录" {
		t.Fatalf("身份不匹配应复用过期文案，得到 %q", msg)
	}
	if len(s.loginFails) != 0 {
		t.Fatalf("身份不匹配不应计登录限流，loginFails=%v", s.loginFails)
	}
	// tmp 已烧掉：原身份再兑换也 401。
	rec = postAs(t, s.handleLogin2FA, "/api/login/2fa", body, "127.0.0.1:1234", issuer)
	if rec.Code != 401 {
		t.Fatalf("烧掉的 tmp 再兑换应 401，得到 %d", rec.Code)
	}
	// 外网直连同样绑定 RemoteAddr：伪造转发头换身份无效。
	rec = postAs(t, s.handleLogin, "/api/login", login, "203.0.113.9:1234", nil)
	tmp = mustTmp(t, rec)
	code, _ = totpCodeAt("JBSWY3DPEHPK3PXP", time.Now())
	body = `{"tmp":"` + tmp + `","code":"` + code + `"}`
	rec = postAs(t, s.handleLogin2FA, "/api/login/2fa", body, "203.0.113.10:1234",
		map[string]string{"X-Real-IP": "203.0.113.9"})
	if rec.Code != 401 {
		t.Fatalf("外网换 IP 伪造 X-Real-IP 兑换应 401，得到 %d", rec.Code)
	}
}

func TestLoginRateLimit_SentinelDoesNotLockCLIOrWriteTrust(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	garbage := map[string]string{"X-Real-IP": "not-an-ip"}
	// 身份不明的反代请求输错 5 次：锁哨兵桶。
	for i := 0; i < loginMaxFails; i++ {
		rec := postAs(t, s.handleLogin, "/api/login", `{"username":"u1","password":"wrongpass"}`, "127.0.0.1:1234", garbage)
		if rec.Code != 401 {
			t.Fatalf("第 %d 次错密应 401，得到 %d", i+1, rec.Code)
		}
	}
	if s.loginFails[identitySentinelKey] == nil {
		t.Fatal("失败应记在哨兵键上")
	}
	rec := postAs(t, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, "127.0.0.1:1234", garbage)
	if rec.Code != 429 {
		t.Fatalf("哨兵桶锁定后应 429，得到 %d", rec.Code)
	}
	// 直连回环 CLI 不受哨兵桶锁定影响。
	rec = postAs(t, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, "127.0.0.1:1234", nil)
	if ok, msg := decodeOK(t, rec); !ok {
		t.Fatalf("哨兵锁定不应锁 CLI：%s", msg)
	}
	// 外网伪造转发头：失败记 RemoteAddr，不记伪造值。
	rec = postAs(t, s.handleLogin, "/api/login", `{"username":"u1","password":"wrongpass"}`, "203.0.113.9:1234",
		map[string]string{"X-Real-IP": "198.51.100.7"})
	if rec.Code != 401 || s.loginFails["203.0.113.9"] == nil || s.loginFails["198.51.100.7"] != nil {
		t.Fatalf("外网伪造头失败应记 RemoteAddr，loginFails=%v", s.loginFails)
	}

	// 哨兵身份完整过 2FA 也不写信任：下次仍要 2FA。
	s2 := newAuthTestServer(t, "u1", "oldpass123")
	forgetTOTPReplay("JBSWY3DPEHPK3PXP") // 防重放进程级，固定密钥跨用例先清记账
	_ = s2.app.Store.SetSetting("totp_secret", "JBSWY3DPEHPK3PXP")
	login := `{"username":"u1","password":"oldpass123"}`
	rec = postAs(t, s2.handleLogin, "/api/login", login, "127.0.0.1:1234", garbage)
	tmp := mustTmp(t, rec)
	code, err := totpCodeAt("JBSWY3DPEHPK3PXP", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = postAs(t, s2.handleLogin2FA, "/api/login/2fa", `{"tmp":"`+tmp+`","code":"`+code+`"}`, "127.0.0.1:1234", garbage)
	if ok, msg := decodeOK(t, rec); !ok {
		t.Fatalf("哨兵身份对码应登录：%s", msg)
	}
	if raw := s2.app.Store.GetSetting("totp_ips"); raw != "" {
		t.Fatalf("哨兵键不应写 2FA 信任，totp_ips=%s", raw)
	}
	rec = postAs(t, s2.handleLogin, "/api/login", login, "127.0.0.1:1234", garbage)
	_ = mustTmp(t, rec)
}

func Test2FAReset_ProxiedLoopbackForbidden(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	_ = s.app.Store.SetSetting("totp_secret", "JBSWY3DPEHPK3PXP")
	rec := postAs(t, s.handle2FAReset, "/api/settings/2fa/reset", `{}`, "127.0.0.1:1234",
		map[string]string{"X-Forwarded-For": "198.51.100.7"})
	if rec.Code != 403 {
		t.Fatalf("反代请求关 2FA 应 403，得到 %d", rec.Code)
	}
	if s.app.Store.GetSetting("totp_secret") == "" {
		t.Fatal("反代请求不应关掉 2FA")
	}
	rec = postAs(t, s.handle2FAReset, "/api/settings/2fa/reset", `{}`, "127.0.0.1:1234", nil)
	if ok, msg := decodeOK(t, rec); !ok {
		t.Fatalf("直连回环关 2FA 应成功：%s", msg)
	}
}

func TestGzipBytes_CacheKeyNamePlusETag(t *testing.T) {
	s := &Server{}
	rawA := []byte(strings.Repeat("a", 1000))
	rawB := []byte(strings.Repeat("b", 1000))
	gzA := s.gzipBytes("index.html", `"etag-a"`, rawA)
	// 同名不同 ETag（内容变了，如改面板路径）：不能发旧缓存。
	gzB := s.gzipBytes("index.html", `"etag-b"`, rawB)
	if string(gunzip(t, gzB)) != string(rawB) {
		t.Fatal("同名新 ETag 应压新内容，不能命中旧缓存")
	}
	// 同名同 ETag 命中缓存（同一份字节）。
	if gz := s.gzipBytes("index.html", `"etag-b"`, rawB); string(gz) != string(gzB) {
		t.Fatal("同名同 ETag 应命中缓存")
	}
	if string(gunzip(t, gzA)) != string(rawA) {
		t.Fatal("首份 gzip 内容不对")
	}
	// 同名旧键被淘汰，缓存不随内容版本增长。
	if len(s.webGzipCache) != 1 {
		t.Fatalf("同名缓存应只留一份，得到 %d 份", len(s.webGzipCache))
	}
}

func gunzip(t *testing.T, gz []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(strings.NewReader(string(gz)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestServeFile_GzipReflectsPanelPathChange(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	index := `<script src="__PANEL_BASE__/app.js"></script>` + strings.Repeat("<!--pad-->", 200)
	s.webFS = http.FS(fstest.MapFS{"index.html": {Data: []byte(index)}})
	get := func() string {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		s.serveFile(rec, req, "index.html")
		if rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("应 gzip，得到 %q", rec.Header().Get("Content-Encoding"))
		}
		return string(gunzip(t, rec.Body.Bytes()))
	}
	_ = s.app.Store.SetSetting("panel_path", "abc12")
	if body := get(); !strings.Contains(body, "/abc12/app.js") {
		t.Fatalf("gzip 页应带当前面板路径，得到 %.80q", body)
	}
	// 改面板路径后 index 内容变、ETag 变，gzip 不能发旧路径的缓存页。
	_ = s.app.Store.SetSetting("panel_path", "xyz99")
	body := get()
	if !strings.Contains(body, "/xyz99/app.js") || strings.Contains(body, "abc12") {
		t.Fatalf("改路径后 gzip 页应带新路径，得到 %.80q", body)
	}
}
