package server

import (
	"strings"
	"testing"
	"time"
)

func TestLoginFailureMessagesAndLock60Minutes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"password wrong", `{"username":"u1","password":"wrongpass"}`, "密码错误，再输错 4 次将锁定 60 分钟"},
		{"username wrong password right", `{"username":"ghost","password":"oldpass123"}`, "用户名错误，再输错 4 次将锁定 60 分钟"},
		{"both wrong", `{"username":"ghost","password":"wrongpass"}`, "用户名不存在，密码错误，再输错 4 次将锁定 60 分钟"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newAuthTestServer(t, "u1", "oldpass123")
			rec := postJSON(t, s, s.handleLogin, "/api/login", tc.body, nil)
			if rec.Code != 401 {
				t.Fatalf("应 401，得到 %d", rec.Code)
			}
			if _, msg := decodeOK(t, rec); msg != tc.want {
				t.Fatalf("提示不对：得到 %q，想要 %q", msg, tc.want)
			}
		})
	}

	s := newAuthTestServer(t, "u1", "oldpass123")
	wants := []string{
		"密码错误，再输错 4 次将锁定 60 分钟",
		"密码错误，再输错 3 次将锁定 60 分钟",
		"密码错误，再输错 2 次将锁定 60 分钟",
		"密码错误，再输错 1 次将锁定 60 分钟",
		"密码错误，连续输错 5 次，已锁定 60 分钟，请 60 分钟后再试",
	}
	for i, want := range wants {
		rec := postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"wrongpass"}`, nil)
		if rec.Code != 401 {
			t.Fatalf("第 %d 次错密应 401，得到 %d", i+1, rec.Code)
		}
		if _, msg := decodeOK(t, rec); msg != want {
			t.Fatalf("第 %d 次提示不对：得到 %q，想要 %q", i+1, msg, want)
		}
	}
	st := s.loginFails["192.0.2.1"]
	if st == nil || time.Until(st.lockedUntil) < 59*time.Minute || time.Until(st.lockedUntil) > 60*time.Minute {
		t.Fatalf("第 5 次后应锁定约 60 分钟，状态 %+v", st)
	}
	rec := postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, nil)
	if rec.Code != 429 {
		t.Fatalf("锁定期内正确密码也应 429，得到 %d", rec.Code)
	}
	if _, msg := decodeOK(t, rec); !strings.Contains(msg, "60 分钟") {
		t.Fatalf("锁定提示应写 60 分钟，得到 %q", msg)
	}
}

func TestLogin2FAFailureCountsContinuouslyAndSameIPSkips(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	_ = s.app.Store.SetSetting("totp_secret", "JBSWY3DPEHPK3PXP")

	// 先错 4 次密码，再输对密码进 2FA；动态码再错就是连续第 5 次，应锁定。
	for i := 0; i < 4; i++ {
		rec := postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"wrongpass"}`, nil)
		if rec.Code != 401 {
			t.Fatalf("错密应 401，得到 %d", rec.Code)
		}
	}
	rec := postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, nil)
	tmp := mustTmp(t, rec)
	rec = postJSON(t, s, s.handleLogin2FA, "/api/login/2fa", `{"tmp":"`+tmp+`","code":"000000"}`, nil)
	if _, msg := decodeOK(t, rec); msg != "动态码错误，连续输错 5 次，已锁定 60 分钟，请 60 分钟后再试" {
		t.Fatalf("动态码第 5 次连续失败提示不对：%q", msg)
	}
	rec = postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, nil)
	if rec.Code != 429 {
		t.Fatalf("2FA 触发锁定后应 429，得到 %d", rec.Code)
	}

	// 解锁后完整过一次 2FA；同 IP 后续登录不再要动态码，旧绑定仍可用。
	// 防重放状态进程级、固定密钥跨用例共用，先清记账模拟新时间步。
	forgetTOTPReplay("JBSWY3DPEHPK3PXP")
	delete(s.loginFails, "192.0.2.1")
	rec = postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, nil)
	tmp = mustTmp(t, rec)
	code, err := totpCodeAt("JBSWY3DPEHPK3PXP", time.Now())
	if err != nil {
		t.Fatalf("算码失败：%v", err)
	}
	rec = postJSON(t, s, s.handleLogin2FA, "/api/login/2fa", `{"tmp":"`+tmp+`","code":"`+code+`"}`, nil)
	if ok, msg := decodeOK(t, rec); !ok {
		t.Fatalf("旧 2FA 绑定应能登录：%s", msg)
	}
	rec = postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, nil)
	body := rec.Body.String()
	if !strings.Contains(body, `"ok":true`) {
		t.Fatalf("同 IP 后续登录应直接成功：%s", body)
	}
	if strings.Contains(body, "need_2fa") {
		t.Fatal("同 IP 后续登录不应再要求 2FA")
	}
}

func TestTOTPIPTrustIsLongTerm(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	s.totpMarkIP("203.0.113.7")
	if !s.totpIPVerified("203.0.113.7") {
		t.Fatal("刚验证的 IP 应长期信任")
	}
	if raw := s.app.Store.GetSetting("totp_ips"); raw != `[{"ip":"203.0.113.7","exp":0}]` {
		t.Fatalf("已验证 IP 应记为长期信任，得到 %s", raw)
	}
}
