package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSingBox：配置含 CRASH 时启动 0.2 秒后退出（模拟过 check 但 run 崩），
// 否则常驻。用来验存活观察窗与回滚。
func fakeSingBox(t *testing.T, a *App) {
	t.Helper()
	script := "#!/bin/sh\nfor f in \"$@\"; do cfg=\"$f\"; done\nif grep -q CRASH \"$cfg\"; then sleep 0.2; exit 1; fi\nexec sleep 60\n"
	if err := os.WriteFile(a.Mgr.BinPath("sing-box"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
}

func TestRollback_CrashOnStartRollsBack(t *testing.T) {
	old := singBoxStableWindow
	singBoxStableWindow = 800 * time.Millisecond
	defer func() { singBoxStableWindow = old }()
	s := newAuthTestServer(t, "u1", "oldpass123")
	a := NewApp(s.app.Store, s.app.Dir)
	fakeSingBox(t, a)
	defer a.Sup.Stop("sing-box")
	cfg := filepath.Join(a.ConfigDir(), "singbox.json")
	prev := cfg + ".prev"
	_ = os.WriteFile(cfg, []byte("CRASH"), 0600)
	_ = os.WriteFile(prev, []byte("GOOD"), 0600)
	// 新配置启动即崩：存活窗应判不稳定并回滚到 GOOD 且内核稳定。
	if err := a.Sup.Restart("sing-box", []string{"run", "-c", cfg}); err != nil {
		t.Fatal(err)
	}
	if waitSingBoxStable(a, singBoxStableWindow) {
		t.Fatal("启动即崩的配置不应判存活")
	}
	err := a.rollbackAfterApplyFailure(cfg, prev, true, errFakeApply)
	if err == nil || !strings.Contains(err.Error(), "已回滚上一份配置") {
		t.Fatalf("应报已回滚，得到 %v", err)
	}
	b, _ := os.ReadFile(cfg)
	if string(b) != "GOOD" {
		t.Fatalf("现行配置应恢复为 GOOD，得到 %s", b)
	}
	if !a.Sup.Status("sing-box").Running {
		t.Fatal("回滚后内核应运行")
	}
}

var errFakeApply = fakeErr("新配置失败")

type fakeErr string

func (e fakeErr) Error() string { return string(e) }

func TestRollback_FailureAndNoPrevMessages(t *testing.T) {
	old := singBoxStableWindow
	singBoxStableWindow = 600 * time.Millisecond
	defer func() { singBoxStableWindow = old }()
	s := newAuthTestServer(t, "u1", "oldpass123")
	a := NewApp(s.app.Store, s.app.Dir)
	fakeSingBox(t, a)
	defer a.Sup.Stop("sing-box")
	cfg := filepath.Join(a.ConfigDir(), "singbox.json")
	prev := cfg + ".prev"
	// 有上一份但上一份也崩：必须明说回滚失败，不能谎称无上一份。
	_ = os.WriteFile(cfg, []byte("CRASH"), 0600)
	_ = os.WriteFile(prev, []byte("CRASH"), 0600)
	err := a.rollbackAfterApplyFailure(cfg, prev, true, errFakeApply)
	if err == nil || !strings.Contains(err.Error(), "回滚上一份配置失败") || strings.Contains(err.Error(), "无上一份") {
		t.Fatalf("回滚失败应如实报，得到 %v", err)
	}
	if a.Sup.Status("sing-box").Running {
		t.Fatal("回滚失败后应停内核防崩溃循环")
	}
	// 确实无上一份：明说无上一份并停内核。
	err = a.rollbackAfterApplyFailure(cfg, prev, false, errFakeApply)
	if err == nil || !strings.Contains(err.Error(), "无上一份配置可回滚") {
		t.Fatalf("无上一份应明说，得到 %v", err)
	}
}

// 密钥文件损坏时 begin 必须 500 且不发二维码/密钥；已开通的旧绑定原样保留。
func Test2FABegin_BrokenKeyNoQRAndOldBindingKept(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	c := loginCookie(t, s, `{"username":"u1","password":"oldpass123"}`)
	// 先正常开通，记下旧绑定密文与恢复码数。
	secret := enable2FAForTest(t, s, c)
	storedBefore := s.app.Store.GetSetting("totp_secret")
	if !strings.HasPrefix(storedBefore, "v1:") {
		t.Fatal("开通后应为密文存储")
	}
	// 弄坏密钥文件，再点 begin/regenerate：应 500、无 qr、无 secret 字段。
	if err := os.WriteFile(filepath.Join(s.app.Dir, totpKeyFile), []byte("!!!broken!!!"), 0600); err != nil {
		t.Fatal(err)
	}
	rec := postJSON(t, s, s.handle2FABegin, "/api/settings/2fa/begin", `{}`, c)
	if rec.Code != 500 {
		t.Fatalf("密钥损坏 begin 应 500，得到 %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "qr") || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("失败响应不应含二维码/密钥：%s", rec.Body.String())
	}
	rec = postJSON(t, s, s.handle2FARegenerate, "/api/settings/2fa/regenerate", `{}`, c)
	if rec.Code != 500 {
		t.Fatalf("密钥损坏 regenerate 应 500，得到 %d", rec.Code)
	}
	// 旧绑定密文一字未动，恢复码仍在。
	if got := s.app.Store.GetSetting("totp_secret"); got != storedBefore {
		t.Fatal("begin 失败不应动已开通的旧绑定")
	}
	if s.recoveryLeft() != 10 {
		t.Fatal("恢复码不应被动")
	}
}

// 升级兼容：旧版明文密钥读到自动加密迁移，迁移后同一绑定动态码仍可用；
// 已加密的旧绑定在新版下状态/登录第二步照常。
func Test2FA_UpgradeKeepsOldBinding(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	legacy := randTOTPSecret()
	_ = s.app.Store.SetSetting("totp_secret", legacy) // 旧版明文
	_ = s.app.Store.SetSetting("totp_ips", "")
	// 登录进第二步，用旧绑定算码应通过。
	rec := postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, nil)
	tmp := mustTmp(t, rec)
	code, _ := totpCodeAt(legacy, time.Now())
	rec = postJSON(t, s, s.handleLogin2FA, "/api/login/2fa", `{"tmp":"`+tmp+`","code":"`+code+`"}`, nil)
	if ok, msg := decodeOK(t, rec); !ok {
		t.Fatalf("旧明文绑定升级后应能登录：%s", msg)
	}
	// 已懒迁移为密文，且解出仍是同一密钥（绑定不变）。
	if stored := s.app.Store.GetSetting("totp_secret"); !strings.HasPrefix(stored, "v1:") {
		t.Fatal("旧明文应已迁移为密文")
	}
	if got := s.getTOTPSecretValue("totp_secret"); got != legacy {
		t.Fatal("迁移后密钥必须与旧绑定一致")
	}
	// 再走一遍新 IP 登录，加密后的旧绑定仍可用。防重放下同一步的
	// 码不能连用两次，清记账模拟等到下一步新码。
	forgetTOTPReplay(legacy)
	_ = s.app.Store.SetSetting("totp_ips", "")
	rec = postJSON(t, s, s.handleLogin, "/api/login", `{"username":"u1","password":"oldpass123"}`, nil)
	tmp = mustTmp(t, rec)
	code, _ = totpCodeAt(legacy, time.Now())
	rec = postJSON(t, s, s.handleLogin2FA, "/api/login/2fa", `{"tmp":"`+tmp+`","code":"`+code+`"}`, nil)
	if ok, msg := decodeOK(t, rec); !ok {
		t.Fatalf("迁移后旧绑定应仍能登录：%s", msg)
	}
}
