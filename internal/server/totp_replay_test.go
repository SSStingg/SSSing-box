package server

import (
	"crypto/sha256"
	"encoding/base32"
	"strings"
	"sync"
	"testing"
	"time"
)

// forgetTOTPReplay：清掉某密钥的防重放记账。防重放状态是进程级的
// （生产只有一个面板实例），而单测里多个实例共用固定密钥、或同一
// 实例在同一时间步内连登两次，都会撞上“同码不能用两次”——那些
// 场景在真实使用里等于等到下一步新码，测试里用本函数模拟这一步。
func forgetTOTPReplay(secret string) {
	key, err := decodeTOTPSecretKey(secret)
	if err != nil {
		return
	}
	totpReplayMu.Lock()
	delete(totpReplayLast, sha256.Sum256(key))
	totpReplayMu.Unlock()
}

func codeForCounter(t *testing.T, secret string, counter int64) string {
	t.Helper()
	code, err := totpCodeForCounter(secret, counter)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// 时钟步边界全套：以计数器 C 的起始秒为界，同一个码在窗口内
// （提前一步、当前步、延后一步）只能成功一次。
func TestTOTPReplay_SameCodeAcrossWindow(t *testing.T) {
	secret := randTOTPSecret()
	const C = int64(2000000)
	boundary := time.Unix(C*30, 0) // C 步的第一秒
	codeC := codeForCounter(t, secret, C)
	codeNext := codeForCounter(t, secret, C+1)
	if codeC == codeNext {
		t.Skip("相邻步码碰撞（百万分之一），本用例不成立")
	}
	// 手机时钟偏快：C 步的码在 C-1 步最后一秒提前提交（+1 容忍），过。
	if !verifyTOTP(secret, codeC, boundary.Add(-time.Second)) {
		t.Fatal("下一步的码提前一秒提交应通过（+1 容忍）")
	}
	// 同一个码在 C 步内重放：拒。
	if verifyTOTP(secret, codeC, boundary) {
		t.Fatal("同码在当前步重放应拒绝")
	}
	if verifyTOTP(secret, codeC, boundary.Add(29*time.Second)) {
		t.Fatal("同码在当前步最后一秒重放应拒绝")
	}
	// 到了 C+1 步，codeC 变成 -1 容忍范围内的旧码：仍是重放，拒。
	if verifyTOTP(secret, codeC, boundary.Add(30*time.Second)) {
		t.Fatal("同码延后一步重放应拒绝")
	}
	// 下一步的新码正常过，且同样只能用一次。
	if !verifyTOTP(secret, codeNext, boundary.Add(30*time.Second)) {
		t.Fatal("下一步新码应通过")
	}
	if verifyTOTP(secret, codeNext, boundary.Add(31*time.Second)) {
		t.Fatal("新码第二次用应拒绝")
	}
}

// 单调性：先用了未来步（+1）的码，当前步与过去步的旧码随后一律拒，
// 哪怕那些旧码从未被用过——截获的旧码在正主用过新码后即失效。
func TestTOTPReplay_MonotonicFutureFirst(t *testing.T) {
	secret := randTOTPSecret()
	const C = int64(2000100)
	boundary := time.Unix(C*30, 0)
	codePrev := codeForCounter(t, secret, C-1)
	codeC := codeForCounter(t, secret, C)
	codeNext := codeForCounter(t, secret, C+1)
	codeNext2 := codeForCounter(t, secret, C+2)
	if codePrev == codeNext || codeC == codeNext || codeNext == codeNext2 {
		t.Skip("窗口内码碰撞，本用例不成立")
	}
	if !verifyTOTP(secret, codeNext, boundary) {
		t.Fatal("未来步（+1）的码应通过")
	}
	if verifyTOTP(secret, codeC, boundary.Add(time.Second)) {
		t.Fatal("用过未来步码后，当前步旧码应拒绝")
	}
	if verifyTOTP(secret, codePrev, boundary.Add(time.Second)) {
		t.Fatal("用过未来步码后，过去步旧码应拒绝")
	}
	// 时间走到 C+1 步，C+2 的码（新的 +1）恢复可用。
	if !verifyTOTP(secret, codeNext2, boundary.Add(30*time.Second)) {
		t.Fatal("再下一步的新码应通过")
	}
}

// 窗口边缘：-1 步的码在当前步最后一秒还有效、再过一秒滑出窗口；
// +1 步的码提前超过一步无效。每个子例用独立密钥，互不烧码。
func TestTOTPReplay_WindowEdges(t *testing.T) {
	const C = int64(2000200)
	boundary := time.Unix(C*30, 0)

	s1 := randTOTPSecret()
	if !verifyTOTP(s1, codeForCounter(t, s1, C-1), boundary.Add(29*time.Second)) {
		t.Fatal("-1 步码在当前步最后一秒应通过")
	}
	s2 := randTOTPSecret()
	if verifyTOTP(s2, codeForCounter(t, s2, C-1), boundary.Add(30*time.Second)) {
		t.Fatal("-1 步码滑出窗口后应拒绝")
	}
	s3 := randTOTPSecret()
	if !verifyTOTP(s3, codeForCounter(t, s3, C), boundary.Add(-30*time.Second)) {
		t.Fatal("+1 步码提前一步整应通过")
	}
	s4 := randTOTPSecret()
	if verifyTOTP(s4, codeForCounter(t, s4, C), boundary.Add(-31*time.Second)) {
		t.Fatal("+1 步码提前超过一步应拒绝")
	}
	// 步内最后一秒与下一步第一秒算出的码必须不同步（计数器切换点）。
	s5 := randTOTPSecret()
	lastOfPrev, err := totpCodeAt(s5, boundary.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if lastOfPrev != codeForCounter(t, s5, C-1) {
		t.Fatal("边界前一秒应属于 C-1 步")
	}
	firstOfCur, err := totpCodeAt(s5, boundary)
	if err != nil {
		t.Fatal(err)
	}
	if firstOfCur != codeForCounter(t, s5, C) {
		t.Fatal("边界秒应属于 C 步")
	}
}

// 错码不记账：先输错再输对仍能过（不能把正主锁死），对码随后重放拒。
func TestTOTPReplay_WrongCodeDoesNotBurn(t *testing.T) {
	secret := randTOTPSecret()
	const C = int64(2000300)
	boundary := time.Unix(C*30, 0)
	window := map[string]bool{}
	for _, d := range []int64{-1, 0, 1} {
		window[codeForCounter(t, secret, C+d)] = true
	}
	wrong := "000000"
	for window[wrong] {
		wrong = "111111"
		if window[wrong] {
			wrong = "222222"
		}
	}
	if verifyTOTP(secret, wrong, boundary) {
		t.Fatal("错码应拒绝")
	}
	code := codeForCounter(t, secret, C)
	if !verifyTOTP(secret, code, boundary.Add(time.Second)) {
		t.Fatal("错码之后对码应仍能通过")
	}
	if verifyTOTP(secret, code, boundary.Add(2*time.Second)) {
		t.Fatal("对码重放应拒绝")
	}
}

// 不同密钥互不影响；同一密钥换写法（小写/带填充）仍是同一条记录。
func TestTOTPReplay_SecretIdentity(t *testing.T) {
	const C = int64(2000400)
	boundary := time.Unix(C*30, 0)
	a, b := randTOTPSecret(), randTOTPSecret()
	if !verifyTOTP(a, codeForCounter(t, a, C), boundary) {
		t.Fatal("密钥 A 的码应通过")
	}
	if !verifyTOTP(b, codeForCounter(t, b, C), boundary) {
		t.Fatal("密钥 B 的码不应被 A 的记账影响")
	}

	raw := []byte("123456789") // 9 字节，base32 带一位填充
	noPad := totpB32.EncodeToString(raw)
	padded := base32.StdEncoding.EncodeToString(raw)
	forgetTOTPReplay(noPad)
	code := codeForCounter(t, noPad, C)
	if !verifyTOTP(strings.ToLower(noPad), code, boundary) {
		t.Fatal("小写密钥写法应能验证")
	}
	if verifyTOTP(padded, code, boundary.Add(time.Second)) {
		t.Fatal("换填充写法重放同码应拒绝")
	}
	if verifyTOTP(noPad, code, boundary.Add(2*time.Second)) {
		t.Fatal("换回无填充写法重放同码应拒绝")
	}
}

// 并发提交同一个码：检查与记账同锁，只有一个能过。
func TestTOTPReplay_ConcurrentSameCodeOnlyOne(t *testing.T) {
	secret := randTOTPSecret()
	const C = int64(2000500)
	boundary := time.Unix(C*30, 0)
	code := codeForCounter(t, secret, C)
	const n = 16
	results := make(chan bool, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- verifyTOTP(secret, code, boundary)
		}()
	}
	wg.Wait()
	close(results)
	passed := 0
	for ok := range results {
		if ok {
			passed++
		}
	}
	if passed != 1 {
		t.Fatalf("并发同码应恰好一个通过，得到 %d", passed)
	}
}
