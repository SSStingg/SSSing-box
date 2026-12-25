package cores

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// 缩短退避，免得单测真等 3 秒起步。串行跑（不用 t.Parallel），跑完恢复。
func shortBackoff(t *testing.T) {
	t.Helper()
	oldBase, oldMax := runnerBackoffBase, runnerBackoffMax
	runnerBackoffBase, runnerBackoffMax = 10*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { runnerBackoffBase, runnerBackoffMax = oldBase, oldMax })
}

func writeFakeCore(t *testing.T, mgr *Manager, script string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(mgr.Dir, "cores"), 0755); err != nil {
		t.Fatal(err)
	}
	bin := mgr.BinPath("sing-box")
	if err := os.WriteFile(bin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("等待超时：%s", what)
}

func TestRunnerBackoffSchedule(t *testing.T) {
	oldBase, oldMax := runnerBackoffBase, runnerBackoffMax
	runnerBackoffBase, runnerBackoffMax = 3*time.Second, 30*time.Second
	defer func() { runnerBackoffBase, runnerBackoffMax = oldBase, oldMax }()
	want := []time.Duration{3, 6, 12, 24, 30, 30, 30}
	for i, w := range want {
		if got := runnerBackoff(i + 1); got != w*time.Second {
			t.Fatalf("runnerBackoff(%d) = %s, want %ss", i+1, got, w)
		}
	}
	if got := runnerBackoff(0); got != 3*time.Second {
		t.Fatalf("runnerBackoff(0) = %s, want 3s（下限钳制）", got)
	}
}

// 崩一次后应自动拉起，且退出原因进日志。
func TestRunnerRestartsAfterCrash(t *testing.T) {
	shortBackoff(t)
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	oldOut := log.Writer()
	log.SetOutput(&lockedWriter{mu: &logMu, buf: &logBuf})
	defer log.SetOutput(oldOut)

	dir := t.TempDir()
	mgr := NewManager(dir)
	countFile := filepath.Join(dir, "count")
	// 第一次运行崩掉，第二次起常驻。
	writeFakeCore(t, mgr, "#!/bin/sh\n"+
		"n=$(cat '"+countFile+"' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '"+countFile+"'\n"+
		"if [ \"$n\" -lt 2 ]; then exit 1; fi\n"+
		"exec sleep 30\n")
	sup := NewSupervisor(mgr)
	if err := sup.Start("sing-box", nil); err != nil {
		t.Fatal(err)
	}
	defer sup.Stop("sing-box")
	waitFor(t, "崩溃后自动重启并常驻", func() bool {
		st := sup.Status("sing-box")
		b, _ := os.ReadFile(countFile)
		return st.Running && st.Restarts >= 1 && strings.TrimSpace(string(b)) == "2"
	})
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logs, "进程意外退出") || !strings.Contains(logs, "已重启") {
		t.Fatalf("重启过程应留日志，得到：%q", logs)
	}
}

// 退避期间二进制没了（启动失败）不能就此躺平：二进制回来后
// 循环应继续重试并最终拉起。旧实现只试一次且吞错，永远不重试。
func TestRunnerRestartLoopRetriesStartFailure(t *testing.T) {
	shortBackoff(t)
	dir := t.TempDir()
	mgr := NewManager(dir)
	// 第一次运行把自己删掉再崩：退避重启时 startLocked 必然失败。
	bin := writeFakeCore(t, mgr, "#!/bin/sh\nrm -f \"$0\"\nexit 1\n")
	sup := NewSupervisor(mgr)
	if err := sup.Start("sing-box", nil); err != nil {
		t.Fatal(err)
	}
	defer sup.Stop("sing-box")
	// 等它崩掉且至少一轮重启启动失败（restarts 被循环继续累加）。
	waitFor(t, "重启启动失败后继续计数重试", func() bool {
		return sup.Status("sing-box").Restarts >= 2
	})
	if sup.Status("sing-box").Running {
		t.Fatal("二进制不存在时不应报运行中")
	}
	// 二进制恢复：循环应在退避内把它拉起来，不用人工干预。
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 30\n"), 0755); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "二进制恢复后自动拉起", func() bool {
		return sup.Status("sing-box").Running
	})
}

// 退避等待期间 Stop：之后绝不能再被拉起。
func TestRunnerStopDuringBackoff(t *testing.T) {
	oldBase, oldMax := runnerBackoffBase, runnerBackoffMax
	runnerBackoffBase, runnerBackoffMax = 300*time.Millisecond, 300*time.Millisecond
	defer func() { runnerBackoffBase, runnerBackoffMax = oldBase, oldMax }()

	dir := t.TempDir()
	mgr := NewManager(dir)
	countFile := filepath.Join(dir, "count")
	writeFakeCore(t, mgr, "#!/bin/sh\n"+
		"n=$(cat '"+countFile+"' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '"+countFile+"'\n"+
		"exit 1\n")
	sup := NewSupervisor(mgr)
	if err := sup.Start("sing-box", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "首次崩溃进入退避", func() bool {
		return sup.Status("sing-box").Restarts >= 1
	})
	sup.Stop("sing-box")
	// 等过退避窗口：不应有第二次启动。
	time.Sleep(700 * time.Millisecond)
	b, _ := os.ReadFile(countFile)
	if strings.TrimSpace(string(b)) != "1" {
		t.Fatalf("Stop 后不应再重启，启动次数 = %q", strings.TrimSpace(string(b)))
	}
	if sup.Status("sing-box").Running {
		t.Fatal("Stop 后不应运行")
	}
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
