package server

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

)

func staticTestServer(t *testing.T) *Server {
	t.Helper()
	big := strings.Repeat("function x(){return 1;}\n", 200)
	s := newAuthTestServer(t, "u1", "oldpass123")
	s.webFS = http.FS(fstest.MapFS{
		"index.html": {Data: []byte(`<script src="__PANEL_BASE__/app.js?v=__APP_VERSION__"></script>`)},
		"app.js":     {Data: []byte(big)},
		"style.css":  {Data: []byte(strings.Repeat(".a{color:red}\n", 200))},
	})
	return s
}

func TestServeFile_GzipAndImmutableCache(t *testing.T) {
	s := staticTestServer(t)
	req := httptest.NewRequest("GET", "/app.js?v="+s.assetVersion(), nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	rec := httptest.NewRecorder()
	s.serveFile(rec, req, "app.js")
	if rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("应 gzip，得到 %q", rec.Header().Get("Content-Encoding"))
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("带版本应长缓存，得到 %q", cc)
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	if !strings.Contains(string(raw), "function x") {
		t.Fatal("gzip 解压内容不对")
	}
}

func TestServeFile_NoVersionNoLongCacheAndETag304(t *testing.T) {
	s := staticTestServer(t)
	req := httptest.NewRequest("GET", "/app.js", nil)
	rec := httptest.NewRecorder()
	s.serveFile(rec, req, "app.js")
	if cc := rec.Header().Get("Cache-Control"); strings.Contains(cc, "immutable") {
		t.Fatalf("无版本不应长缓存，得到 %q", cc)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("应有 ETag")
	}
	req2 := httptest.NewRequest("GET", "/app.js", nil)
	req2.Header.Set("If-None-Match", etag)
	rec2 := httptest.NewRecorder()
	s.serveFile(rec2, req2, "app.js")
	if rec2.Code != http.StatusNotModified {
		t.Fatalf("ETag 命中应 304，得到 %d", rec2.Code)
	}
	// 旧版本参数也不能长缓存
	req3 := httptest.NewRequest("GET", "/app.js?v=0.0.1-old", nil)
	rec3 := httptest.NewRecorder()
	s.serveFile(rec3, req3, "app.js")
	if cc := rec3.Header().Get("Cache-Control"); strings.Contains(cc, "immutable") {
		t.Fatalf("旧版本不应长缓存，得到 %q", cc)
	}
}

func TestServeFile_IndexNoCache(t *testing.T) {
	s := staticTestServer(t)
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	s.serveFile(rec, req, "index.html")
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("index 应 no-store，得到 %q", cc)
	}
	if strings.Contains(rec.Body.String(), "__APP_VERSION__") {
		t.Fatal("版本号占位符未替换")
	}
}

func TestSetupStatus_CarriesAuthed(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	// 未登录
	req := httptest.NewRequest("GET", "/api/setup-status", nil)
	rec := httptest.NewRecorder()
	s.handleSetupStatus(rec, req)
	var out struct {
		Data struct {
			Authed   bool   `json:"authed"`
			Username string `json:"username"`
		} `json:"data"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Data.Authed {
		t.Fatal("未登录 authed 应为 false")
	}
	// 已登录
	s.sessions["tok1"] = session{username: "u1", exp: time.Now().Add(time.Hour), created: time.Now()}
	req2 := httptest.NewRequest("GET", "/api/setup-status", nil)
	req2.AddCookie(&http.Cookie{Name: "sssingbox_session", Value: "tok1"})
	rec2 := httptest.NewRecorder()
	s.handleSetupStatus(rec2, req2)
	out.Data.Authed = false
	out.Data.Username = ""
	if err := json.NewDecoder(rec2.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.Data.Authed || out.Data.Username != "u1" {
		t.Fatalf("已登录应 authed=true username=u1，得到 %+v", out.Data)
	}
}
