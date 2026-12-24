package sysinfo

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSubSat(t *testing.T) {
	if subSat(5, 9) != 0 || subSat(9, 5) != 4 {
		t.Fatal("subSat 异常")
	}
}

func TestFetchIPChunked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		_, _ = w.Write([]byte("203.0."))
		fl.Flush()
		_, _ = w.Write([]byte("113.9\n"))
	}))
	defer srv.Close()
	if ip := fetchIP(srv.URL); ip != "203.0.113.9" {
		t.Fatalf("分片 IP 采集失败 %q", ip)
	}
}
