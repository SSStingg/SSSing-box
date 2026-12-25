package sysinfo

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// fetchIP 只认严格点分四段 IPv4：前导零、加号、缺段多段、IPv6、
// 错误页正文一律拒，绝不把上游原文透传成面板公网 IP。
func TestFetchIPStrictIPv4(t *testing.T) {
	cases := []struct {
		body   string
		status int
		want   string
	}{
		{"203.0.113.9\n", 200, "203.0.113.9"},
		{"  203.0.113.9  ", 200, "203.0.113.9"},
		{"0.0.0.0", 200, "0.0.0.0"},
		{"255.255.255.255", 200, "255.255.255.255"},
		{"01.2.3.4", 200, ""},       // 前导零：旧手写校验会放行
		{"+1.2.3.4", 200, ""},       // strconv.Atoi 认加号，旧校验放行
		{"1.2.3.04", 200, ""},       // 末段前导零
		{"256.1.1.1", 200, ""},      // 超范围
		{"1.2.3", 200, ""},          // 缺段
		{"1.2.3.4.5", 200, ""},      // 多段
		{"1.2.3.4 extra", 200, ""},  // 带尾巴
		{"2001:db8::1", 200, ""},    // IPv6 不是 IPv4
		{"::ffff:1.2.3.4", 200, ""}, // IPv4-mapped IPv6 不是点分四段
		{"<html>error</html>", 200, ""},
		{"", 200, ""},
		{"203.0.113.9", 500, ""}, // 非 200：正文像 IP 也不认
		{"203.0.113.9", 404, ""},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		got := fetchIP(srv.URL)
		srv.Close()
		if got != tc.want {
			t.Errorf("fetchIP(body=%q status=%d) = %q, want %q", tc.body, tc.status, got, tc.want)
		}
	}
}

// fetchIP6 同理：非 200 拒，IPv4 不冒充 IPv6。
func TestFetchIP6StatusAndFamily(t *testing.T) {
	cases := []struct {
		body   string
		status int
		want   string
	}{
		{"2001:db8::1\n", 200, "2001:db8::1"},
		{"203.0.113.9", 200, ""},
		{"2001:db8::1", 503, ""},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		got := fetchIP6(srv.URL)
		srv.Close()
		if got != tc.want {
			t.Errorf("fetchIP6(body=%q status=%d) = %q, want %q", tc.body, tc.status, got, tc.want)
		}
	}
}
