package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"sssingbox/internal/i18n"
)

// i18nMiddleware：按前端语言（X-Panel-Lang，其次 Accept-Language）
// 翻译 API JSON 里的用户可见消息字段（error/message/msg/note/detail/last_err/reason）。
// 只动这些字段，用户数据（节点名等）原样不动；非 JSON/非 API 响应直通。
func i18nMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.FromRequest(r)
		if lang == "zh-CN" || !strings.Contains(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		rec := &captureWriter{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		body := rec.body.Bytes()
		if strings.Contains(rec.header.Get("Content-Type"), "application/json") && len(body) > 0 {
			var v interface{}
			if err := json.Unmarshal(body, &v); err == nil {
				translateJSONValue(lang, v)
				if out, err := json.Marshal(v); err == nil {
					body = append(out, '\n')
					rec.header.Del("Content-Length")
				}
			}
		}
		for k, vs := range rec.header {
			w.Header()[k] = vs
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(body)
	})
}

type captureWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
	wrote  bool
}

func (c *captureWriter) Header() http.Header { return c.header }
func (c *captureWriter) WriteHeader(status int) {
	if !c.wrote {
		c.status = status
		c.wrote = true
	}
}
func (c *captureWriter) Write(b []byte) (int, error) {
	if !c.wrote {
		c.WriteHeader(http.StatusOK)
	}
	return c.body.Write(b)
}

// Flush 透传不了捕获的响应；API 都是普通 JSON，不需要流式。
func (c *captureWriter) Flush() {}

var translatableKeys = map[string]bool{
	"error": true, "message": true, "msg": true,
	"note": true, "detail": true, "last_err": true, "reason": true,
}

func translateJSONValue(lang string, v interface{}) {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, val := range t {
			if s, ok := val.(string); ok && translatableKeys[k] {
				t[k] = i18n.Translate(lang, s)
			} else {
				translateJSONValue(lang, val)
			}
		}
	case []interface{}:
		for _, item := range t {
			translateJSONValue(lang, item)
		}
	}
}
