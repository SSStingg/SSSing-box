package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestACMEKeyCorruptNotOverwritten(t *testing.T) {
	p := filepath.Join(t.TempDir(), "acme-account.key")
	_ = os.WriteFile(p, []byte("garbage"), 0600)
	if _, err := loadOrCreateAccountKey(p); err == nil {
		t.Fatal("损坏密钥应报错")
	}
	b, _ := os.ReadFile(p)
	if string(b) != "garbage" {
		t.Fatal("损坏密钥被覆盖")
	}
}

func TestFindZoneIDPagination(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		var zones []map[string]string
		if page == "1" {
			for i := 0; i < 100; i++ {
				zones = append(zones, map[string]string{"id": fmt.Sprint(i), "name": fmt.Sprintf("z%d.example", i)})
			}
		} else {
			zones = append(zones, map[string]string{"id": "target", "name": "example.com"})
		}
		raw, _ := json.Marshal(zones)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": json.RawMessage(raw)})
	}))
	defer srv.Close()
	c := &cfClient{token: "t", http: srv.Client(), base: srv.URL}
	id, err := c.findZoneID("a.example.com")
	if err != nil || id != "target" {
		t.Fatalf("分页找 zone 失败 id=%s err=%v", id, err)
	}
}

func TestTOTPKeyMissingWithSecretRefused(t *testing.T) {
	s := newAuthTestServer(t, "u1", "oldpass123")
	_ = s.app.Store.SetSetting("totp_secret", "v1:xxxx")
	if _, err := s.totpKey(); err == nil {
		t.Fatal("有密文无密钥应拒绝生成")
	}
	if _, err := os.Stat(filepath.Join(s.app.Dir, totpKeyFile)); !os.IsNotExist(err) {
		t.Fatal("不应生成新密钥文件")
	}
}

func TestDownloadAndExtractStreaming(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("#!/bin/sh\necho hi\n")
	_ = tw.WriteHeader(&tar.Header{Name: "sssingbox", Mode: 0755, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	pkg := buf.Bytes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pkg) }))
	defer srv.Close()
	dir := t.TempDir()
	path, sum, err := downloadToTempFile(srv.URL, dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	want := sha256.Sum256(pkg)
	if sum != hex.EncodeToString(want[:]) {
		t.Fatal("流式 sha256 不符")
	}
	bin, err := extractPanelBinary(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(bin)
	got, _ := os.ReadFile(bin)
	if !bytes.Equal(got, body) {
		t.Fatal("解包内容不符")
	}
	if _, _, err := downloadToTempFile(srv.URL, dir, 10); err == nil {
		t.Fatal("超限应报错")
	}
}

func TestCertNotYetValid(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x.example"},
		NotBefore: time.Now().Add(time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"x.example"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := &panelCertManager{dir: dir}
	certDir := filepath.Join(dir, "x.example")
	_ = os.MkdirAll(certDir, 0755)
	_ = os.WriteFile(filepath.Join(certDir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
	ok, err := m.certNotExpired("x.example")
	if err != nil || ok {
		t.Fatalf("未生效证书应为 false ok=%v err=%v", ok, err)
	}
}

func TestWriteCertCleanupNewDir(t *testing.T) {
	dir := t.TempDir()
	m := &panelCertManager{dir: dir}
	// meta 写失败难以模拟；用只读父目录模拟首写失败后无残留目录
	_ = os.Chmod(dir, 0500)
	defer os.Chmod(dir, 0755)
	err := m.writeCert("a.example", []byte("c"), []byte("k"), panelCertMeta{Name: "a"})
	if err == nil {
		t.Skip("root 运行只读目录仍可写")
	}
	if _, err := os.Stat(filepath.Join(dir, "a.example")); !os.IsNotExist(err) {
		t.Fatal("失败后残留证书目录")
	}
}

func TestCFTokenAtomicNoTmp(t *testing.T) {
	dir := t.TempDir()
	m := &panelCertManager{dir: dir}
	if err := m.saveCFToken("tok123"); err != nil {
		t.Fatal(err)
	}
	if m.loadCFToken() != "tok123" {
		t.Fatal("token 读回不符")
	}
	if _, err := os.Stat(m.cfTokenPath() + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("残留 tmp")
	}
	if !strings.Contains("tok123", m.loadCFToken()) {
		t.Fatal("unreachable")
	}
}
