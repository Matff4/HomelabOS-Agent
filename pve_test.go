package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPVECredentialsAndFiltering(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api2/json/cluster/resources" || r.Header.Get("Authorization") != "PVEAPIToken=test@pve!monitor=secret" {
			t.Error("wrong request")
		}
		w.Write([]byte(`{"data":[{"type":"node","node":"n1","cpu":0.4,"maxcpu":8,"mem":50,"maxmem":100,"tags":"private"},{"type":"storage","node":"n1","storage":"local","disk":24,"maxdisk":100},{"type":"qemu","node":"n1","vmid":101},{"type":"lxc","node":"n1","vmid":102},{"type":"qemu","template":1},{"type":"pool"}]}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	cfg := PVEConfig{URL: server.URL, TokenID: "test@pve!monitor", TokenFile: filepath.Join(dir, "token"), CAFile: filepath.Join(dir, "ca")}
	if err := os.WriteFile(cfg.TokenFile, []byte("secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := newCollector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	snap := c.poll(context.Background())
	if len(snap.Resources) != 4 || snap.Resources[1].Storage != "local" {
		t.Fatal(snap)
	}
	raw, _ := json.Marshal(snap)
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "private") {
		t.Fatal("unexpected data left collector")
	}
	cfg.CAFile = ""
	c, err = newCollector(cfg)
	if err != nil || c.poll(context.Background()).Error == "" {
		t.Fatal("untrusted CA accepted")
	}
	cfg.URL = "http://pve"
	if _, err = newCollector(cfg); err == nil {
		t.Fatal("plaintext accepted")
	}
}

func TestRedirectAndError(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("redirect followed") }))
	defer target.Close()
	for _, code := range []int{302, 403} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", target.URL)
			w.WriteHeader(code)
			w.Write([]byte("private"))
		}))
		client := srv.Client()
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		c := Collector{client: client, endpoint: srv.URL, auth: "test"}
		problem := c.poll(context.Background()).Error
		srv.Close()
		if problem == "" || strings.Contains(problem, "private") {
			t.Fatal(problem)
		}
	}
}
