package caddy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/gatepass/internal/config"
	"github.com/NolanCotter/gatepass/internal/state"
)

func TestManagedCaddyfileLifecycle(t *testing.T) {
	dir := t.TempDir()
	managedDir := filepath.Join(dir, "snippets")
	caddyfile := filepath.Join(dir, "Caddyfile")
	cfg := config.Default().Proxy
	cfg.Mode = "managed"
	cfg.Caddyfile = caddyfile
	cfg.ManagedDirectory = managedDir
	cfg.AdminAPI = "http://127.0.0.1:2019"
	p := New(cfg)

	if err := p.EnsureManagedCaddyfile(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(caddyfile)
	if err != nil {
		t.Fatal(err)
	}
	s := string(content)
	for _, want := range []string{"admin 127.0.0.1:2019", "import " + filepath.Join(managedDir, "*.caddy")} {
		if !strings.Contains(s, want) {
			t.Fatalf("managed Caddyfile missing %q:\n%s", want, s)
		}
	}
	// Idempotent when content already matches.
	if err := p.EnsureManagedCaddyfile(); err != nil {
		t.Fatalf("second ensure: %v", err)
	}
	// Foreign pre-existing file is refused, never overwritten.
	foreign := filepath.Join(dir, "ForeignCaddyfile")
	if err := os.WriteFile(foreign, []byte("operator owned\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg.Caddyfile = foreign
	p2 := New(cfg)
	if err := p2.EnsureManagedCaddyfile(); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected refusal, got %v", err)
	}
	after, _ := os.ReadFile(foreign)
	if string(after) != "operator owned\n" {
		t.Fatalf("foreign Caddyfile was modified: %q", after)
	}
}

func TestManagedCaddyfileAdminOffWhenDisabled(t *testing.T) {
	cfg := config.Default().Proxy
	cfg.Mode = "managed"
	cfg.AdminAPI = ""
	p := New(cfg)
	if got := p.ManagedCaddyfile(); !strings.Contains(got, "admin off") {
		t.Fatalf("expected admin off, got:\n%s", got)
	}
	// Existing mode: EnsureManagedCaddyfile is a no-op.
	cfg.Mode = "existing"
	cfg.Caddyfile = filepath.Join(t.TempDir(), "Caddyfile")
	if err := New(cfg).EnsureManagedCaddyfile(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.Caddyfile); !os.IsNotExist(err) {
		t.Fatal("existing mode must not write a Caddyfile")
	}
}

func TestVerifyRouteHTTPRequiresAuthRefusal(t *testing.T) {
	cases := []struct {
		name   string
		status int
		ok     bool
	}{
		{"unauthorized passes", http.StatusUnauthorized, true},
		{"forbidden passes", http.StatusForbidden, true},
		{"unauthenticated 200 fails", http.StatusOK, false},
		{"missing route 404 fails", http.StatusNotFound, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			p := New(config.Default().Proxy)
			p.HTTP = srv.Client()
			err := p.verifyURL(context.Background(), srv.URL)
			if tc.ok && err != nil {
				t.Fatalf("expected pass, got %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("expected failure for status %d", tc.status)
			}
		})
	}
	// The daemon's unauthenticated response is a redirect to the
	// access page; that is a gated route, not an open one. Other
	// redirects are not accepted.
	redirectCases := []struct {
		name     string
		location string
		ok       bool
	}{
		{"gatepass access redirect passes", "/_gatepass/access/share-1", true},
		{"foreign redirect fails", "https://example.com/", false},
	}
	for _, tc := range redirectCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", tc.location)
				w.WriteHeader(http.StatusFound)
			}))
			defer srv.Close()
			p := New(config.Default().Proxy)
			p.HTTP = srv.Client()
			err := p.verifyURL(context.Background(), srv.URL)
			if tc.ok && err != nil {
				t.Fatalf("expected pass, got %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("expected failure for redirect to %s", tc.location)
			}
		})
	}
	// Transport error (nothing listening) must fail, never pass.
	p := New(config.Default().Proxy)
	p.HTTP = &http.Client{Timeout: time.Second}
	if err := p.verifyURL(context.Background(), "https://127.0.0.1:1/"); err == nil {
		t.Fatal("expected failure for unreachable route")
	}
}

func TestRouteStripsSpoofedHeaders(t *testing.T) {
	p := New(config.Default().Proxy)
	r := p.render(state.Share{ID: "x", Hostname: "map.example.com", RequireHTTPS: true}, state.Service{URL: "http://bluemap:8100"})
	for _, s := range []string{"forward_auth", "-X-GatePass-User", "reverse_proxy http://bluemap:8100"} {
		if !strings.Contains(r, s) {
			t.Fatalf("missing %s", s)
		}
	}
}

func TestAPIConfigAndLoad(t *testing.T) {
	var loaded string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config/":
			_, _ = w.Write([]byte(`{"apps":{"http":{}}}`))
		case "/load":
			body, _ := io.ReadAll(r.Body)
			loaded = string(body)
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("content type = %q", r.Header.Get("Content-Type"))
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	api := NewAPI(server.URL)
	cfg, err := api.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg), "apps") {
		t.Fatalf("config = %s", cfg)
	}
	if err := api.Load(context.Background(), []byte(`{"admin":{"listen":"localhost:2019"}}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(loaded, "localhost:2019") {
		t.Fatalf("loaded = %q", loaded)
	}
}

func TestAPIErrors(t *testing.T) {
	if NewAPI("") != nil {
		t.Fatal("empty admin API should be disabled")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	if err := NewAPI(server.URL).Ping(context.Background()); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected status error, got %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	t.Cleanup(bad.Close)
	if _, err := NewAPI(bad.URL).Config(context.Background()); err == nil {
		t.Fatal("expected invalid JSON error")
	}
	if err := NewAPI(server.URL).Load(context.Background(), []byte("{")); err == nil {
		t.Fatal("expected invalid JSON load error")
	}
}

func TestApplyCreateWritesValidatesAndReloads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a shell script as a fake caddy binary")
	}
	dir := t.TempDir()
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("import "+filepath.Join(dir, "snippets", "*.caddy")), 0600); err != nil {
		t.Fatal(err)
	}
	script := fakeCaddy(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	p := New(config.Proxy{Caddyfile: caddyfile, ManagedDirectory: filepath.Join(dir, "snippets"), AuthorizationUpstream: "http://127.0.0.1:8787", AdminAPI: server.URL})
	p.Binary = script
	sh := state.Share{ID: "share1", Hostname: "app.example.com"}
	svc := state.Service{ID: "svc", URL: "http://10.0.0.2:3000"}
	if _, err := p.ApplyCreate(context.Background(), sh, svc); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p.Path(sh))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "app.example.com") {
		t.Fatalf("unexpected snippet: %s", data)
	}
	if err := p.Verify(context.Background(), sh); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyRemove(context.Background(), sh); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.Path(sh)); !os.IsNotExist(err) {
		t.Fatalf("snippet should be removed: %v", err)
	}
}

func TestReloadFallsBackToBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a shell script as a fake caddy binary")
	}
	dir := t.TempDir()
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	p := New(config.Proxy{Caddyfile: caddyfile, AdminAPI: ""})
	p.Binary = fakeCaddy(t)
	if err := p.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestReloadReportsAdminAPIErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a shell script as a fake caddy binary")
	}
	dir := t.TempDir()
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "reload failed", http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)
	p := New(config.Proxy{Caddyfile: caddyfile, AdminAPI: server.URL})
	p.Binary = fakeCaddy(t)
	if err := p.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "reload failed") {
		t.Fatalf("expected admin API error, got %v", err)
	}
}

func fakeCaddy(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "caddy")
	script := `#!/bin/sh
case "$1" in
  adapt) printf '%s' '{"apps":{"http":{}}}'; exit 0 ;;
  validate|reload) exit 0 ;;
esac
exit 2
`
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}
