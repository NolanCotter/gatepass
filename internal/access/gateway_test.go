package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/gatepass/internal/auth"
	"github.com/NolanCotter/gatepass/internal/config"
	"github.com/NolanCotter/gatepass/internal/state"
)

type fixture struct {
	server *Server
	store  *state.Store
	share  state.Share
	code   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := config.Default()
	cfg.Security.DefaultSessionDuration = "1h"
	cfg.Security.DefaultIdleTimeout = "30m"
	cfg.Security.AccessCodeAttemptLimit = 3
	cfg.Security.LockoutDuration = "1m"
	code, err := auth.NewCode()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashCode(code)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = store.AddService(ctx, state.Service{ID: "svc", Name: "App", URL: "http://10.0.0.2:3000", Source: "manual", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	share := state.Share{ID: "share1", ServiceID: "svc", Hostname: "app.example.com", Status: "active", CredentialHash: hash, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), MaximumDevices: 2, RequireHTTPS: false}
	if err = store.CreateShare(ctx, share, "route"); err != nil {
		t.Fatal(err)
	}
	return &fixture{server: New(store, cfg), store: store, share: share, code: code}
}

func do(handler http.Handler, method, target, host string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, body)
	req.Host = host
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func csrf(t *testing.T, rec *httptest.ResponseRecorder, id string) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == csrfName(id) {
			return cookie
		}
	}
	t.Fatal("csrf cookie missing")
	return nil
}

func TestHealth(t *testing.T) {
	f := newFixture(t)
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/health", f.share.Hostname, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestAuthorizeRedirectsWithoutSession(t *testing.T) {
	f := newFixture(t)
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/auth", f.share.Hostname, nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/_gatepass/access/"+f.share.ID {
		t.Fatalf("unexpected response: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestAuthorizeRejectsUnknownAndExpiredShares(t *testing.T) {
	f := newFixture(t)
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/auth", "unknown.example", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown share status = %d", rec.Code)
	}
	if err := f.store.SetShareStatus(context.Background(), f.share.ID, "revoked"); err != nil {
		t.Fatal(err)
	}
	rec = do(f.server.Handler(), http.MethodGet, "/_gatepass/auth", f.share.Hostname, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked share status = %d", rec.Code)
	}
}

func TestAuthorizeAcceptsSessionAndTouchesIt(t *testing.T) {
	f := newFixture(t)
	token, _ := auth.NewToken(32)
	now := time.Now()
	if err := f.store.AddSession(context.Background(), state.Session{ID: "session1", ShareID: f.share.ID, TokenHash: digest(token), Device: "test", IP: "192.0.2.1", CreatedAt: now, LastActive: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/auth", f.share.Hostname, nil, &http.Cookie{Name: cookieName(f.share.ID), Value: token})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-GatePass-User") != "share-"+f.share.ID || rec.Header().Get("X-GatePass-Session") != "session1" {
		t.Fatalf("headers = %#v", rec.Header())
	}
}

func TestAuthorizeEnforcesIdleTimeout(t *testing.T) {
	f := newFixture(t)
	token, _ := auth.NewToken(32)
	now := time.Now()
	if err := f.store.AddSession(context.Background(), state.Session{ID: "session1", ShareID: f.share.ID, TokenHash: digest(token), Device: "test", IP: "192.0.2.1", CreatedAt: now.Add(-2 * time.Hour), LastActive: now.Add(-2 * time.Hour), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/auth", f.share.Hostname, nil, &http.Cookie{Name: cookieName(f.share.ID), Value: token})
	if rec.Code != http.StatusFound {
		t.Fatalf("idle session should be redirected, got %d", rec.Code)
	}
	sessions, err := f.store.Sessions(context.Background(), f.share.ID)
	if err != nil || len(sessions) != 1 || !sessions[0].Revoked {
		t.Fatalf("idle session was not revoked: %#v %v", sessions, err)
	}
}

func TestAuthorizeEnforcesCIDR(t *testing.T) {
	f := newFixture(t)
	// Create a second share whose allow list excludes the test client.
	code, _ := auth.NewCode()
	hash, _ := auth.HashCode(code)
	share := f.share
	share.ID = "share2"
	share.Hostname = "restricted.example.com"
	share.CredentialHash = hash
	share.AllowedCIDRs = []string{"10.0.0.0/8"}
	if err := f.store.CreateShare(context.Background(), share, "route2"); err != nil {
		t.Fatal(err)
	}
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/auth", share.Hostname, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestAccessPageAndCodeRedemption(t *testing.T) {
	f := newFixture(t)
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/access/"+f.share.ID, f.share.Hostname, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Protected by GatePass") {
		t.Fatalf("page status = %d body=%s", rec.Code, rec.Body.String())
	}
	csrfCookie := csrf(t, rec, f.share.ID)

	rec = do(f.server.Handler(), http.MethodPost, "/_gatepass/access/"+f.share.ID, f.share.Hostname, url.Values{"csrf": {"wrong"}, "code": {f.code}}, csrfCookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad csrf status = %d", rec.Code)
	}

	rec = do(f.server.Handler(), http.MethodGet, "/_gatepass/access/"+f.share.ID, f.share.Hostname, nil)
	csrfCookie = csrf(t, rec, f.share.ID)
	rec = do(f.server.Handler(), http.MethodPost, "/_gatepass/access/"+f.share.ID, f.share.Hostname, url.Values{"csrf": {csrfCookie.Value}, "code": {f.code}}, csrfCookie)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("redeem status = %d location=%s body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	found := false
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == cookieName(f.share.ID) && cookie.Value != "" && cookie.HttpOnly {
			found = true
		}
	}
	if !found {
		t.Fatal("session cookie missing")
	}
	sessions, err := f.store.Sessions(context.Background(), f.share.ID)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions = %#v %v", sessions, err)
	}
}

func TestAccessRejectsWrongCodeAndLocksOut(t *testing.T) {
	f := newFixture(t)
	f.server.config.Security.AccessCodeAttemptLimit = 1
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/access/"+f.share.ID, f.share.Hostname, nil)
	csrfCookie := csrf(t, rec, f.share.ID)
	rec = do(f.server.Handler(), http.MethodPost, "/_gatepass/access/"+f.share.ID, f.share.Hostname, url.Values{"csrf": {csrfCookie.Value}, "code": {"WRONG-CODE"}}, csrfCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "not accepted") {
		t.Fatalf("wrong code status = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(f.server.Handler(), http.MethodGet, "/_gatepass/access/"+f.share.ID, f.share.Hostname, nil)
	csrfCookie = csrf(t, rec, f.share.ID)
	rec = do(f.server.Handler(), http.MethodPost, "/_gatepass/access/"+f.share.ID, f.share.Hostname, url.Values{"csrf": {csrfCookie.Value}, "code": {f.code}}, csrfCookie)
	if !strings.Contains(rec.Body.String(), "Try again later") {
		t.Fatalf("lockout body=%s", rec.Body.String())
	}
}

func TestAccessEnforcesUseAndDeviceLimits(t *testing.T) {
	t.Run("uses", func(t *testing.T) {
		f := newFixture(t)
		one := 1
		f.share.MaximumUses = &one
		// MaximumUses is read from the persisted row, so create a dedicated share.
		f.share.ID = "limited"
		f.share.Hostname = "limited.example.com"
		if err := f.store.CreateShare(context.Background(), f.share, "route-limited"); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if err := f.store.AddSession(context.Background(), state.Session{ID: "s1", ShareID: f.share.ID, TokenHash: "h1", Device: "test", IP: "192.0.2.1", CreatedAt: now, LastActive: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/access/"+f.share.ID, f.share.Hostname, nil)
		csrfCookie := csrf(t, rec, f.share.ID)
		rec = do(f.server.Handler(), http.MethodPost, "/_gatepass/access/"+f.share.ID, f.share.Hostname, url.Values{"csrf": {csrfCookie.Value}, "code": {f.code}}, csrfCookie)
		if !strings.Contains(rec.Body.String(), "use limit") {
			t.Fatalf("use limit body=%s", rec.Body.String())
		}
	})
	t.Run("devices", func(t *testing.T) {
		f := newFixture(t)
		now := time.Now()
		for i, id := range []string{"s1", "s2"} {
			if err := f.store.AddSession(context.Background(), state.Session{ID: id, ShareID: f.share.ID, TokenHash: "h" + id, Device: "test", IP: "192.0.2.1", CreatedAt: now, LastActive: now.Add(time.Duration(i) * time.Second), ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/access/"+f.share.ID, f.share.Hostname, nil)
		csrfCookie := csrf(t, rec, f.share.ID)
		rec = do(f.server.Handler(), http.MethodPost, "/_gatepass/access/"+f.share.ID, f.share.Hostname, url.Values{"csrf": {csrfCookie.Value}, "code": {f.code}}, csrfCookie)
		if !strings.Contains(rec.Body.String(), "device limit") {
			t.Fatalf("device limit body=%s", rec.Body.String())
		}
	})
}

func TestLogoutRevokesSession(t *testing.T) {
	f := newFixture(t)
	token, _ := auth.NewToken(32)
	now := time.Now()
	if err := f.store.AddSession(context.Background(), state.Session{ID: "session1", ShareID: f.share.ID, TokenHash: digest(token), Device: "test", IP: "192.0.2.1", CreatedAt: now, LastActive: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/logout/"+f.share.ID, f.share.Hostname, nil, &http.Cookie{Name: cookieName(f.share.ID), Value: token})
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	sessions, err := f.store.Sessions(context.Background(), f.share.ID)
	if err != nil || len(sessions) != 1 || !sessions[0].Revoked {
		t.Fatalf("session not revoked: %#v %v", sessions, err)
	}
}

func TestUnknownAccessAndMethods(t *testing.T) {
	f := newFixture(t)
	rec := do(f.server.Handler(), http.MethodGet, "/_gatepass/access/missing", f.share.Hostname, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown access status = %d", rec.Code)
	}
	rec = do(f.server.Handler(), http.MethodPut, "/_gatepass/access/"+f.share.ID, f.share.Hostname, nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("method status = %d", rec.Code)
	}
}
