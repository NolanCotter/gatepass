// Package access implements GatePass's authorization endpoint; Caddy forwards every protected request here.
package access

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"github.com/NolanCotter/gatepass/internal/auth"
	"github.com/NolanCotter/gatepass/internal/config"
	"github.com/NolanCotter/gatepass/internal/networking"
	"github.com/NolanCotter/gatepass/internal/state"
	"html/template"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type Server struct {
	store    *state.Store
	config   config.Config
	mu       sync.Mutex
	attempts map[string]attempt
}
type attempt struct {
	count int
	until time.Time
}

func New(store *state.Store, c config.Config) *Server {
	return &Server{store: store, config: c, attempts: map[string]attempt{}}
}
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/_gatepass/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	m.HandleFunc("/_gatepass/auth", s.authorize)
	m.HandleFunc("/_gatepass/access/", s.access)
	m.HandleFunc("/_gatepass/logout/", s.logout)
	return securityHeaders(m)
}
func (s *Server) share(r *http.Request) (state.Share, error) {
	id := strings.TrimPrefix(r.URL.Path, "/_gatepass/access/")
	if strings.HasPrefix(r.URL.Path, "/_gatepass/logout/") {
		id = strings.TrimPrefix(r.URL.Path, "/_gatepass/logout/")
	}
	return s.store.Share(r.Context(), id)
}
func (s *Server) client(r *http.Request) (netip.Addr, error) {
	var p []netip.Prefix
	for _, v := range s.config.Security.TrustedProxies {
		x, e := netip.ParsePrefix(v)
		if e == nil {
			p = append(p, x)
		}
	}
	return networking.ClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), p)
}
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	host := strings.Split(r.Host, ":")[0]
	sh, e := s.store.ShareByHostname(r.Context(), host)
	if e != nil || sh.Status != "active" || !sh.ExpiresAt.After(time.Now()) {
		http.Error(w, "access denied", http.StatusUnauthorized)
		return
	}
	ip, e := s.client(r)
	if e != nil || !allowed(ip, sh.AllowedCIDRs) {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	c, e := r.Cookie(cookieName(sh.ID))
	if e != nil {
		http.Redirect(w, r, "/_gatepass/access/"+sh.ID, http.StatusFound)
		return
	}
	session, e := s.store.SessionByToken(r.Context(), digest(c.Value))
	if e != nil || session.Revoked || !session.ExpiresAt.After(time.Now()) || session.ShareID != sh.ID {
		http.Redirect(w, r, "/_gatepass/access/"+sh.ID, http.StatusFound)
		return
	}
	now := time.Now()
	if idle := duration(s.config.Security.DefaultIdleTimeout); idle > 0 && now.Sub(session.LastActive) > idle {
		_ = s.store.RevokeSession(r.Context(), session.ID)
		http.Redirect(w, r, "/_gatepass/access/"+sh.ID, http.StatusFound)
		return
	}
	_ = s.store.TouchSession(r.Context(), session.ID, now)
	w.Header().Set("X-GatePass-User", "share-"+sh.ID)
	w.Header().Set("X-GatePass-Session", session.ID)
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) access(w http.ResponseWriter, r *http.Request) {
	sh, e := s.share(r)
	if e != nil || sh.Status != "active" || !sh.ExpiresAt.After(time.Now()) {
		http.NotFound(w, r)
		return
	}
	ip, e := s.client(r)
	if e != nil || !allowed(ip, sh.AllowedCIDRs) {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet {
		s.page(w, r, sh.ID, "")
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	csrf, _ := r.Cookie(csrfName(sh.ID))
	if csrf == nil || subtle.ConstantTimeCompare([]byte(csrf.Value), []byte(r.FormValue("csrf"))) != 1 {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	key := sh.ID + ":" + ip.String()
	if s.locked(key) || s.locked(sh.ID) {
		s.fail(r.Context(), sh, ip, "rate_limited")
		s.page(w, r, sh.ID, "Try again later.")
		return
	}
	if !auth.VerifyCode(sh.CredentialHash, r.FormValue("code")) {
		s.recordFailure(key)
		s.recordFailure(sh.ID)
		s.fail(r.Context(), sh, ip, "invalid_code")
		s.page(w, r, sh.ID, "Access code was not accepted.")
		return
	}
	if s.useLimit(r.Context(), sh) {
		s.fail(r.Context(), sh, ip, "maximum_uses")
		s.page(w, r, sh.ID, "This share has reached its use limit.")
		return
	}
	if s.deviceLimit(r.Context(), sh) {
		s.fail(r.Context(), sh, ip, "device_limit")
		s.page(w, r, sh.ID, "This share has reached its device limit.")
		return
	}
	token, e := auth.NewToken(32)
	if e != nil {
		http.Error(w, "temporary failure", 500)
		return
	}
	now := time.Now()
	exp := now.Add(duration(s.config.Security.DefaultSessionDuration))
	if exp.After(sh.ExpiresAt) {
		exp = sh.ExpiresAt
	}
	id, e := auth.NewToken(12)
	if e != nil {
		http.Error(w, "temporary failure", 500)
		return
	}
	if e = s.store.AddSession(r.Context(), state.Session{ID: id, ShareID: sh.ID, TokenHash: digest(token), Device: device(r.UserAgent()), IP: ip.String(), CreatedAt: now, LastActive: now, ExpiresAt: exp}); e != nil {
		http.Error(w, "temporary failure", 500)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(sh.ID), Value: token, Path: "/", HttpOnly: true, Secure: sh.RequireHTTPS, SameSite: http.SameSiteLaxMode, Expires: exp})
	_ = s.store.Audit(r.Context(), state.AuditEvent{Type: "authentication_success", ShareID: sh.ID, SourceIP: ip.String(), SessionID: id, Result: "success", Actor: "visitor", Metadata: "{}"})
	http.Redirect(w, r, "/", http.StatusFound)
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	sh, e := s.share(r)
	if e == nil {
		if c, e := r.Cookie(cookieName(sh.ID)); e == nil {
			if v, e := s.store.SessionByToken(r.Context(), digest(c.Value)); e == nil {
				_ = s.store.RevokeSession(r.Context(), v.ID)
			}
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName(sh.ID), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: sh.RequireHTTPS})
	}
	http.Redirect(w, r, "/", http.StatusFound)
}
func (s *Server) page(w http.ResponseWriter, r *http.Request, id, msg string) {
	token, e := auth.NewToken(24)
	if e != nil {
		http.Error(w, "temporary failure", 500)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: csrfName(id), Value: token, Path: "/_gatepass/access/" + id, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = template.Must(template.New("page").Parse(`<!doctype html><title>GatePass</title><main><h1>Protected by GatePass</h1><p>Enter the access code you received.</p>{{if .Message}}<p role="alert">{{.Message}}</p>{{end}}<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Access code <input name="code" autocomplete="one-time-code" required autofocus></label><button>Continue</button></form></main>`)).Execute(w, map[string]string{"ID": id, "Message": msg, "CSRF": token})
}
func (s *Server) deviceLimit(ctx context.Context, sh state.Share) bool {
	sessions, e := s.store.Sessions(ctx, sh.ID)
	if e != nil {
		return true
	}
	n := 0
	now := time.Now()
	for _, v := range sessions {
		if !v.Revoked && v.ExpiresAt.After(now) {
			n++
		}
	}
	return n >= sh.MaximumDevices
}
func (s *Server) useLimit(ctx context.Context, sh state.Share) bool {
	if sh.MaximumUses == nil {
		return false
	}
	sessions, e := s.store.Sessions(ctx, sh.ID)
	return e != nil || len(sessions) >= *sh.MaximumUses
}
func (s *Server) locked(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.attempts[key]
	return v.until.After(time.Now())
}
func (s *Server) recordFailure(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.attempts[key]
	v.count++
	if v.count >= s.config.Security.AccessCodeAttemptLimit {
		v.until = time.Now().Add(duration(s.config.Security.LockoutDuration))
		v.count = 0
	}
	s.attempts[key] = v
}
func (s *Server) fail(ctx context.Context, sh state.Share, ip netip.Addr, reason string) {
	_ = s.store.Audit(ctx, state.AuditEvent{Type: "authentication_failed", ShareID: sh.ID, SourceIP: ip.String(), Result: "denied", Reason: reason, Actor: "visitor", Metadata: "{}"})
}
func duration(v string) time.Duration { d, _ := time.ParseDuration(v); return d }
func digest(v string) string          { x := sha256.Sum256([]byte(v)); return hex.EncodeToString(x[:]) }
func cookieName(id string) string     { return "gatepass_" + id }
func csrfName(id string) string       { return "gatepass_csrf_" + id }
func device(ua string) string {
	if ua == "" {
		return "Unknown browser"
	}
	if len(ua) > 120 {
		return ua[:120]
	}
	return ua
}
func allowed(ip netip.Addr, cidrs []string) bool {
	var p []netip.Prefix
	for _, v := range cidrs {
		x, e := netip.ParsePrefix(v)
		if e == nil {
			p = append(p, x)
		}
	}
	return networking.Allowed(ip, p, nil)
}
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}
