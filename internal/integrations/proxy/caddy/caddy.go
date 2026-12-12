// Package caddy manages only GatePass-owned Caddy snippets. It never replaces a user's Caddyfile.
package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/NolanCotter/gatepass/internal/config"
	"github.com/NolanCotter/gatepass/internal/proxy"
	"github.com/NolanCotter/gatepass/internal/state"
)

type Provider struct {
	Config config.Proxy
	Binary string
	API    *API
	// HTTP performs route verification requests. Nil uses a default
	// client with a 10s timeout.
	HTTP *http.Client
}

func New(c config.Proxy) *Provider {
	return &Provider{Config: c, Binary: "caddy", API: NewAPI(c.AdminAPI), HTTP: &http.Client{Timeout: 10 * time.Second}}
}
func (p *Provider) ID() string { return "caddy" }
func (p *Provider) PlanCreate(_ context.Context, sh state.Share, svc state.Service) ([]proxy.Change, error) {
	if sh.Hostname == "" || svc.URL == "" {
		return nil, fmt.Errorf("hostname and upstream are required")
	}
	return []proxy.Change{{Description: "write managed Caddy snippet for " + sh.Hostname}, {Description: "validate and gracefully reload Caddy"}}, nil
}

// Path returns the managed snippet path for a share.
func (p *Provider) Path(sh state.Share) string {
	return filepath.Join(p.Config.ManagedDirectory, "share_"+sh.ID+".caddy")
}

// Snippet returns the desired managed snippet content for a share.
func (p *Provider) Snippet(sh state.Share, svc state.Service) string {
	return p.render(sh, svc)
}

// Write atomically writes a share's snippet without validating or reloading Caddy.
func (p *Provider) Write(sh state.Share, svc state.Service) error {
	if err := os.MkdirAll(p.Config.ManagedDirectory, 0750); err != nil {
		return err
	}
	return atomic(p.Path(sh), []byte(p.render(sh, svc)), 0640)
}

// Validate checks the configured Caddyfile with the Caddy binary.
func (p *Provider) Validate(ctx context.Context) error {
	return p.validate(ctx)
}

// Reload applies the adapted Caddyfile through the admin JSON API when configured,
// otherwise it invokes the Caddy binary's reload command.
func (p *Provider) Reload(ctx context.Context) error {
	if p.API != nil {
		adapted, err := p.adapt(ctx)
		if err != nil {
			return fmt.Errorf("Caddy config adaptation failed: %w", err)
		}
		if err := p.API.Load(ctx, adapted); err != nil {
			return fmt.Errorf("Caddy admin API reload failed: %w", err)
		}
		return nil
	}
	return p.reloadBinary(ctx)
}

// ManagedCaddyfile returns the GatePass-written Caddyfile content used
// in proxy.mode=managed: a global admin block plus an import of every
// managed share snippet.
func (p *Provider) ManagedCaddyfile() string {
	admin := "admin off"
	if p.Config.AdminAPI != "" {
		if u, err := url.Parse(p.Config.AdminAPI); err == nil && u.Host != "" {
			admin = "admin " + u.Host
		}
	}
	return fmt.Sprintf(`# GatePass-managed Caddyfile. Do not edit; GatePass regenerates it in managed mode.
{
	%s
}

import %s
`, admin, filepath.Join(p.Config.ManagedDirectory, "*.caddy"))
}

// EnsureManagedCaddyfile materializes the managed Caddyfile. It is a
// no-op in existing mode, idempotent when the file already matches,
// and refuses to overwrite a differing pre-existing file.
func (p *Provider) EnsureManagedCaddyfile() error {
	if p.Config.Mode != "managed" {
		return nil
	}
	if p.Config.Caddyfile == "" {
		return fmt.Errorf("caddyfile is required in managed mode")
	}
	desired := p.ManagedCaddyfile()
	if existing, err := os.ReadFile(p.Config.Caddyfile); err == nil {
		if string(existing) == desired {
			return nil
		}
		return fmt.Errorf("refusing to overwrite existing Caddyfile %s in managed mode; remove it or set proxy.mode to existing", p.Config.Caddyfile)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.Config.Caddyfile), 0750); err != nil {
		return err
	}
	return atomic(p.Config.Caddyfile, []byte(desired), 0640)
}

func (p *Provider) ApplyCreate(ctx context.Context, sh state.Share, svc state.Service) (proxy.Result, error) {
	if err := p.EnsureManagedCaddyfile(); err != nil {
		return proxy.Result{}, err
	}
	if err := p.Write(sh, svc); err != nil {
		return proxy.Result{}, err
	}
	if err := p.validate(ctx); err != nil {
		_ = os.Remove(p.Path(sh))
		return proxy.Result{}, fmt.Errorf("Caddy validation failed; snippet removed: %w", err)
	}
	if err := p.Reload(ctx); err != nil {
		return proxy.Result{}, fmt.Errorf("Caddy reload failed: %w", err)
	}
	return proxy.Result{ResourceID: p.Path(sh)}, nil
}
func (p *Provider) ApplyRemove(ctx context.Context, sh state.Share) error {
	path := p.Path(sh)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := p.validate(ctx); err != nil {
		return err
	}
	return p.Reload(ctx)
}
func (p *Provider) Verify(_ context.Context, sh state.Share) error {
	if _, err := os.Stat(p.Path(sh)); err != nil {
		return fmt.Errorf("managed Caddy route missing: %w", err)
	}
	return nil
}

// VerifyRouteHTTP makes a live HTTPS request to the share hostname and
// requires the authentication gateway to refuse it: either a direct
// 401/403, or a redirect to the GatePass access page (the daemon's
// unauthenticated response, passed through by forward_auth). A 200
// means the upstream is being served without authentication; any
// other status or a transport error means the route is not behaving
// as configured. This is the full route check `shares verify` runs;
// createShare deliberately does not gate on it (DNS/TLS propagation).
func (p *Provider) VerifyRouteHTTP(ctx context.Context, sh state.Share) error {
	return p.verifyURL(ctx, "https://"+sh.Hostname+"/")
}

func (p *Provider) verifyURL(ctx context.Context, rawURL string) error {
	base := p.HTTP
	if base == nil {
		base = &http.Client{Timeout: 10 * time.Second}
	}
	// Never follow redirects: the first response is the verdict, and
	// following the access-page redirect would mask the gate.
	client := *base
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("route verification request failed: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.Contains(resp.Header.Get("Location"), "/_gatepass/access/"):
		return nil
	case resp.StatusCode == http.StatusOK:
		return fmt.Errorf("route verification failed: %s served content without authentication (HTTP 200)", rawURL)
	default:
		return fmt.Errorf("route verification failed: %s returned HTTP %d, expected 401/403 or a redirect to the GatePass access page", rawURL, resp.StatusCode)
	}
}
func (p *Provider) validate(ctx context.Context) error {
	if p.Config.Caddyfile == "" {
		return fmt.Errorf("caddyfile is required")
	}
	cmd := exec.CommandContext(ctx, p.Binary, "validate", "--config", p.Config.Caddyfile, "--adapter", "caddyfile")
	out, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("%w: %s", e, strings.TrimSpace(string(out)))
	}
	return nil
}
func (p *Provider) adapt(ctx context.Context) ([]byte, error) {
	if p.Config.Caddyfile == "" {
		return nil, fmt.Errorf("caddyfile is required")
	}
	cmd := exec.CommandContext(ctx, p.Binary, "adapt", "--config", p.Config.Caddyfile, "--adapter", "caddyfile")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if !json.Valid(out) {
		return nil, fmt.Errorf("caddy adapt returned invalid JSON")
	}
	return out, nil
}
func (p *Provider) reloadBinary(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, p.Binary, "reload", "--config", p.Config.Caddyfile, "--adapter", "caddyfile")
	out, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("%w: %s", e, strings.TrimSpace(string(out)))
	}
	return nil
}
func (p *Provider) render(sh state.Share, svc state.Service) string {
	return fmt.Sprintf(`# GatePass-owned route. Do not edit; GatePass removes it on revocation.
%s {
	request_header -X-GatePass-User
	request_header -X-GatePass-Session
	request_header -X-Forwarded-User
	request_header -X-Forwarded-Email
	request_header -Remote-User
	@gatepass_internal path /_gatepass/*
	handle @gatepass_internal {
		reverse_proxy %s
	}
	forward_auth %s {
		uri /_gatepass/auth
		copy_headers X-GatePass-User X-GatePass-Session
	}
	header {
		-X-GatePass-User
		-X-GatePass-Session
		-X-Forwarded-User
		-Remote-User
	}
	reverse_proxy %s
}
`, sh.Hostname, p.Config.AuthorizationUpstream, p.Config.AuthorizationUpstream, svc.URL)
}
func atomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if e := os.WriteFile(tmp, b, mode); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
