// Package doctor diagnoses and repairs GatePass state without exposing secrets.
package doctor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/NolanCotter/gatepass/internal/config"
	"github.com/NolanCotter/gatepass/internal/discovery"
	"github.com/NolanCotter/gatepass/internal/integrations/proxy/caddy"
	"github.com/NolanCotter/gatepass/internal/state"
)

const (
	StatusOK   = "ok"
	StatusWarn = "warn"
	StatusFail = "fail"
)

// Check is one named diagnostic result.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Report is the complete doctor output.
type Report struct {
	OK     bool    `json:"ok"`
	Checks []Check `json:"checks"`
}

// Failures returns the number of failing checks.
func (r Report) Failures() int {
	n := 0
	for _, check := range r.Checks {
		if check.Status == StatusFail {
			n++
		}
	}
	return n
}

// Runner executes diagnostics with injectable process and HTTP dependencies.
type Runner struct {
	Config      config.Config
	Store       *state.Store
	LookPath    func(string) (string, error)
	CaddyBinary string
	HTTP        *http.Client
	Now         func() time.Time
	// LookupHost resolves share hostnames for the DNS check. Nil uses
	// the system resolver.
	LookupHost func(ctx context.Context, host string) ([]string, error)
}

// New returns a Runner using real host dependencies.
func New(c config.Config, store *state.Store) *Runner {
	return &Runner{Config: c, Store: store, LookPath: exec.LookPath, CaddyBinary: "caddy", HTTP: &http.Client{Timeout: 5 * time.Second}, Now: time.Now}
}

// Run performs the read-only diagnostic suite.
func (r *Runner) Run(ctx context.Context) Report {
	if r.LookPath == nil {
		r.LookPath = exec.LookPath
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.CaddyBinary == "" {
		r.CaddyBinary = "caddy"
	}
	report := Report{}
	add := func(name, status, detail string) {
		report.Checks = append(report.Checks, Check{Name: name, Status: status, Detail: detail})
	}

	if err := r.Config.Validate(); err != nil {
		add("config", StatusFail, err.Error())
	} else {
		add("config", StatusOK, "configuration is valid")
	}

	if status, detail := dirCheck(r.Config.Installation.DataDirectory); status != StatusOK {
		add("data_directory", status, detail)
	} else {
		add("data_directory", StatusOK, r.Config.Installation.DataDirectory)
	}

	if r.Store == nil {
		add("database", StatusFail, "database is not open")
	} else if err := r.Store.Integrity(ctx); err != nil {
		add("database", StatusFail, err.Error())
	} else {
		add("database", StatusOK, "SQLite integrity check passed")
	}
	if r.Store != nil {
		if info, err := os.Stat(r.Store.Path()); err != nil {
			add("database_file", StatusFail, err.Error())
		} else if info.Mode().Perm()&0o077 != 0 {
			add("database_file", StatusWarn, "database permissions allow group or other access")
		} else {
			add("database_file", StatusOK, r.Store.Path())
		}
	}

	binary, binaryErr := r.binaryPath()
	if binaryErr != nil {
		add("caddy_binary", StatusFail, binaryErr.Error())
	} else {
		add("caddy_binary", StatusOK, binary)
	}

	caddyfileOK := false
	if info, err := os.Stat(r.Config.Proxy.Caddyfile); err != nil {
		if r.Config.Proxy.Mode == "managed" {
			add("caddyfile", StatusWarn, "managed Caddyfile does not exist yet; GatePass generates it on the first share apply")
		} else {
			add("caddyfile", StatusFail, err.Error())
		}
	} else if info.IsDir() {
		add("caddyfile", StatusFail, "path is a directory")
	} else {
		caddyfileOK = true
		add("caddyfile", StatusOK, r.Config.Proxy.Caddyfile)
	}

	if status, detail := dirCheck(r.Config.Proxy.ManagedDirectory); status != StatusOK {
		add("managed_directory", status, detail)
	} else {
		add("managed_directory", StatusOK, r.Config.Proxy.ManagedDirectory)
	}

	if r.Config.Proxy.AdminAPI == "" {
		add("caddy_admin_api", StatusWarn, "disabled; GatePass will use the caddy binary for reloads")
	} else if r.HTTP == nil {
		add("caddy_admin_api", StatusWarn, "no HTTP client configured")
	} else {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(r.Config.Proxy.AdminAPI, "/")+"/config/", nil)
		if err != nil {
			add("caddy_admin_api", StatusFail, err.Error())
		} else if resp, err := r.HTTP.Do(req); err != nil {
			add("caddy_admin_api", StatusFail, err.Error())
		} else {
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				add("caddy_admin_api", StatusOK, r.Config.Proxy.AdminAPI)
			} else {
				add("caddy_admin_api", StatusFail, resp.Status)
			}
		}
	}

	if binaryErr == nil && caddyfileOK {
		cmd := exec.CommandContext(ctx, binary, "validate", "--config", r.Config.Proxy.Caddyfile, "--adapter", "caddyfile")
		if out, err := cmd.CombinedOutput(); err != nil {
			add("caddy_config", StatusFail, strings.TrimSpace(string(out)))
		} else {
			add("caddy_config", StatusOK, "Caddyfile validates")
		}
	} else {
		add("caddy_config", StatusWarn, "skipped because the caddy binary or Caddyfile is unavailable")
	}

	if r.Config.Discovery.Docker {
		if err := discovery.SocketExists(r.Config.Discovery.DockerSocket); err != nil {
			add("docker_socket", StatusWarn, err.Error())
		} else {
			add("docker_socket", StatusOK, r.Config.Discovery.DockerSocket)
		}
	}

	r.checkShares(ctx, add)
	r.checkDNS(ctx, add)

	report.OK = report.Failures() == 0
	return report
}

func (r *Runner) checkShares(ctx context.Context, add func(string, string, string)) {
	if r.Store == nil {
		add("shares", StatusFail, "database is not open")
		return
	}
	shares, err := r.Store.Shares(ctx)
	if err != nil {
		add("shares", StatusFail, err.Error())
		return
	}
	now := r.Now()
	missing := []string{}
	expired := 0
	for _, share := range shares {
		if share.Status != "active" {
			continue
		}
		if !share.ExpiresAt.After(now) {
			expired++
			continue
		}
		if _, err := r.Store.Service(ctx, share.ServiceID); err != nil {
			missing = append(missing, share.ID+" (service missing)")
			continue
		}
		path := r.providerPath(share.ID)
		data, err := os.ReadFile(path)
		if err != nil {
			missing = append(missing, share.ID+" (snippet missing)")
			continue
		}
		service, err := r.Store.Service(ctx, share.ServiceID)
		if err != nil {
			continue
		}
		if string(data) != caddy.New(r.Config.Proxy).Snippet(share, service) {
			missing = append(missing, share.ID+" (snippet differs)")
		}
	}
	if len(missing) > 0 {
		add("shares", StatusFail, "run gatepass repair: "+strings.Join(missing, ", "))
	} else {
		add("shares", StatusOK, fmt.Sprintf("%d active share(s) are consistent", countActive(shares)))
	}
	if expired > 0 {
		add("expired_shares", StatusWarn, fmt.Sprintf("%d active share(s) have expired; the daemon or repair will revoke them", expired))
	}
	if entries, err := os.ReadDir(r.Config.Proxy.ManagedDirectory); err == nil {
		known := map[string]bool{}
		for _, share := range shares {
			known[filepath.Clean(r.providerPath(share.ID))] = true
		}
		orphans := 0
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".caddy") {
				continue
			}
			if !known[filepath.Clean(filepath.Join(r.Config.Proxy.ManagedDirectory, entry.Name()))] {
				orphans++
			}
		}
		if orphans > 0 {
			add("orphan_snippets", StatusWarn, fmt.Sprintf("%d untracked snippet(s); run gatepass repair to remove them", orphans))
		}
	}
}

// checkDNS verifies that active share hostnames resolve through the
// system resolver. Unresolved names are a warning, not a failure:
// split-horizon DNS and propagation delays make this diagnostic
// rather than a hard gate.
func (r *Runner) checkDNS(ctx context.Context, add func(string, string, string)) {
	if r.Store == nil {
		add("dns", StatusWarn, "skipped because the database is not open")
		return
	}
	shares, err := r.Store.Shares(ctx)
	if err != nil {
		add("dns", StatusWarn, "could not list shares: "+err.Error())
		return
	}
	lookup := r.LookupHost
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]string, error) {
			return net.DefaultResolver.LookupHost(ctx, host)
		}
	}
	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	seen := map[string]bool{}
	unresolved := []string{}
	resolved := 0
	for _, share := range shares {
		if share.Status != "active" || !share.ExpiresAt.After(now) {
			continue
		}
		host := strings.TrimSpace(share.Hostname)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		addrs, err := lookup(ctx, host)
		if err != nil || len(addrs) == 0 {
			unresolved = append(unresolved, host)
		} else {
			resolved++
		}
	}
	sort.Strings(unresolved)
	if len(unresolved) > 0 {
		add("dns", StatusWarn, fmt.Sprintf("%d hostname(s) do not resolve yet: %s", len(unresolved), strings.Join(unresolved, ", ")))
	} else if resolved > 0 {
		add("dns", StatusOK, fmt.Sprintf("%d active share hostname(s) resolve", resolved))
	} else {
		add("dns", StatusWarn, "no active share hostnames to resolve")
	}
}

func (r *Runner) providerPath(shareID string) string {
	if r.Store != nil {
		if path, err := r.Store.ProviderPath(context.Background(), shareID); err == nil && path != "" {
			return path
		}
	}
	return filepath.Join(r.Config.Proxy.ManagedDirectory, "share_"+shareID+".caddy")
}

func (r *Runner) binaryPath() (string, error) {
	if strings.ContainsRune(r.CaddyBinary, os.PathSeparator) {
		info, err := os.Stat(r.CaddyBinary)
		if err != nil {
			return "", err
		}
		if info.IsDir() || info.Mode()&0o111 == 0 {
			return "", fmt.Errorf("%s is not executable", r.CaddyBinary)
		}
		return r.CaddyBinary, nil
	}
	return r.LookPath(r.CaddyBinary)
}

// Repair applies only safe, GatePass-owned fixes and then validates and reloads Caddy.
func (r *Runner) Repair(ctx context.Context, dryRun bool) ([]string, error) {
	if r.Store == nil {
		return nil, errors.New("database is not open")
	}
	if r.CaddyBinary == "" {
		r.CaddyBinary = "caddy"
	}
	if r.Now == nil {
		r.Now = time.Now
	}
	var actions []string
	if !dryRun {
		if err := os.MkdirAll(r.Config.Installation.DataDirectory, 0700); err != nil {
			return actions, err
		}
		if err := os.MkdirAll(r.Config.Proxy.ManagedDirectory, 0750); err != nil {
			return actions, err
		}
	}

	provider := caddy.New(r.Config.Proxy)
	provider.Binary = r.CaddyBinary
	services, err := r.Store.Services(ctx)
	if err != nil {
		return actions, err
	}
	serviceByID := make(map[string]state.Service, len(services))
	for _, service := range services {
		serviceByID[service.ID] = service
	}
	shares, err := r.Store.Shares(ctx)
	if err != nil {
		return actions, err
	}
	now := r.Now()
	desired := map[string]bool{}
	changed := false
	for _, share := range shares {
		path := provider.Path(share)
		desired[filepath.Clean(path)] = true
		expired := share.Status == "active" && !share.ExpiresAt.After(now)
		if expired {
			if removeIfExists(path) {
				actions = append(actions, "remove expired snippet "+share.ID)
				changed = true
			}
			if !dryRun {
				if err := r.Store.RevokeShare(ctx, share.ID); err != nil {
					return actions, err
				}
				_ = r.Store.Audit(ctx, state.AuditEvent{Type: "share_expired", ShareID: share.ID, Result: "success", Actor: "repair", Metadata: "{}"})
				actions = append(actions, "revoke expired share "+share.ID)
			}
			continue
		}
		if share.Status != "active" {
			if removeIfExists(path) {
				actions = append(actions, "remove snippet for inactive share "+share.ID)
				changed = true
			}
			continue
		}
		service, ok := serviceByID[share.ServiceID]
		if !ok {
			if removeIfExists(path) {
				actions = append(actions, "remove snippet for share with missing service "+share.ID)
				changed = true
			}
			if !dryRun {
				if err := r.Store.SetShareStatus(ctx, share.ID, "failed"); err != nil {
					return actions, err
				}
				actions = append(actions, "mark share failed "+share.ID)
			}
			continue
		}
		want := provider.Snippet(share, service)
		have, readErr := os.ReadFile(path)
		if readErr != nil || string(have) != want {
			if !dryRun {
				if err := provider.Write(share, service); err != nil {
					return actions, err
				}
			}
			actions = append(actions, "write snippet "+share.ID)
			changed = true
		}
	}

	if entries, err := os.ReadDir(r.Config.Proxy.ManagedDirectory); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".caddy") {
				continue
			}
			path := filepath.Join(r.Config.Proxy.ManagedDirectory, entry.Name())
			if desired[filepath.Clean(path)] {
				continue
			}
			if !dryRun {
				if err := os.Remove(path); err != nil {
					return actions, err
				}
			}
			actions = append(actions, "remove untracked snippet "+entry.Name())
			changed = true
		}
	}

	if changed && !dryRun {
		if err := provider.Validate(ctx); err != nil {
			return actions, fmt.Errorf("Caddy validation failed after repair: %w", err)
		}
		if err := provider.Reload(ctx); err != nil {
			return actions, fmt.Errorf("Caddy reload failed after repair: %w", err)
		}
	}
	return actions, nil
}

func dirCheck(path string) (string, string) {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return StatusFail, path + " does not exist (run gatepass repair)"
	}
	if err != nil {
		return StatusFail, err.Error()
	}
	if !info.IsDir() {
		return StatusFail, path + " is not a directory"
	}
	file, err := os.CreateTemp(path, ".gatepass-doctor-*")
	if err != nil {
		return StatusFail, "directory is not writable: " + err.Error()
	}
	name := file.Name()
	file.Close()
	_ = os.Remove(name)
	return StatusOK, path
}

func removeIfExists(path string) bool {
	if err := os.Remove(path); err == nil {
		return true
	}
	return false
}

func countActive(shares []state.Share) int {
	n := 0
	for _, share := range shares {
		if share.Status == "active" {
			n++
		}
	}
	return n
}

var _ = sql.ErrNoRows
