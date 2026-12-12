// Package app wires command interfaces to GatePass domain services.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/NolanCotter/gatepass/internal/access"
	"github.com/NolanCotter/gatepass/internal/auth"
	"github.com/NolanCotter/gatepass/internal/config"
	"github.com/NolanCotter/gatepass/internal/discovery"
	"github.com/NolanCotter/gatepass/internal/doctor"
	"github.com/NolanCotter/gatepass/internal/install"
	"github.com/NolanCotter/gatepass/internal/integrations/proxy/caddy"
	"github.com/NolanCotter/gatepass/internal/networking"
	"github.com/NolanCotter/gatepass/internal/state"
	"github.com/NolanCotter/gatepass/internal/support"
	"github.com/NolanCotter/gatepass/internal/tui"
	"github.com/NolanCotter/gatepass/internal/version"
	"github.com/spf13/cobra"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type App struct {
	root                         *cobra.Command
	configPath                   string
	json, dryRun, nonInteractive bool
	cfg                          config.Config
	store                        *state.Store
}

func New() *App {
	a := &App{configPath: config.DefaultPath()}
	r := &cobra.Command{Use: "gatepass", Short: "Secure, temporary access for private services", SilenceUsage: true, Version: version.Version, PersistentPreRunE: a.open}
	r.PersistentFlags().StringVar(&a.configPath, "config", a.configPath, "configuration file")
	r.PersistentFlags().BoolVar(&a.json, "json", false, "write machine-readable output")
	r.PersistentFlags().BoolVar(&a.dryRun, "dry-run", false, "plan changes without applying")
	r.PersistentFlags().BoolVar(&a.nonInteractive, "non-interactive", false, "never prompt")
	r.AddCommand(a.initCmd(), a.services(), a.shares(), a.daemon(), a.status(), a.database(), a.discover(), a.version(), a.supportBundle(), a.installCmd())
	r.RunE = func(cmd *cobra.Command, args []string) error {
		ss, e := a.store.Shares(cmd.Context())
		if e != nil {
			return e
		}
		ctx := cmd.Context()
		actions := tui.Actions{
			Revoke: func(id string) (string, error) {
				sh, e := a.store.Share(ctx, id)
				if e != nil {
					return "", e
				}
				if e := caddy.New(a.cfg.Proxy).ApplyRemove(ctx, sh); e != nil {
					return "", e
				}
				if e := a.store.RevokeShare(ctx, sh.ID); e != nil {
					return "", e
				}
				_ = a.store.Audit(ctx, state.AuditEvent{Type: "share_revoked", ShareID: sh.ID, Result: "success", Actor: "tui", Metadata: "{}"})
				return "revoked " + sh.Hostname, nil
			},
			Extend: func(id string) (state.Share, error) {
				sh, e := a.store.Share(ctx, id)
				if e != nil {
					return state.Share{}, e
				}
				d := durationOr("", a.cfg.Shares.DefaultExpiration)
				if d <= 0 {
					return state.Share{}, fmt.Errorf("shares.default_expiration must be positive")
				}
				if e := a.store.ExtendShare(ctx, id, sh.ExpiresAt.Add(d)); e != nil {
					return state.Share{}, e
				}
				return a.store.Share(ctx, id)
			},
			Create: func(req tui.CreateRequest) (tui.CreateResult, error) {
				sh, svc, code, e := a.prepareShare(ctx, shareRequest{service: req.Service, hostname: req.Hostname, expires: req.Expiry, maximumDevices: req.MaximumDevices})
				if e != nil {
					return tui.CreateResult{}, e
				}
				res, e := a.activateShare(ctx, sh, svc, code, "tui")
				if e != nil {
					return tui.CreateResult{}, e
				}
				created, e := a.store.Share(ctx, res.share.ID)
				if e != nil {
					return tui.CreateResult{}, e
				}
				return tui.CreateResult{Share: created, URL: res.url, AccessCode: res.accessCode}, nil
			},
		}
		return tui.RunWithActions(cmd.OutOrStdout(), ss, actions)
	}
	a.root = r
	return a
}
func (a *App) ExecuteContext(ctx context.Context) error {
	defer func() {
		if a.store != nil {
			_ = a.store.Close()
		}
	}()
	return a.root.ExecuteContext(ctx)
}
func (a *App) open(_ *cobra.Command, _ []string) error {
	c, e := config.Load(a.configPath)
	if e != nil {
		return fmt.Errorf("invalid configuration: %w (run gatepass init)", e)
	}
	a.cfg = c
	if e = os.MkdirAll(c.Installation.DataDirectory, 0700); e != nil {
		return e
	}
	s, e := state.Open(filepath.Join(c.Installation.DataDirectory, "gatepass.db"))
	if e != nil {
		return e
	}
	a.store = s
	return nil
}
func (a *App) initCmd() *cobra.Command {
	return &cobra.Command{Use: "init", Short: "write a secure default configuration", PersistentPreRunE: func(*cobra.Command, []string) error { return nil }, RunE: func(cmd *cobra.Command, args []string) error {
		if _, e := os.Stat(a.configPath); e == nil {
			return fmt.Errorf("configuration already exists: %s", a.configPath)
		}
		c := config.Default()
		if e := config.Save(a.configPath, c); e != nil {
			return e
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Created", a.configPath)
		return nil
	}}
}
func (a *App) version() *cobra.Command {
	return &cobra.Command{Use: "version", PersistentPreRunE: func(*cobra.Command, []string) error { return nil }, Run: func(c *cobra.Command, _ []string) { fmt.Fprintln(c.OutOrStdout(), "gatepass "+version.Version) }}
}
func (a *App) services() *cobra.Command {
	r := &cobra.Command{Use: "services", Short: "manage eligible private services"}
	add := &cobra.Command{Use: "add", Short: "add a manually configured HTTP service", RunE: func(c *cobra.Command, _ []string) error {
		if !a.cfg.Discovery.AllowManualServices {
			return errors.New("manual service registration is disabled by discovery.allow_manual_services")
		}
		name, _ := c.Flags().GetString("name")
		raw, _ := c.Flags().GetString("url")
		allow, _ := c.Flags().GetBool("allow-private")
		u, e := networking.ValidateUpstream(raw, allow, false)
		if e != nil {
			return e
		}
		if strings.TrimSpace(name) == "" {
			return errors.New("--name is required")
		}
		id, e := auth.NewToken(9)
		if e != nil {
			return e
		}
		v := state.Service{ID: id, Name: name, URL: u.String(), Source: "manual", CreatedAt: time.Now()}
		if e = a.store.AddService(c.Context(), v); e != nil {
			return e
		}
		return a.output(c, v)
	}}
	add.Flags().String("name", "", "service display name")
	add.Flags().String("url", "", "upstream HTTP URL")
	add.Flags().Bool("allow-private", true, "allow RFC1918 private service addresses")
	list := &cobra.Command{Use: "list", RunE: func(c *cobra.Command, _ []string) error {
		v, e := a.store.Services(c.Context())
		if e != nil {
			return e
		}
		return a.output(c, v)
	}}
	r.AddCommand(add, list)
	return r
}
func (a *App) discover() *cobra.Command {
	return &cobra.Command{Use: "discover", Short: "list Docker HTTP service candidates without exposing them", RunE: func(c *cobra.Command, _ []string) error {
		if !a.cfg.Discovery.Docker {
			return errors.New("Docker discovery is disabled by discovery.docker")
		}
		v, e := discovery.Docker(c.Context(), a.cfg.Discovery.DockerSocket)
		if e != nil {
			return fmt.Errorf("Docker discovery failed: %w", e)
		}
		for i := range v {
			if a.blockedServiceType(v[i].Type) {
				v[i].Sensitive = true
			}
		}
		return a.output(c, v)
	}}
}
func (a *App) blockedServiceType(kind string) bool {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		return false
	}
	for _, blocked := range a.cfg.Discovery.BlockedServiceTypes {
		if kind == strings.ToLower(strings.TrimSpace(blocked)) {
			return true
		}
	}
	return false
}
func (a *App) shares() *cobra.Command {
	r := &cobra.Command{Use: "shares", Aliases: []string{"share"}, Short: "create and manage temporary shares"}
	create := &cobra.Command{Use: "create", Short: "create a protected Caddy route", RunE: a.createShare}
	create.Flags().String("service", "", "service ID")
	create.Flags().String("hostname", "", "public hostname")
	create.Flags().String("expires", "", "duration until automatic revocation")
	create.Flags().Int("maximum-devices", 0, "maximum concurrent device sessions")
	create.Flags().Int("maximum-uses", 0, "maximum successful code redemptions (0 is unlimited)")
	create.Flags().StringSlice("allowed-cidr", nil, "allowed source CIDR (repeatable)")
	create.Flags().Bool("approve", false, "confirm route creation")
	list := &cobra.Command{Use: "list", RunE: func(c *cobra.Command, _ []string) error {
		v, e := a.store.Shares(c.Context())
		if e != nil {
			return e
		}
		return a.output(c, v)
	}}
	show := &cobra.Command{Use: "show <id>", Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, x []string) error {
		v, e := a.store.Share(c.Context(), x[0])
		if e != nil {
			return e
		}
		return a.output(c, v)
	}}
	revoke := &cobra.Command{Use: "revoke <id>", Args: cobra.ExactArgs(1), RunE: a.revokeShare}
	extend := &cobra.Command{Use: "extend <id>", Args: cobra.ExactArgs(1), RunE: a.extendShare}
	extend.Flags().String("duration", "", "extension duration")
	rotate := &cobra.Command{Use: "rotate-code <id>", Args: cobra.ExactArgs(1), RunE: a.rotate}
	rotate.Flags().Bool("revoke-sessions", false, "invalidate all existing sessions")
	sessions := &cobra.Command{Use: "sessions <id>", Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, x []string) error {
		v, e := a.store.Sessions(c.Context(), x[0])
		if e != nil {
			return e
		}
		return a.output(c, v)
	}}
	revokeSession := &cobra.Command{Use: "revoke-session <share-id> <session-id>", Args: cobra.ExactArgs(2), RunE: func(c *cobra.Command, x []string) error { return a.store.RevokeSession(c.Context(), x[1]) }}
	verify := &cobra.Command{Use: "verify <id>", Args: cobra.ExactArgs(1), Short: "verify the managed snippet and that the live route refuses unauthenticated requests", RunE: func(c *cobra.Command, x []string) error {
		sh, e := a.store.Share(c.Context(), x[0])
		if e != nil {
			return e
		}
		p := caddy.New(a.cfg.Proxy)
		if e := p.Verify(c.Context(), sh); e != nil {
			return e
		}
		if e := p.VerifyRouteHTTP(c.Context(), sh); e != nil {
			return e
		}
		return a.output(c, map[string]any{"id": sh.ID, "hostname": sh.Hostname, "snippet": "ok", "route_http": "ok (401/403 from auth gateway)"})
	}}
	r.AddCommand(create, list, show, revoke, extend, rotate, sessions, revokeSession, verify)
	return r
}

// shareRequest is the validated input shared by the CLI flags and the
// TUI creation wizard. Zero maximum devices/uses mean "use the
// configured default" / "unlimited".
type shareRequest struct {
	service, hostname, expires  string
	maximumDevices, maximumUses int
	allowedCIDRs                []string
}

// shareResult is what callers need after a successful creation.
type shareResult struct {
	share      state.Share
	url        string
	accessCode string
}

// prepareShare validates a request and builds the pending share plus a
// fresh access code without touching the store or Caddy. Callers either
// stop here (dry run) or hand the result to activateShare.
func (a *App) prepareShare(ctx context.Context, req shareRequest) (state.Share, state.Service, string, error) {
	if req.service == "" || req.hostname == "" {
		return state.Share{}, state.Service{}, "", errors.New("--service and --hostname are required")
	}
	svc, e := a.store.Service(ctx, req.service)
	if e != nil {
		return state.Share{}, state.Service{}, "", e
	}
	if svc.Sensitive {
		return state.Share{}, state.Service{}, "", errors.New("service is classified sensitive; sharing is blocked")
	}
	d := durationOr(req.expires, a.cfg.Shares.DefaultExpiration)
	if d <= 0 {
		return state.Share{}, state.Service{}, "", errors.New("--expires must be positive")
	}
	max := req.maximumDevices
	if max == 0 {
		max = a.cfg.Shares.DefaultMaximumDevices
	}
	if max < 0 {
		return state.Share{}, state.Service{}, "", errors.New("--maximum-devices cannot be negative")
	}
	for _, v := range req.allowedCIDRs {
		if _, e := netip.ParsePrefix(v); e != nil {
			return state.Share{}, state.Service{}, "", fmt.Errorf("--allowed-cidr: %w", e)
		}
	}
	if req.maximumUses < 0 {
		return state.Share{}, state.Service{}, "", errors.New("--maximum-uses cannot be negative")
	}
	id, e := auth.NewToken(9)
	if e != nil {
		return state.Share{}, state.Service{}, "", e
	}
	code, e := auth.NewCode()
	if e != nil {
		return state.Share{}, state.Service{}, "", e
	}
	hash, e := auth.HashCode(code)
	if e != nil {
		return state.Share{}, state.Service{}, "", e
	}
	now := time.Now()
	sh := state.Share{ID: id, ServiceID: svc.ID, Hostname: strings.ToLower(req.hostname), Status: "pending", CredentialHash: hash, CreatedAt: now, ExpiresAt: now.Add(d), MaximumDevices: max, AllowedCIDRs: req.allowedCIDRs, RequireHTTPS: a.cfg.Shares.RequireHTTPS}
	if req.maximumUses > 0 {
		uses := req.maximumUses
		sh.MaximumUses = &uses
	}
	if _, e := caddy.New(a.cfg.Proxy).PlanCreate(ctx, sh, svc); e != nil {
		return state.Share{}, state.Service{}, "", e
	}
	return sh, svc, code, nil
}

// activateShare persists a prepared share, applies the Caddy route,
// verifies the snippet, and records the audit event. On apply or
// verification failure the share is marked failed and any applied
// route is rolled back.
func (a *App) activateShare(ctx context.Context, sh state.Share, svc state.Service, code, actor string) (shareResult, error) {
	p := caddy.New(a.cfg.Proxy)
	if e := a.store.CreateShare(ctx, sh, filepath.Join(a.cfg.Proxy.ManagedDirectory, "share_"+sh.ID+".caddy")); e != nil {
		return shareResult{}, e
	}
	if _, e := p.ApplyCreate(ctx, sh, svc); e != nil {
		_ = a.store.SetShareStatus(ctx, sh.ID, "failed")
		return shareResult{}, fmt.Errorf("apply failed and persisted share marked failed: %w", e)
	}
	if e := p.Verify(ctx, sh); e != nil {
		_ = p.ApplyRemove(ctx, sh)
		_ = a.store.SetShareStatus(ctx, sh.ID, "failed")
		return shareResult{}, fmt.Errorf("verification failed; route rollback attempted: %w", e)
	}
	if e := a.store.SetShareStatus(ctx, sh.ID, "active"); e != nil {
		return shareResult{}, e
	}
	_ = a.store.Audit(ctx, state.AuditEvent{Type: "share_created", ShareID: sh.ID, ServiceID: svc.ID, Result: "success", Actor: actor, Metadata: "{}"})
	return shareResult{share: sh, url: "https://" + sh.Hostname, accessCode: code}, nil
}

func (a *App) createShare(c *cobra.Command, _ []string) error {
	serviceID, _ := c.Flags().GetString("service")
	host, _ := c.Flags().GetString("hostname")
	expiresRaw, _ := c.Flags().GetString("expires")
	max, _ := c.Flags().GetInt("maximum-devices")
	uses, _ := c.Flags().GetInt("maximum-uses")
	cidrs, _ := c.Flags().GetStringSlice("allowed-cidr")
	approve, _ := c.Flags().GetBool("approve")
	if serviceID == "" || host == "" {
		return errors.New("--service and --hostname are required")
	}
	if a.nonInteractive && !approve {
		return errors.New("--approve is required with --non-interactive")
	}
	sh, svc, code, e := a.prepareShare(c.Context(), shareRequest{service: serviceID, hostname: host, expires: expiresRaw, maximumDevices: max, maximumUses: uses, allowedCIDRs: cidrs})
	if e != nil {
		return e
	}
	if a.dryRun {
		return a.output(c, map[string]any{"plan": "create protected Caddy route", "share": sh})
	}
	res, e := a.activateShare(c.Context(), sh, svc, code, "operator")
	if e != nil {
		return e
	}
	return a.output(c, map[string]any{"id": res.share.ID, "url": res.url, "access_code": res.accessCode, "expires_at": res.share.ExpiresAt})
}
func (a *App) revokeShare(c *cobra.Command, x []string) error {
	sh, e := a.store.Share(c.Context(), x[0])
	if e != nil {
		return e
	}
	if a.dryRun {
		return a.output(c, map[string]string{"plan": "remove " + sh.Hostname})
	}
	if e = caddy.New(a.cfg.Proxy).ApplyRemove(c.Context(), sh); e != nil {
		return e
	}
	if e = a.store.RevokeShare(c.Context(), sh.ID); e != nil {
		return e
	}
	return a.store.Audit(c.Context(), state.AuditEvent{Type: "share_revoked", ShareID: sh.ID, Result: "success", Actor: "operator", Metadata: "{}"})
}
func (a *App) extendShare(c *cobra.Command, x []string) error {
	dRaw, _ := c.Flags().GetString("duration")
	d := durationOr(dRaw, "")
	if d <= 0 {
		return errors.New("--duration must be positive")
	}
	sh, e := a.store.Share(c.Context(), x[0])
	if e != nil {
		return e
	}
	if sh.Status != "active" {
		return errors.New("only active shares can be extended")
	}
	return a.store.ExtendShare(c.Context(), sh.ID, sh.ExpiresAt.Add(d))
}
func (a *App) rotate(c *cobra.Command, x []string) error {
	sh, e := a.store.Share(c.Context(), x[0])
	if e != nil {
		return e
	}
	if sh.Status != "active" {
		return errors.New("only active shares can have their access code rotated")
	}
	code, e := auth.NewCode()
	if e != nil {
		return e
	}
	hash, e := auth.HashCode(code)
	if e != nil {
		return e
	}
	revoke, _ := c.Flags().GetBool("revoke-sessions")
	if e = a.store.RotateCredential(c.Context(), x[0], hash, revoke); e != nil {
		return e
	}
	return a.output(c, map[string]string{"access_code": code})
}
func (a *App) daemon() *cobra.Command {
	return &cobra.Command{Use: "daemon", Short: "serve authorization and revoke expired shares", RunE: func(c *cobra.Command, _ []string) error {
		errc := make(chan error, 1)
		go func() { errc <- a.ServeAuthorization(c.Context()) }()
		for {
			if e := a.cleanup(c.Context()); e != nil {
				fmt.Fprintln(c.ErrOrStderr(), "cleanup:", e)
			}
			select {
			case e := <-errc:
				return e
			case <-c.Context().Done():
				return c.Context().Err()
			case <-time.After(30 * time.Second):
			}
		}
	}}
}
func (a *App) cleanup(ctx context.Context) error {
	shares, e := a.store.Expired(ctx, time.Now())
	if e != nil {
		return e
	}
	for _, sh := range shares {
		if e := caddy.New(a.cfg.Proxy).ApplyRemove(ctx, sh); e != nil {
			return e
		}
		if e = a.store.RevokeShare(ctx, sh.ID); e != nil {
			return e
		}
		_ = a.store.Audit(ctx, state.AuditEvent{Type: "share_expired", ShareID: sh.ID, Result: "success", Actor: "daemon", Metadata: "{}"})
	}
	return nil
}
func (a *App) status() *cobra.Command {
	return &cobra.Command{Use: "status", RunE: func(c *cobra.Command, _ []string) error {
		v, e := a.store.Shares(c.Context())
		if e != nil {
			return e
		}
		return a.output(c, map[string]any{"shares": v, "authorization": "configured"})
	}}
}
func (a *App) database() *cobra.Command {
	r := &cobra.Command{Use: "database"}
	r.AddCommand(&cobra.Command{Use: "verify", RunE: func(c *cobra.Command, _ []string) error { return a.store.Integrity(c.Context()) }})
	return r
}
func (a *App) supportBundle() *cobra.Command {
	return &cobra.Command{Use: "support-bundle <dest>", Args: cobra.ExactArgs(1), Short: "write a redacted support bundle (doctor report + config, no secrets)", RunE: func(c *cobra.Command, args []string) error {
		report := doctor.New(a.cfg, a.store).Run(c.Context())
		shares, e := a.store.Shares(c.Context())
		if e != nil {
			return e
		}
		services, e := a.store.Services(c.Context())
		if e != nil {
			return e
		}
		v, e := support.Create(args[0], a.cfg, report, shares, services)
		if e != nil {
			return e
		}
		return a.output(c, v)
	}}
}
func (a *App) installCmd() *cobra.Command {
	r := &cobra.Command{Use: "install", Short: "install service-manager units"}
	systemd := &cobra.Command{Use: "systemd", Short: "write systemd units for the daemon (plus Caddy in managed mode)", RunE: func(c *cobra.Command, _ []string) error {
		output, _ := c.Flags().GetString("output")
		force, _ := c.Flags().GetBool("force")
		withCaddy, _ := c.Flags().GetBool("caddy")
		system, _ := c.Flags().GetBool("system")
		if system {
			// --output is a staging escape hatch for review or
			// packaging; the real system directory needs root.
			if output == "" {
				if e := install.RequireRoot(os.Geteuid()); e != nil {
					return e
				}
				output = install.SystemUnitDir
			}
		} else if output == "" {
			d, e := os.UserConfigDir()
			if e != nil {
				return e
			}
			output = filepath.Join(d, "systemd", "user")
		}
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		if exe, e = filepath.Abs(exe); e != nil {
			return e
		}
		cfgAbs, e := filepath.Abs(a.configPath)
		if e != nil {
			return e
		}
		daemonUnit := install.DaemonUnit
		caddyUnit := install.CaddyUnit
		hint := "enable with: systemctl --user daemon-reload && systemctl --user enable --now gatepass.service"
		if system {
			daemonUnit = install.DaemonUnitSystem
			caddyUnit = install.CaddyUnitSystem
			hint = "enable with: sudo systemctl daemon-reload && sudo systemctl enable --now gatepass.service"
		}
		unit, e := daemonUnit(exe, cfgAbs)
		if e != nil {
			return e
		}
		files := []string{}
		daemonPath := filepath.Join(output, "gatepass.service")
		if e := install.WriteUnit(daemonPath, unit, force); e != nil {
			return e
		}
		files = append(files, daemonPath)
		if withCaddy || a.cfg.Proxy.Mode == "managed" {
			caddyBin, e := exec.LookPath("caddy")
			if e != nil {
				return fmt.Errorf("caddy binary not found in PATH (required for the Caddy unit): %w", e)
			}
			caddyfileAbs, e := filepath.Abs(a.cfg.Proxy.Caddyfile)
			if e != nil {
				return e
			}
			caddyContent, e := caddyUnit(caddyBin, caddyfileAbs)
			if e != nil {
				return e
			}
			caddyPath := filepath.Join(output, "caddy.service")
			if e := install.WriteUnit(caddyPath, caddyContent, force); e != nil {
				return e
			}
			files = append(files, caddyPath)
		}
		return a.output(c, map[string]any{"files": files, "hint": hint})
	}}
	systemd.Flags().String("output", "", "unit output directory (default: ~/.config/systemd/user, or /etc/systemd/system with --system)")
	systemd.Flags().Bool("force", false, "overwrite existing unit files")
	systemd.Flags().Bool("caddy", false, "also write a caddy.service unit (automatic in managed mode)")
	systemd.Flags().Bool("system", false, "install system-wide units in /etc/systemd/system (requires root)")
	r.AddCommand(systemd)
	return r
}
func (a *App) output(c *cobra.Command, v any) error {
	if a.json {
		return json.NewEncoder(c.OutOrStdout()).Encode(v)
	}
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	_, e = fmt.Fprintln(c.OutOrStdout(), string(b))
	return e
}
func durationOr(raw, def string) time.Duration {
	if raw == "" {
		raw = def
	}
	d, _ := time.ParseDuration(raw)
	return d
}
func (a *App) ServeAuthorization(ctx context.Context) error {
	server := &http.Server{Addr: fmt.Sprintf("%s:%d", a.cfg.Installation.ListenAddress, a.cfg.Installation.ListenPort), Handler: access.New(a.store, a.cfg).Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); _ = server.Shutdown(context.Background()) }()
	return server.ListenAndServe()
}
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if strings.Contains(err.Error(), "invalid configuration") {
		return 2
	}
	if strings.Contains(err.Error(), "verification") {
		return 7
	}
	return 1
}
