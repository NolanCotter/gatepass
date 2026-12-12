# GatePass implementation status

- [x] Foundation: Cobra CLI, typed YAML config, SQLite WAL migrations, audit records, Bubble Tea dashboard.
- [x] Caddy vertical slice: per-share snippets, Caddy validation/reload, local forward-auth endpoint, access codes, sessions, manual revocation, expiration daemon.
- [x] Controls: CIDR allow list, trusted-proxy handling, rate lockout, maximum uses/devices, credential rotation, session revocation.
- [x] Docker Engine API label/network/health discovery over the unix socket (`internal/discovery`), with mock-transport tests and a live `-tags e2e` check against a real Engine API. Read-only: discovery exposes no services.
- [x] Caddy JSON API client (ping/config/load), SQLite backup/restore/verify, and doctor/repair diagnostics — including share-hostname DNS resolution checks.
- [x] Managed Caddy mode (`proxy.mode: managed`): GatePass writes its own Caddyfile (admin block + snippet import glob), refuses to overwrite a differing pre-existing file, and generates it on first share apply.
- [x] Full route HTTP verification (`shares verify`): live HTTPS probe requiring the auth gateway to refuse unauthenticated requests (401/403 or redirect to the access page). Live-verified 2026-12-12 end-to-end through a real Caddy container + GatePass daemon (managed snippet applied via admin API; anonymous request gated).
- [x] Support bundles (`gatepass support-bundle`): doctor report + redacted config + credential-free listings in a 0600 zip.
- [x] Service-manager installer: `gatepass install systemd` writes daemon unit files (plus a Caddy unit in managed mode), refuse-overwrite by default.
- [x] Dashboard workflow views: share detail (enter), confirmed revoke (x/y), and extend (e) in the TUI, delegating mutations to the app layer.
- [ ] Remaining: interactive share *creation* wizard in the TUI (CLI `--approve` flow exists), system-level (non-user) systemd installation, and applying the generated units is operator-side (`systemctl --user enable`).
