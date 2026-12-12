# GatePass implementation status

- [x] Foundation: Cobra CLI, typed YAML config, SQLite WAL migrations, audit records, Bubble Tea dashboard.
- [x] Caddy vertical slice: per-share snippets, Caddy validation/reload, local forward-auth endpoint, access codes, sessions, manual revocation, expiration daemon.
- [x] Controls: CIDR allow list, trusted-proxy handling, rate lockout, maximum uses/devices, credential rotation, session revocation.
- [x] Docker Engine API label/network/health discovery over the unix socket (`internal/discovery`), with mock-transport tests and a live `-tags e2e` check against a real Engine API. Read-only: discovery exposes no services.
- [x] Caddy JSON API client (ping/config/load), SQLite backup/restore/verify, and doctor/repair diagnostics — including share-hostname DNS resolution checks.
- [ ] Managed Caddy installation, full route HTTP verification, service-manager installers, support bundles, and full-screen workflow views.
- [ ] Docker end-to-end suite for the full gateway route path. `go test ./...` and the live discovery e2e run in this workspace now; the remaining blocker is a Caddy binary/container for route-level verification (not installed here).
