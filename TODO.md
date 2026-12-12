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
- [x] Interactive share creation wizard in the TUI (`c`): service/hostname/expiry/devices prompts, review step, and app-layer delegation through the same prepare/activate path as the CLI `--approve` flow; unit-tested model driving.
- [x] System-level systemd installation (`gatepass install systemd --system`): `gatepass.service` (+ managed-mode `caddy.service`) written to `/etc/systemd/system` with `WantedBy=multi-user.target`, early `run with sudo` refusal when euid != 0. Generation, refusal, and staging paths tested; nothing is written to `/etc` in tests.
- [x] Repeatable live route harness (`scripts/e2e-route.sh`): host-network Caddy container, `docker exec` validate/adapt wrapper, real daemon, create/verify/revoke/cleanup. Passing live.
- [ ] Remaining: applying the generated units is operator-side (`systemctl --user enable`, or `sudo systemctl enable` for `--system`); there is no in-product activation. Next actions: add a `--enable` variant that shells out to `systemctl` only when explicitly requested, and non-systemd backends (launchd, OpenRC) if the deployment target needs them.
