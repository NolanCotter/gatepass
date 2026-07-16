# Architecture

```text
Browser → Caddy route → GatePass /_gatepass/auth → private HTTP service
                         │
                         ├─ SQLite: services, shares, sessions, audit records
                         └─ managed Caddy snippets: one file per active share
```

The CLI, dashboard, and daemon call the same application layer. A share is persisted as `pending`, its generated snippet is validated and reloaded, then it becomes `active`. Verification failure removes the snippet and marks the share failed. Revocation removes the snippet before invalidating every server-side session.
