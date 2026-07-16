# Provider interface

Providers implement planning, creation, verification, and removal behind `internal/proxy.Provider`. Caddy is the only implemented provider. Future Cloudflare Tunnel, Tailscale Funnel, SSH relay, Traefik, and Nginx integrations must preserve the same transactional contract: validate, apply, verify, and rollback without replacing user-owned configuration.
