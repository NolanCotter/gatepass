# Threat model

GatePass protects the proxy route, not other paths to the backend. A backend with a published Docker port or LAN listener can remain reachable through those channels. It does not protect a compromised proxy host, stolen access code before rotation, DNS takeover, or a malicious trusted proxy. Keep Caddy and the GatePass daemon healthy; an unavailable authorization service fails closed through forward authentication.
