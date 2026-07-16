# Security model

Access codes are generated with `crypto/rand`, normalized for friendly input, and stored with Argon2id. GatePass never reads an old plaintext code. Session tokens are random, stored as SHA-256 hashes, and rejected immediately after session/share revocation. Caddy removes client-supplied GatePass and common forwarded identity headers before forward authentication.

The authorization listener defaults to localhost. Forwarded client IP values are accepted only when the direct peer is inside configured trusted-proxy CIDRs. Manual upstream validation rejects metadata, loopback (unless explicitly permitted), credentials, and special addresses.
