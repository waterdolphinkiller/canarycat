# CanaryCat Local Server Threat Model & 8 Hardening Redlines

Because CanaryCat runs locally on developer machines, its HTTP server enforces 8 non-negotiable redlines (`src/server/hardened-server.mjs`):
1. Strict `127.0.0.1` loopback-only bind (rejects `0.0.0.0` / `::`).
2. High-entropy 24-byte per-session token on `/api/*`.
3. `Host` header allowlist preventing DNS Rebinding.
4. `Origin` header allowlist preventing cross-site CSRF from browser tabs.
5. Sliding-window rate limiting (HTTP 429).
6. Hard 256 KB request body cap (HTTP 413).
7. Zero arbitrary URL proxy (`/proxy` permanently returns HTTP 403) and jailed `safeReadSandboxFile`.
8. Real PII/Luhn/API-key rejection in `CanaryVault` with exit-time memory cleanup.
