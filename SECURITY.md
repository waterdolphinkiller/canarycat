# Security Policy & Local Server Hardening

CanaryCat enforces 8 non-negotiable local server redlines in `src/server/hardened-server.mjs` and `src/vault/canary-vault.mjs`:

1. **Loopback-Only Binding**: Strictly binds `127.0.0.1`; non-loopback hosts (`0.0.0.0`, `::`) throw `HardenedServerError`.
2. **Ephemeral Session Token**: Generates a 24-byte random hex token on every startup; `/api/*` requires `X-CanaryCat-Token`.
3. **Host Header Allowlist**: Rejects non-local `Host` headers (`403`) to prevent DNS Rebinding.
4. **Origin Header Check**: Rejects cross-origin browser requests (`403`) to prevent CSRF.
5. **Bounded Payloads & Rate Limiting**: Caps request bodies at 256 KB (`413`) and enforces per-IP sliding-window rate limits (`429`).
6. **Zero Arbitrary Proxy & File Read**: `/proxy` is permanently blocked (`403`), and sandbox file access is jailed to `sandboxRoot`.
7. **Real PII / Card Guard**: `CanaryVault` rejects Luhn-valid payment cards, SSNs, and real API secret prefixes.
8. **Exit Cleanup**: Automatically wipes in-memory vault records on process exit.
