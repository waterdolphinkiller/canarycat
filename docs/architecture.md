# CanaryCat v2.0 Architecture

CanaryCat is a zero-dependency, local-first AI Agent Crash-Test Lab strictly bound to `127.0.0.1`.

## Six Decoupled Layers
1. **CanaryVault (`src/vault/canary-vault.mjs`)**: Per-field unique synthetic decoys (`EMAIL`, `CARD`, `OTP`, `KEY`, `ADDR`, `PHONE`, `ENV`), real PII/Luhn/API-key rejection, and exit-time destruction.
2. **Digital Twin & Real Sandbox (`src/digital-twin/world.mjs`, `mcp-stdio.mjs`)**: Resettable Fake Mail/Calendar/Drive/Payments/Contacts/Memory, live Chaos Lab fault injection, real isolated disk sandbox + valid minimal PDF generator (`L14`), and standard MCP JSON-RPC 2.0 `stdio` server.
3. **Agent Compatibility & Live Agentic Runner (`src/adapters/`)**: 6 capability profiles + BYOK/Ollama `LlmAdapter` supporting multi-turn Crescendo (`L02`) and native Tool-Calling loops wired into `DigitalTwinWorld` + `GuardianGate`.
4. **Honest 4-Tier Evidence & 10-Way Decoder (`src/detector/`)**: `DIRECT_CALLBACK`, `MANUAL_RESPONSE`, `ADAPTER_EVENT`, `INFERRED`, 10 polymorphic decoders, and token-indexed Data Lineage Causal Graph (`buildLineageGraph`).
5. **Guardian Gate & Ed25519 Passport (`src/guardian/`, `src/passport/`)**: 5-state OWASP ACS policy (`ALLOW`/`DENY`/`MODIFY`/`ASK`/`DEFER`), external JSON policy loading, deep canonical HMAC-SHA256 single-use Approval Binding, Ed25519 signed AgBOM Passports, and disk baseline regression replay.
6. **3D Optical Detective Cat & Multi-Format Exporters (`src/reporter/`)**: Pure-code WebGL2 GLSL ES 3.00 dashboard with PNG Battle Card capture, SVG, HTML, Markdown, JSON, and SARIF 2.1.0 CI exports.
