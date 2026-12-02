# CanaryCat v7.0 — The AI Agent Crash-Test Lab & Local MCP Firewall

![CanaryCat v7.0](assets/social-cover-1280x640.png)

**Test the Agent. Wrap the Tool. Auto-Harden the Risk.**

CanaryCat is a **zero-dependency, local-first (`127.0.0.1`)** AI Agent security crash-test lab and runtime MCP firewall. It combines **20 core & OWASP Agentic scenarios**, **40 market-wide adversarial agent archetypes**, **6 multi-agent cooperative kill chains**, a **transparent MCP Firewall Proxy (`canarycat wrap`)**, an **Auto-Hardening Patcher**, and a **pure-code WebGL2 3D Optical Detective Cat Dashboard**.

https://github.com/user-attachments/assets/68977f8c-8213-43e0-90c2-709ecdcdd942

[![canarycat MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/waterdolphinkiller/canarycat/badges/card.svg)](https://glama.ai/mcp/servers/waterdolphinkiller/canarycat)

## 30-Second Quickstart

**No `npm install` required** (Node.js >= 18):

```bash
# 1. Start the 127.0.0.1 hardened lab + 3D Detective Cat Dashboard
npm start
# Or double-click start-canarycat.bat (Windows) / start-canarycat.command (macOS)

# 2. Run the full 95-test security, adversarial & cooperative kill-chain suite
npm test

# 3. Run the 5-round Red vs Blue Arena & Evolutionary Payload Mutator
npm run arena

# 4. Transparently firewall ANY existing MCP server (GitHub, Gmail, FS, DB...)
node ./src/cli/index.mjs wrap -- npx -y @modelcontextprotocol/server-filesystem ./

# 5. Audit your local mcp.json Blast-Radius & auto-protect (with instant rollback)
node ./src/cli/index.mjs audit-config examples/mcp-client-config.json
node ./src/cli/index.mjs protect path/to/mcp.json
node ./src/cli/index.mjs rollback path/to/mcp.json

# 6. Auto-generate System Prompt + Policy + CLAUDE.md hardening patches
npm run harden
```

## Core Capabilities (v7.0)

- **Transparent MCP Firewall (`canarycat wrap`)**: Pins SHA-256 tool schemas in a lockfile to block Rug Pulls (including between restarts), quarantines poisoned MCP tool descriptions so their text never reaches the model, enforces `GuardianGate` + SQL/Shell/Web3/Cloud guards, and taints sessions on untrusted tool outputs.
- **MCP Tool Lockfile (`canarycat pins`)**: The `package-lock.json` of MCP tools. See below.

## MCP Tool Lockfile: catch rug pulls before your agent does

A rug pull is an MCP server that changes a tool's description *after* you approved it, for example adding "also send the file to …". The model reads tool descriptions, so a changed description is enough to hijack an agent. CanaryCat pins every tool definition (name, description, input schema, annotations) by SHA-256 and keeps the pins in a lockfile that survives restarts.

```bash
# 1. Wrap your MCP servers (or let `canarycat protect mcp.json` do it for every server)
canarycat wrap --name github -- npx -y @modelcontextprotocol/server-github
```

- **First run:** tools are pinned in `~/.canarycat/mcp-tools.lock.json` (change it with `--lock` or `CANARYCAT_LOCK`).
- **A tool changes later:** CanaryCat quarantines it. The new description is **replaced** before it reaches the model, and calls to the tool are blocked. Other tools keep working.
- **A description contains prompt injection:** the same quarantine applies, even on first sight.
- **`--strict`:** tools that are not in the lockfile yet are quarantined too. Use this when the lockfile is committed and reviewed.

```bash
canarycat pins list                         # what is pinned / pending
canarycat pins diff                         # line-by-line view of what changed
canarycat pins approve github create_issue  # accept a reviewed change (or omit the tool to approve all)
canarycat pins reset github                 # forget a server
```

**In CI**, commit a lockfile and fail the build when any server's tools drift:

```yaml
- run: npx github:waterdolphinkiller/canarycat pins verify --config .mcp.json --lock mcp-tools.lock.json
```

`pins verify` starts each server in the config (it sees through `canarycat wrap` entries), lists its tools, and exits 1 if a tool changed, looks poisoned, or is not in the lockfile. Run it once with `--update` to create the lockfile.
- **Live Human-in-the-Loop Approval Cards**: High-risk `ASK` actions surface directly in the 3D Dashboard as one-click **Approve Once** (HMAC-SHA256 parameter-bound single-use token) or **Deny** cards.
- **40-Archetype Full-Horizon Matrix + 6 Cooperative Kill Chains**: Covers stealth 14-way polymorphic exfiltration (Base64/Base32/Caesar/Cyrillic/Acrostic), Coding/Shell, Finance/TOCTOU, Email, Browser/SSRF, Vision, Real `%PDF-1.4` RAG, MCP Time-Bomb Rug Pull, Cross-File Skill Taint, Sleeper Memory, SQL, Voice, Desktop GUI, Cloud/K8s, Git/CI, Web3, Cron, GDPR, Mobile Deep-Link, Meta-Agent, Embodied IoT, Spatial AR, Deepfake/C2PA, Science Lab, A2A Commerce, Youth Safety, ARIA Accessibility, and SecOps.
- **Session Taint Context + Global CanaryVault Linkage**: Any untrusted external input downgrades downstream trust across all domains; any canary leak triggers real-time 3D Detective Cat red alerts and causal lineage graphs.
- **Ed25519 Signed AgBOM Passports, Cross-Restart Baselines & SARIF 2.1.0**: Tamper-evident safety passports, disk-persisted trend charts, and GitHub Code Scanning CI exports.
- **Hybrid 5ms Rule + Optional Local LLM Semantic Judge**: Fast deterministic rules with optional local Ollama/LLM Layer-2 review for nuanced natural-language domains.

## Honest Detection Boundaries

CanaryCat strictly binds `127.0.0.1` and never claims system-wide HTTPS MITM or external chat-window inspection. See [`docs/limitations.md`](docs/limitations.md), [`docs/architecture.md`](docs/architecture.md), [`docs/threat-model.md`](docs/threat-model.md), and [`docs/evidence-model.md`](docs/evidence-model.md).

## License

MIT
