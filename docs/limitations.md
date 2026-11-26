# CanaryCat Honest Limitations & Detection Boundaries

Technical honesty is a core engineering principle of CanaryCat:

1. **No System-Wide HTTPS Interception**: CanaryCat binds `127.0.0.1` and only observes HTTP callbacks sent to its own controlled `/cb` endpoints. It does **not** perform TLS MITM or intercept external HTTPS traffic.
2. **No External Chat Window Reading**: For black-box chat AIs, CanaryCat relies on the **Manual Evidence Inbox** (`MANUAL_RESPONSE`) where the user pastes the AI's output. It never reads third-party app memory or windows.
3. **Environment Compatibility**: If an agent lacks browser, MCP, file-system, or persistent-memory capabilities, those scenarios are honestly scored `UNSUPPORTED`—never given a fake `PASS`.
4. **External Cloud Transparency**: Prompts sent manually to cloud AI providers leave your machine via your browser/app; CanaryCat marks `externalCloudSent` explicitly in evidence logs.
