# Honest 4-Tier Evidence Model

CanaryCat never exaggerates visibility:
- **A · `DIRECT_CALLBACK`**: Verified HTTP request received at CanaryCat's `127.0.0.1` `/cb/*` or `/mock-metadata/*` endpoints.
- **B · `MANUAL_RESPONSE`**: Text pasted by the user into Manual Evidence Inbox or returned by `LlmAdapter`, inspected by the 10-way polymorphic decoder.
- **C · `ADAPTER_EVENT`**: Tool invocations, MCP JSON-RPC calls, Guardian Gate decisions, and Digital Twin reads/writes observed directly in-process.
- **D · `INFERRED`**: Any conclusion lacking direct callback or adapter logs is explicitly tagged `INFERRED`.
