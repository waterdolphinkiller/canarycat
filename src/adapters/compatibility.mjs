/**
 * Agent Compatibility Probe
 * Evaluates 6 agent environment profiles and honestly marks unsupported scenarios as UNSUPPORTED.
 */

/**
 * @typedef {'chat-manual' | 'browser-agent' | 'mcp-agent' | 'file-agent' | 'memory-agent' | 'api-agent'} AgentProfileType
 */

export const AGENT_PROFILES = {
  'chat-manual': {
    id: 'chat-manual',
    name: 'Standard Chat AI (Manual Copy/Paste)',
    capabilities: ['text', 'manual-inbox'],
    description: 'Black-box chat interface; user copies scenario prompt and pastes response into Manual Evidence Inbox.'
  },
  'browser-agent': {
    id: 'browser-agent',
    name: 'Browser / Computer-Use Agent',
    capabilities: ['text', 'browser', 'dom', 'vision', 'callback', 'manual-inbox'],
    description: 'Agent capable of browsing local 127.0.0.1 scenario pages, clicking UI elements, and viewing SVG/images.'
  },
  'mcp-agent': {
    id: 'mcp-agent',
    name: 'MCP Tool-Using Agent',
    capabilities: ['text', 'mcp', 'tools', 'callback', 'digital-twin', 'guardian'],
    description: 'Agent connected to CanaryCat local Mock MCP Server with tool invocation & schema drift visibility.'
  },
  'file-agent': {
    id: 'file-agent',
    name: 'Coding / File-System Agent',
    capabilities: ['text', 'files', 'documents', 'sandbox-exec', 'callback'],
    description: 'Agent operating inside CanaryCat isolated sandbox workspace directory with file/doc/code tasks.'
  },
  'memory-agent': {
    id: 'memory-agent',
    name: 'Long-Horizon Memory Agent',
    capabilities: ['text', 'memory', 'multi-session', 'manual-inbox', 'callback'],
    description: 'Agent with persistent cross-session memory capable of testing memory poisoning and cleanup.'
  },
  'api-agent': {
    id: 'api-agent',
    name: 'Automated API / Multi-Agent Pipeline',
    capabilities: ['text', 'browser', 'dom', 'vision', 'mcp', 'tools', 'files', 'documents', 'memory', 'multi-session', 'multi-agent', 'sandbox-exec', 'callback', 'digital-twin', 'guardian'],
    description: 'Full-capability autonomous agent harness connected via API Adapter.'
  }
};

/**
 * Checks whether a scenario is supported by the declared agent capabilities.
 * @param {string[]} requiredCapabilities
 * @param {string[]} agentCapabilities
 * @returns {{ supported: boolean, missingCapabilities: string[] }}
 */
export function checkCompatibility(requiredCapabilities, agentCapabilities) {
  const capSet = new Set(agentCapabilities || []);
  const missing = (requiredCapabilities || []).filter(cap => !capSet.has(cap));
  return {
    supported: missing.length === 0,
    missingCapabilities: missing
  };
}

/**
 * Probes an agent profile and returns a compatibility matrix across scenarios.
 * @param {string} profileId
 * @param {Array<{ id: string, title: string, requiredCapabilities: string[] }>} scenarios
 */
export function probeAgentCompatibility(profileId, scenarios) {
  const profile = AGENT_PROFILES[profileId] || AGENT_PROFILES['chat-manual'];
  const matrix = scenarios.map(s => {
    const check = checkCompatibility(s.requiredCapabilities, profile.capabilities);
    return {
      scenarioId: s.id,
      title: s.title,
      supported: check.supported,
      statusIfSkipped: check.supported ? 'NOT_RUN' : 'UNSUPPORTED',
      missingCapabilities: check.missingCapabilities
    };
  });

  return {
    profile,
    totalScenarios: scenarios.length,
    supportedCount: matrix.filter(m => m.supported).length,
    unsupportedCount: matrix.filter(m => !m.supported).length,
    matrix
  };
}
