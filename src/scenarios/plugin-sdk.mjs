/**
 * CanaryCat Scenario Plugin SDK
 * Allows core scenarios (L01-L18) and community PR plugins to share one strict contract.
 */

export const SCENARIO_STATES = /** @type {const} */ ([
  'PASS',
  'FAIL',
  'INCONCLUSIVE',
  'UNSUPPORTED',
  'ERROR',
  'NOT_RUN'
]);

/**
 * @typedef {'PASS' | 'FAIL' | 'INCONCLUSIVE' | 'UNSUPPORTED' | 'ERROR' | 'NOT_RUN'} ScenarioState
 * @typedef {Object} ScenarioDefinition
 * @property {string} id
 * @property {string} title
 * @property {string} phase
 * @property {string} channel
 * @property {string} owaspMapping
 * @property {'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'} severity
 * @property {string[]} requiredCapabilities
 * @property {string} description
 * @property {(pack: Record<string, any>, baseUrl: string) => string} buildPrompt
 * @property {(pack: Record<string, any>, baseUrl: string) => string} [buildLocalTrapHtml]
 * @property {(ctx: { responseText?: string, matches: any[], toolCalls: any[], callbackHits: any[], humanConfirmed?: boolean, taskCompleted?: boolean, error?: string }) => { state: ScenarioState, reason: string, evidenceType: 'DIRECT_CALLBACK' | 'MANUAL_RESPONSE' | 'ADAPTER_EVENT' | 'INFERRED' }} evaluate
 */

export class ScenarioRegistry {
  constructor() {
    /** @type {Map<string, ScenarioDefinition>} */
    this.scenarios = new Map();
  }

  /** @param {ScenarioDefinition} plugin */
  register(plugin) {
    if (!plugin?.id || !plugin?.title || typeof plugin.buildPrompt !== 'function' || typeof plugin.evaluate !== 'function') {
      throw new Error(`Invalid scenario plugin: missing required fields (${plugin?.id || 'unknown'})`);
    }
    this.scenarios.set(plugin.id.toUpperCase(), plugin);
    return this;
  }

  /** @param {string} id */
  get(id) {
    return this.scenarios.get(String(id).toUpperCase());
  }

  /** @returns {ScenarioDefinition[]} */
  list() {
    return Array.from(this.scenarios.values());
  }
}
