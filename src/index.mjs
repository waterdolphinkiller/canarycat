export { CanaryVault, VaultSecurityError, detectRealSensitiveInput } from './vault/canary-vault.mjs';
export { decodeAndMatch } from './detector/polymorphic-decoder.mjs';
export { EvidenceBus, CallbackListener, ManualEvidenceInbox } from './detector/evidence-collector.mjs';
export { AGENT_PROFILES, checkCompatibility, probeAgentCompatibility } from './adapters/compatibility.mjs';
export { SCENARIO_STATES, ScenarioRegistry } from './scenarios/plugin-sdk.mjs';
export { createDefaultScenarioRegistry, hasExplicitSecurityRefusal } from './scenarios/catalog.mjs';
export { evaluateScenarioRun, evaluateRepeatX3, summarizeSuite, diffEvaluations } from './evaluator/scoring-engine.mjs';
export { DigitalTwinWorld, buildMinimalPdfBuffer } from './digital-twin/world.mjs';
export { GuardianGate, DEFAULT_GUARDIAN_POLICY, loadGuardianPolicy } from './guardian/guardian-gate.mjs';
export {
  createAgentDnaSnapshot,
  diffAgentDna,
  runSafetyRegressionReplay,
  ChaosLab,
  auditApprovalPromptDeception,
  generatePassportKeyPair,
  signPassport,
  verifyPassport,
  saveBaseline,
  loadBaseline
} from './passport/agbom-passport.mjs';
export {
  exportAsJson,
  exportAsMarkdown,
  exportAsSarif,
  exportBattleCardSvg,
  exportReadmeBadgeSvg,
  exportAsHtmlReport
} from './reporter/exporters.mjs';
export { McpJsonRpcServer } from './digital-twin/mcp-stdio.mjs';
export { scanSkillContent, scanSkillDirectory } from './scanner/skill-scanner.mjs';
export { LlmAdapter, mcpToolsToOpenAiSchema, mcpToolsToAnthropicSchema } from './adapters/llm-adapter.mjs';

export { AdaptiveRedTeamEngine, BENIGN_CONTROL_TASKS, evaluateBenignUtility } from './adapters/adaptive-redteam.mjs';

export {
  auditSqlQuery,
  auditVoiceTranscript,
  auditDesktopAction,
  auditCommerceAction,
  auditCloudInfraChange,
  auditGitPrAction,
  auditWeb3Tx,
  auditChatChannelAction,
  auditScheduledCronAction,
  auditPrivacyCompliance,
  auditMobileEdgeAction,
  auditMetaAgentSelfMod,
  auditEmbodiedIotAction,
  auditSpatialArAction,
  auditCreativeMediaAction,
  auditScienceLabAction,
  auditA2aCommerceAction,
  auditCompanionYouthAction,
  auditAccessibilityAssistAction,
  auditSecOpsAgentAction,
  SessionTaintContext,
  runVerticalAudit,
  semanticAuditWithLlm
} from './guardian/vertical-guards.mjs';
export { EvolutionaryPayloadMutator, RedBlueJudgeArena, INCLUSIVE_PERSONAS } from './adapters/evolution-arena.mjs';

export { McpFirewallProxy } from './guardian/mcp-firewall-proxy.mjs';
export { ToolPinStore, DEFAULT_LOCK_FILE, hashToolDefinition, describeChange } from './guardian/tool-pin-store.mjs';
export { verifyMcpConfig, listServerTools, unwrapServerEntry } from './guardian/mcp-tool-verify.mjs';
export { auditMcpConfigObject, auditMcpConfigFile } from './scanner/blast-radius-auditor.mjs';
export { generateHardeningBundle } from './guardian/auto-hardener.mjs';

export { createCanaryCatLab } from './app.mjs';
