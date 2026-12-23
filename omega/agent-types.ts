import type {
  ApplyPatchResult,
  DiffInspectionResult,
  RemediationEnvironmentCheck,
  SonarRescanResult,
  Stage4ErrorCode,
  TestVerificationResult,
  TirionExecutionReceipt,
  VerificationGateDecision
} from "./remediation-types.js";
import type { SonarQubeAlertStatus, SonarQubeFinding, SonarQubeQualityGateResult } from "./sonarqube-types.js";
import type { OllamaCallReceipt, RiskAnalystReport } from "./risk-types.js";
import type { CommandReceipt, Stage1AuditReport } from "./types.js";
import type { SonarQubeAuditReport } from "./sonarqube-types.js";

export const AGENT_WORKFLOW_ID = "nightwatch-autonomous-agent";
export const AGENT_APPROVAL_ID = "agent_remediation_approval";
export const AGENT_TASK_STATE_SCHEMA = "nightwatch.agent-task-state/v1";
export const AGENT_REPORT_SCHEMA = "nightwatch.agent-report/v1";

export type AgentTaskStepName =
  | "repo_inspect"
  | "sonar_and_risk"
  | "run_target_tests"
  | "propose_remediations"
  | "tirion_remediation"
  | "human_approval"
  | "finalize";

export type AgentTaskStatus =
  | "running"
  | "waiting_approval"
  | "interrupted"
  | "failed"
  | "completed";

export type AgentStepStatus =
  | "pending"
  | "running"
  | "completed"
  | "skipped"
  | "waiting_approval"
  | "failed"
  | "interrupted";

export interface AgentExecutionLogEntry {
  readonly timestamp: string;
  readonly level: "info" | "warn" | "error";
  readonly step: AgentTaskStepName | "agent";
  readonly message: string;
}

export interface AgentStepState {
  readonly status: AgentStepStatus;
  readonly startedAt: string | null;
  readonly endedAt: string | null;
  readonly durationMs: number | null;
  readonly summary: string | null;
  readonly error?: string;
}

export interface AgentTaskState {
  readonly schemaVersion: typeof AGENT_TASK_STATE_SCHEMA;
  readonly taskId: string;
  readonly workflowId: typeof AGENT_WORKFLOW_ID;
  readonly status: AgentTaskStatus;
  readonly config: {
    readonly targetRepoPath: string;
    readonly sonarProjectKey: string;
    readonly sonarBranch: string;
    readonly stage2ReportPath: string | null;
    readonly ollamaModel: string;
    readonly allowHostTests: boolean;
    readonly enableTirion: boolean;
    readonly remediateFindingKeys: readonly string[];
    readonly cloneRoot: string | null;
    readonly allowedPathPrefixes: readonly string[];
    readonly storePath: string;
    readonly runsDir: string;
  };
  readonly omegaRunId: string | null;
  readonly resumedFromRunId: string | null;
  readonly checkpointIds: readonly string[];
  readonly currentStep: AgentTaskStepName | null;
  readonly completedSteps: readonly AgentTaskStepName[];
  readonly approvalRequired: boolean;
  readonly proposalDigestSha256: string | null;
  readonly stage4RunId: string | null;
  readonly stage4ApprovalRequired: boolean;
  readonly stage4BaseSha: string | null;
  readonly stage4PatchSha256: string | null;
  readonly stage4Status: AgentTirionRemediationStatus | null;
  readonly approvalDecision: "approve" | "reject" | null;
  readonly evidenceFilePath: string | null;
  readonly startedAt: string;
  readonly updatedAt: string;
  readonly endedAt: string | null;
  readonly error: string | null;
  readonly steps: Readonly<Record<AgentTaskStepName, AgentStepState>>;
  readonly logs: readonly AgentExecutionLogEntry[];
}

export interface RemediationProposal {
  readonly classification: "advisory_proposal";
  readonly authoritative: false;
  readonly requiresHumanApproval: true;
  readonly codeModified: false;
  readonly findingKey: string;
  readonly rule: string;
  readonly filePath: string;
  readonly line: number | null;
  readonly title: string;
  readonly rootCause: string;
  readonly proposedFixSummary: string;
  readonly verificationSteps: readonly string[];
  readonly risks: string;
  readonly confidence: number;
}

export interface RemediationProposalFailure {
  readonly findingKey: string;
  readonly errorCode:
    | "ollama_unavailable"
    | "model_not_found"
    | "timeout"
    | "malformed_model_output"
    | "schema_validation_failed"
    | "http_error"
    | "network_error";
  readonly error: string;
}

export interface AgentTargetTestResult {
  readonly status: "passed" | "failed" | "skipped_opt_in_required" | "not_applicable" | "error";
  readonly passed: boolean | null;
  readonly reason: string;
  readonly command?: CommandReceipt;
  readonly stdoutPreview?: string;
  readonly stderrPreview?: string;
}

export interface AgentProposalsResult {
  readonly status: "succeeded" | "ollama_unavailable" | "completed_with_errors" | "skipped_no_findings";
  readonly model: string;
  readonly baseUrl: string;
  readonly proposalDigestSha256: string;
  readonly proposals: readonly RemediationProposal[];
  readonly failures: readonly RemediationProposalFailure[];
  readonly receipts: readonly OllamaCallReceipt[];
}

export interface AgentSonarAndRiskResult {
  readonly status: "completed" | "not_connected" | "ollama_unavailable" | "completed_with_errors";
  readonly source: "stage2_report_file" | "sonarcloud_live";
  readonly projectKey: string;
  readonly sonarReport: SonarQubeAuditReport | null;
  readonly riskReport: RiskAnalystReport | null;
  readonly originalFindings: readonly SonarQubeFinding[];
  readonly qualityGate: SonarQubeQualityGateResult | null;
  readonly qualityGateAlertStatus: SonarQubeAlertStatus | null;
  readonly notes: readonly string[];
}

export type AgentTirionRemediationStatus =
  | "disabled"
  | "waiting_approval"
  | "applied_pending_commit"
  | "rejected_by_human"
  | "rejected_by_verification"
  | "sandbox_unavailable"
  | "telemetry_not_disabled"
  | "apply_failed"
  | "failed";

export interface AgentTirionRemediationResult {
  readonly enabled: boolean;
  readonly status: AgentTirionRemediationStatus;
  readonly delegatedWorkflowId: "nightwatch-stage4-remediation";
  readonly isolationMode: "independent_git_clone";
  readonly usesGitWorktree: false;
  readonly stage4RunId: string | null;
  readonly stage4EvidenceFilePath: string | null;
  readonly stage2InputPath: string | null;
  readonly stage3InputPath: string | null;
  readonly selectedFindingKeys: readonly string[];
  readonly allowedPathPrefixes: readonly string[];
  readonly baseSha: string | null;
  readonly patchSha256: string | null;
  readonly patchPath: string | null;
  readonly changedFiles: readonly string[];
  readonly diffStat: string | null;
  readonly approvalRequired: boolean;
  readonly applied: boolean;
  readonly gitSideEffects: {
    readonly committed: false;
    readonly merged: false;
    readonly pushed: false;
  };
  readonly environment?: RemediationEnvironmentCheck;
  readonly tirion?: TirionExecutionReceipt;
  readonly diff?: DiffInspectionResult;
  readonly testVerification?: TestVerificationResult;
  readonly sonarqubeRescan?: SonarRescanResult;
  readonly verificationGate?: VerificationGateDecision;
  readonly applyResult?: ApplyPatchResult;
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export interface NightWatchAgentReport {
  readonly schemaVersion: typeof AGENT_REPORT_SCHEMA;
  readonly taskId: string;
  readonly generatedAt: string;
  readonly targetRepoPath: string;
  readonly projectKey: string;
  readonly qualityGatePreservedVerbatim: true;
  readonly approval: {
    readonly required: true;
    readonly approvalId: typeof AGENT_APPROVAL_ID;
    readonly decision: "approve" | "reject";
    readonly proposalDigestSha256: string;
    readonly approvedBaseSha?: string;
    readonly approvedPatchSha256?: string;
    readonly reviewer?: string;
    readonly reason?: string;
  };
  readonly sideEffects: {
    readonly codeModified: boolean;
    readonly committed: false;
    readonly merged: false;
    readonly pushed: false;
    readonly note: string;
  };
  readonly inspection: Stage1AuditReport;
  readonly sonarAndRisk: AgentSonarAndRiskResult;
  readonly tests: AgentTargetTestResult;
  readonly proposals: AgentProposalsResult;
  readonly tirionRemediation: AgentTirionRemediationResult;
}

/**
 * JSON Schema passed to Ollama's constrained decoding for safe, read-only remediation proposals.
 * Excludes findingKey, filePath, rule, and line — those are attached deterministically in trusted code.
 */
export const REMEDIATION_PROPOSAL_JSON_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: [
    "title",
    "rootCause",
    "proposedFixSummary",
    "verificationSteps",
    "risks",
    "requiresHumanApproval",
    "confidence"
  ],
  properties: {
    title: { type: "string", minLength: 8 },
    rootCause: { type: "string", minLength: 16 },
    proposedFixSummary: { type: "string", minLength: 16 },
    verificationSteps: {
      type: "array",
      minItems: 1,
      maxItems: 6,
      items: { type: "string", minLength: 5 }
    },
    risks: { type: "string", minLength: 8 },
    requiresHumanApproval: { type: "boolean" },
    confidence: { type: "number", minimum: 0, maximum: 1 }
  }
} as const;

const ALLOWED_PROPOSAL_FIELDS = new Set([
  "title",
  "rootCause",
  "proposedFixSummary",
  "verificationSteps",
  "risks",
  "requiresHumanApproval",
  "confidence"
]);

export function validateRemediationProposalOutput(
  rawText: string,
  finding: SonarQubeFinding
): RemediationProposal {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error("Proposal model returned an empty response.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error("Proposal model output is not valid JSON.");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Proposal model output must be a JSON object.");
  }

  const obj = parsed as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_PROPOSAL_FIELDS.has(key)) {
      throw new Error(`Unexpected field "${key}" in remediation proposal output.`);
    }
  }

  const requireNonEmptyString = (field: string, minLen: number): string => {
    const val = obj[field];
    if (typeof val !== "string" || val.trim().length < minLen) {
      throw new Error(`Proposal field "${field}" must be a string of at least ${minLen} characters.`);
    }
    return val.trim();
  };

  const title = requireNonEmptyString("title", 8);
  const rootCause = requireNonEmptyString("rootCause", 16);
  const proposedFixSummary = requireNonEmptyString("proposedFixSummary", 16);
  const risks = requireNonEmptyString("risks", 8);

  if (obj.requiresHumanApproval !== true) {
    throw new Error('Proposal field "requiresHumanApproval" must be strictly true.');
  }

  if (typeof obj.confidence !== "number" || !Number.isFinite(obj.confidence)) {
    throw new Error('Proposal field "confidence" must be a finite number.');
  }
  if (obj.confidence < 0 || obj.confidence >= 1) {
    throw new Error('Proposal field "confidence" must be in [0, 1); 1.0 is rejected without source-code verification.');
  }

  if (!Array.isArray(obj.verificationSteps) || obj.verificationSteps.length < 1 || obj.verificationSteps.length > 6) {
    throw new Error('Proposal field "verificationSteps" must be an array of 1 to 6 strings.');
  }
  const verificationSteps: string[] = [];
  for (const step of obj.verificationSteps) {
    if (typeof step !== "string" || step.trim().length < 5) {
      throw new Error('Each item in "verificationSteps" must be a string of at least 5 characters.');
    }
    verificationSteps.push(step.trim());
  }

  return {
    classification: "advisory_proposal",
    authoritative: false,
    requiresHumanApproval: true,
    codeModified: false,
    findingKey: finding.key,
    rule: finding.rule,
    filePath: finding.filePath,
    line: finding.line,
    title,
    rootCause,
    proposedFixSummary,
    verificationSteps,
    risks,
    confidence: obj.confidence
  };
}
