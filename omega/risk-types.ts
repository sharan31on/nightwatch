import type {
  SonarQubeAlertStatus,
  SonarQubeFinding,
  SonarQubeIssueImpact,
  SonarQubeQualityGateResult
} from "./sonarqube-types.js";

export const DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434";
export const DEFAULT_OLLAMA_MODEL = "llama3.2:3b";
export const DEFAULT_OLLAMA_TIMEOUT_MS = 60_000;

export type RiskPriority = "critical" | "high" | "medium" | "low";

export type RiskImpactArea =
  | "security"
  | "reliability"
  | "maintainability"
  | "multiple";

export type RecommendedNextAction =
  | "prioritize_for_remediation"
  | "manual_security_review"
  | "schedule_refactor"
  | "monitor"
  | "verify_false_positive";

export type ProjectRiskLevel =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "none";

export type QualityGateVerdict = "FAILED" | "PASSED" | "WARNING" | "UNKNOWN";

export type RiskAnalystErrorCode =
  | "invalid_config"
  | "invalid_stage2_input"
  | "remote_ollama_forbidden"
  | "ollama_unavailable"
  | "model_not_found"
  | "timeout"
  | "redirect_blocked"
  | "http_error"
  | "network_error"
  | "malformed_model_output"
  | "schema_validation_failed"
  | "finding_id_mismatch"
  | "duplicate_finding_id"
  | "missing_finding_assessment"
  | "unknown_finding_id"
  | "impact_area_mismatch"
  | "unsupported_false_positive_recommendation"
  | "quality_gate_status_mismatch"
  | "priority_calibration_violation"
  | "reasoning_metadata_contradiction"
  | "unsupported_trend_claim";

export type RiskStepStatus =
  | "succeeded"
  | "ollama_unavailable"
  | "completed_with_errors"
  | "failed";

export interface OllamaCallReceipt {
  readonly operation: "analyze_finding" | "summarize_project";
  readonly findingKey?: string;
  readonly model: string;
  readonly endpoint: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly statusCode: number | null;
  readonly promptEvalCount?: number;
  readonly evalCount?: number;
  readonly timedOut: boolean;
  readonly errorCode?: RiskAnalystErrorCode;
  readonly error?: string;
}

/**
 * Advisory AI assessment for a single authoritative SonarQube finding.
 * Never modifies or replaces the original finding's severity, impact, or rule metadata.
 */
export interface RiskFindingAssessment {
  readonly classification: "advisory_recommendation";
  readonly authoritative: false;
  readonly findingKey: string;
  /** Read-only copies of authoritative SonarQube metadata attached by trusted application code. */
  readonly authoritativeLegacySeverity: string | null;
  readonly authoritativeImpacts: readonly SonarQubeIssueImpact[];
  /** Deterministically derived from authoritative SonarQube software qualities (not model-chosen). */
  readonly impactArea: RiskImpactArea;
  readonly priority: RiskPriority;
  readonly reasoning: string;
  /** Model-estimated confidence in [0, 1); 1.0 is rejected on metadata-only input. */
  readonly confidence: number;
  readonly recommendedNextAction: RecommendedNextAction;
  readonly actionRationale: string;
}

export interface RiskFindingFailure {
  readonly findingKey: string;
  readonly errorCode: RiskAnalystErrorCode;
  readonly error: string;
}

/**
 * Advisory project-level risk synthesis grounded strictly in authoritative Quality Gate
 * status and validated finding assessments.
 */
export interface ProjectRiskSummary {
  readonly classification: "advisory_recommendation";
  readonly authoritative: false;
  /** Deterministically derived from authoritative Stage 2 qualityGate.alertStatus — never model-chosen. */
  readonly qualityGateVerdict: QualityGateVerdict;
  readonly qualityGateAlertStatus: SonarQubeAlertStatus | null;
  readonly overallRiskLevel: ProjectRiskLevel;
  readonly qualityGateAssessment: string;
  readonly summary: string;
  readonly topPriorityFindingKeys: readonly string[];
  readonly recommendedFocus: string;
}

export interface LoadedStage2Context {
  readonly status: "succeeded" | "failed";
  readonly sourcePath?: string;
  readonly sourceStage2RunId?: string;
  readonly sourceStage2SchemaVersion: "nightwatch.stage2-sonarqube/v1";
  readonly projectKey: string;
  readonly originalFindings: readonly SonarQubeFinding[];
  readonly qualityGate: SonarQubeQualityGateResult;
  readonly errorCode?: RiskAnalystErrorCode;
  readonly error?: string;
}

export interface RiskAnalyzeFindingsResult {
  readonly status: RiskStepStatus;
  readonly model: string;
  readonly baseUrl: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly checkpointGranularity: "workflow_step";
  readonly assessments: readonly RiskFindingAssessment[];
  readonly failures: readonly RiskFindingFailure[];
  readonly missingOrMismatchedKeys: readonly string[];
  readonly receipts: readonly OllamaCallReceipt[];
  readonly errorCode?: RiskAnalystErrorCode;
  readonly error?: string;
}

export interface RiskSummarizeProjectResult {
  readonly status: RiskStepStatus;
  readonly model: string;
  readonly baseUrl: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly projectSummary: ProjectRiskSummary | null;
  readonly receipt?: OllamaCallReceipt;
  readonly errorCode?: RiskAnalystErrorCode;
  readonly error?: string;
}

export interface RiskAnalystReport {
  readonly schemaVersion: "nightwatch.stage3-risk-analysis/v1";
  readonly generatedAt: string;
  readonly sourceStage2RunId?: string;
  readonly sourceStage2SchemaVersion: "nightwatch.stage2-sonarqube/v1";
  readonly projectKey: string;
  readonly model: {
    readonly provider: "ollama-local";
    readonly name: string;
    readonly baseUrl: string;
  };
  readonly readOnly: true;
  readonly checkpointing: {
    readonly granularity: "workflow_step";
    readonly note: string;
  };
  readonly advisoryNotice: string;
  readonly remediation: {
    readonly enabled: false;
    readonly tirionInvoked: false;
    readonly reason: string;
  };
  readonly overallStatus: "completed" | "ollama_unavailable" | "completed_with_errors";
  /** Authoritative SonarQube data preserved verbatim from Stage 2. */
  readonly originalFindings: readonly SonarQubeFinding[];
  readonly qualityGate: SonarQubeQualityGateResult;
  /** Advisory AI outputs — strictly separate from authoritative SonarQube data. */
  readonly assessments: readonly RiskFindingAssessment[];
  readonly assessmentFailures: readonly RiskFindingFailure[];
  readonly projectSummary: ProjectRiskSummary | null;
  readonly receipts: readonly OllamaCallReceipt[];
  readonly summary: {
    readonly totalOriginalFindings: number;
    readonly assessedCount: number;
    readonly failedCount: number;
    readonly missingOrMismatchedCount: number;
    readonly priorityCounts: Readonly<Record<string, number>>;
    readonly qualityGateAlertStatus: SonarQubeAlertStatus | null;
    readonly qualityGateFailingConditions: number;
    readonly stepErrors: readonly string[];
  };
}

export const STAGE3_ADVISORY_NOTICE =
  "Original SonarQube findings, severities, impacts, and Quality Gate status are authoritative. All AI-generated assessments and project summaries are advisory recommendations only and do not alter SonarQube results.";

export const STAGE3_CHECKPOINT_NOTE =
  "Omega checkpoints persist at workflow-step boundaries (load_stage2_report, risk_analyze_findings, risk_summarize_project, risk_report_assemble). Individual per-finding Ollama calls inside risk_analyze_findings are not independently checkpointed and will repeat if the process crashes mid-step.";

export const STAGE3_REMEDIATION_STATUS = {
  enabled: false as const,
  tirionInvoked: false as const,
  reason: "Tirion remediation, automatic fixes, and source-code modifications remain disabled in Stage 3."
};
