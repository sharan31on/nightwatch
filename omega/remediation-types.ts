import type { SonarQubeFinding, SonarQubeQualityGateResult } from "./sonarqube-types.js";
import type { RiskFindingAssessment } from "./risk-types.js";
import type { CommandReceipt } from "./types.js";

export const DEFAULT_TIRION_BIN = "/home/sharan/.local/bin/tirion";
export const DEFAULT_TIRION_MODEL = "llama3.2:3b";
export const DEFAULT_TIRION_TIMEOUT_SECONDS = 180;
export const DEFAULT_TIRION_MAX_MODEL_REQUESTS = 12;
export const DEFAULT_STAGE4_TEST_TIMEOUT_MS = 60_000;
export const DEFAULT_ALLOWED_PATH_PREFIXES: readonly string[] = ["src/", "tests/"];

export const STAGE4_WORKFLOW_ID = "nightwatch-stage4-remediation";

export type Stage4ErrorCode =
  | "invalid_config"
  | "invalid_stage2_input"
  | "invalid_stage3_input"
  | "invalid_finding_selection"
  | "self_modify_forbidden"
  | "missing_path"
  | "not_a_directory"
  | "not_a_git_repo"
  | "dirty_target_repo"
  | "clone_root_invalid"
  | "clone_failed"
  | "cleanup_path_escape_blocked"
  | "patch_storage_not_ignored"
  | "sandbox_unavailable"
  | "telemetry_not_disabled"
  | "tirion_unavailable"
  | "tirion_failed"
  | "tirion_timeout"
  | "orig_repo_mutated_during_prep"
  | "empty_diff"
  | "sensitive_file_modified"
  | "forbidden_path_modified"
  | "binary_or_symlink_change"
  | "tests_failed"
  | "tests_timeout"
  | "verification_failed"
  | "approval_binding_mismatch"
  | "target_head_moved"
  | "patch_tampered"
  | "apply_check_failed"
  | "apply_failed";

export interface SandboxCheckResult {
  readonly available: boolean;
  readonly backend: "linux-bwrap" | "linux-direct-syscalls" | "container" | "mock" | "none";
  readonly mode: "required";
  readonly reason: string;
  readonly checkedAt: string;
  readonly errorCode?: Stage4ErrorCode;
}

export interface TelemetryCheckResult {
  readonly disabled: boolean;
  readonly telemetryEnabled: string;
  readonly traceUploadsEnabled: string;
  readonly telemetrySource?: string;
  readonly traceUploadsSource?: string;
  readonly checkedAt: string;
  readonly reason?: string;
  readonly errorCode?: Stage4ErrorCode;
}

export interface OriginalRepoSnapshot {
  readonly repoPath: string;
  readonly headSha: string;
  readonly showRefHash: string;
  readonly statusEntries: readonly string[];
  readonly gitControlFilesHash: string;
  readonly hasWorktreesDir: boolean;
  readonly trackedFilesHash: string;
  readonly gitTreeMetaHash: string;
  readonly combinedHash: string;
  readonly capturedAt: string;
}

export interface RemediationEnvironmentCheck {
  readonly status: "succeeded" | "failed";
  readonly sandbox: SandboxCheckResult;
  readonly telemetry: TelemetryCheckResult;
  readonly patchStorageIgnored: boolean;
  readonly patchStorageIgnoreDetail?: string;
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export interface RemediationRequestInput {
  readonly stage2ReportPath: string;
  readonly targetRepoPath: string;
  readonly findingKeys: readonly string[];
  readonly stage3ReportPath?: string;
  readonly cloneRoot?: string;
  readonly allowedPathPrefixes?: readonly string[];
}

export interface ValidatedRemediationRequest {
  readonly status: "succeeded" | "failed";
  readonly stage2ReportPath: string;
  readonly sourceStage2RunId?: string;
  readonly projectKey: string;
  readonly targetRepoPath: string;
  readonly baseSha: string;
  readonly cloneRoot: string;
  readonly allowedPathPrefixes: readonly string[];
  readonly selectedFindings: readonly SonarQubeFinding[];
  readonly qualityGate: SonarQubeQualityGateResult;
  readonly advisoryStage3Assessments: readonly RiskFindingAssessment[];
  readonly advisoryStage3RunId?: string;
  readonly environment: RemediationEnvironmentCheck;
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export interface IsolatedCloneInfo {
  readonly status: "succeeded" | "failed";
  readonly targetRepoPath: string;
  readonly cloneRoot: string;
  readonly clonePath: string;
  readonly baseSha: string;
  readonly cloneHeadSha: string;
  readonly remoteCount: number;
  readonly originalSnapshotBefore: OriginalRepoSnapshot;
  readonly createdAt: string;
  readonly commands: readonly CommandReceipt[];
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export interface TirionExecutionReceipt {
  readonly status: "succeeded" | "failed" | "sandbox_unavailable" | "telemetry_not_disabled" | "unavailable" | "timeout";
  readonly binaryPath: string;
  readonly model: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly sandboxMode: "required";
  readonly permissionMode: "fail-on-ask";
  readonly allowTools: readonly string[];
  readonly denyTools: readonly string[];
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly stdoutPreview: string;
  readonly stderrPreview: string;
  readonly resultSummary?: string;
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export interface DiffInspectionResult {
  readonly status: "succeeded" | "failed";
  readonly clonePath: string;
  readonly baseSha: string;
  readonly changedFiles: readonly string[];
  readonly untrackedNewFiles: readonly string[];
  readonly diffStat: string;
  readonly patchPath: string;
  readonly patchSha256: string;
  readonly byteLength: number;
  readonly originalSnapshotAfter: OriginalRepoSnapshot;
  readonly originalRepoUnchanged: boolean;
  readonly commands: readonly CommandReceipt[];
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export interface TestVerificationResult {
  readonly status: "succeeded" | "failed" | "sandbox_unavailable" | "skipped";
  readonly passed: boolean;
  readonly isolatedBackend?: string;
  readonly command?: CommandReceipt;
  readonly stdoutPreview?: string;
  readonly stderrPreview?: string;
  readonly reason?: string;
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export interface SonarRescanResult {
  readonly status: "not_available" | "skipped" | "succeeded" | "failed";
  readonly reason: string;
  readonly command?: CommandReceipt;
  readonly error?: string;
}

export interface VerificationGateDecision {
  readonly passed: boolean;
  readonly reasons: readonly string[];
  readonly baseSha: string;
  readonly patchSha256?: string;
  readonly changedFiles: readonly string[];
}

export interface ApprovalBinding {
  readonly decision: "approve" | "reject";
  readonly approvedBaseSha?: string;
  readonly approvedPatchSha256?: string;
  readonly reviewer?: string;
  readonly decidedAt: string;
  readonly reason?: string;
}

export interface ApplyPatchResult {
  readonly status: "succeeded" | "failed" | "skipped";
  readonly applied: boolean;
  readonly targetRepoPath: string;
  readonly baseSha: string;
  readonly patchSha256: string;
  readonly targetHeadAfter?: string;
  readonly committed: false;
  readonly merged: false;
  readonly pushed: false;
  readonly commands: readonly CommandReceipt[];
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export type Stage4OverallStatus =
  | "applied_pending_commit"
  | "rejected_by_human"
  | "rejected_by_verification"
  | "sandbox_unavailable"
  | "apply_failed"
  | "failed";

export interface Stage4RemediationReport {
  readonly schemaVersion: "nightwatch.stage4-remediation/v1";
  readonly generatedAt: string;
  readonly sourceStage2RunId?: string;
  readonly advisoryStage3RunId?: string;
  readonly projectKey: string;
  readonly targetRepoPath: string;
  readonly isolationMode: "independent_git_clone";
  readonly usesGitWorktree: false;
  readonly baseSha: string;
  readonly clonePath?: string;
  readonly selectedFindingKeys: readonly string[];
  /** Authoritative Stage 2 findings preserved verbatim. */
  readonly originalFindings: readonly SonarQubeFinding[];
  readonly qualityGate: SonarQubeQualityGateResult;
  /** Optional Stage 3 context — strictly advisory, never authoritative. */
  readonly advisoryContext: {
    readonly authoritative: false;
    readonly assessments: readonly RiskFindingAssessment[];
  };
  readonly overallStatus: Stage4OverallStatus;
  readonly environment: RemediationEnvironmentCheck;
  readonly tirion?: TirionExecutionReceipt;
  readonly diff?: DiffInspectionResult;
  readonly testVerification?: TestVerificationResult;
  readonly sonarqubeRescan: SonarRescanResult;
  readonly verificationGate: VerificationGateDecision;
  readonly approval?: ApprovalBinding;
  readonly applyResult?: ApplyPatchResult;
  readonly gitSideEffects: {
    readonly committed: false;
    readonly merged: false;
    readonly pushed: false;
  };
  readonly checkpointing: {
    readonly granularity: "workflow_step";
    readonly note: string;
  };
  readonly errorCode?: Stage4ErrorCode;
  readonly error?: string;
}

export const STAGE4_CHECKPOINT_NOTE =
  "Omega checkpoints persist synchronously at workflow-step boundaries (validate_remediation_request, prepare_isolated_clone, run_tirion_in_clone, capture_and_inspect_diff, verify_patch_tests, verify_sonarqube_optional, human_approval, apply_approved_patch, finalize_remediation_report). Completed steps are not re-run on resume. A crash mid-step restarts that step.";
