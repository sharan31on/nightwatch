import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { AgentWorkflowStreamEvent, JsonObject } from "@future-agi/omega-core";
import {
  DEFAULT_RUNS_DIR,
  resumeStage1Audit,
  runStage1Audit,
  type ResumeStage1AuditOptions,
  type RunStage1AuditOptions,
  type Stage1AuditExecutionResult
} from "../omega/audit-workflow.js";
import { loadOllamaConfigFromEnv, OllamaClient, OllamaClientError } from "../omega/ollama-client.js";
import {
  acquirePipelineLock,
  computeFileSha256,
  createEmptyManifestStageEntry,
  generatePipelineId,
  getPipelineManifestPath,
  loadPipelineManifest,
  PipelineManifestError,
  redactJsonWithEnv,
  redactTextWithEnv,
  verifyCompletedStageEvidence,
  verifyManifestConfigMatches,
  writePipelineManifestAtomic,
  STAGE_EXPECTED_WORKFLOW_ID,
  type PipelineLockHandle,
  type PipelineManifest,
  type PipelineManifestConfig,
  type PipelineManifestStageEntry,
  type PipelineSignalName,
  type PipelineStageAttempt,
  type PipelineStageFailureKind,
  type PipelineStageName
} from "../omega/pipeline-manifest.js";
import { RiskSchemaError } from "../omega/risk-schema.js";
import { DEFAULT_OLLAMA_MODEL } from "../omega/risk-types.js";
import {
  resumeRiskAnalysis,
  runRiskAnalysis,
  type ResumeRiskAnalysisOptions,
  type RiskAnalysisExecutionResult,
  type RunRiskAnalysisOptions
} from "../omega/risk-workflow.js";
import { TargetRepositoryError } from "../omega/security.js";
import { SonarQubeError } from "../omega/sonarqube-client.js";
import {
  resumeSonarQubeAudit,
  runSonarQubeAudit,
  type ResumeSonarQubeAuditOptions,
  type RunSonarQubeAuditOptions,
  type SonarQubeAuditExecutionResult
} from "../omega/sonarqube-workflow.js";
import { DEFAULT_WORKFLOW_STORE_PATH, NightWatchRunStore } from "../omega/store.js";

export const DEFAULT_PIPELINE_TARGET_REPO = "/home/sharan/nightwatch-sample-app";
export const DEFAULT_PIPELINE_SONAR_PROJECT = "sharan31on_nightwatch-sample-app";
export const DEFAULT_PIPELINE_SONAR_BRANCH = "main";
export const PIPELINE_SUMMARY_SCHEMA_VERSION = "nightwatch.pipeline-summary/v1";

export const PIPELINE_REMEDIATION_STATUS = {
  enabled: false as const,
  tirionInvoked: false as const,
  reason: "Tirion remediation, automatic fixes, and source modifications are disabled in the integrated Stage 1-3 pipeline."
};

const VALID_ALERT_STATUSES = new Set<string>(["OK", "WARN", "ERROR", "NONE"]);

const INTERRUPTION_NOTE =
  "Interruption signal received; active workflow allowed to settle so any in-progress Omega checkpoint may finish. Checkpoint persistence is not guaranteed.";
const FORCE_EXIT_NOTE =
  "Second interruption signal received; forcing immediate exit. Any in-flight Omega checkpoint may NOT have been persisted.";

export interface PipelineCliArgs {
  readonly targetRepoPath: string;
  readonly sonarProjectKey: string;
  readonly sonarBranch: string;
  readonly model?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly resumePipelineId?: string;
  readonly retryFailed: boolean;
  readonly explicitTargetRepoPath: boolean;
  readonly explicitSonarProjectKey: boolean;
  readonly explicitSonarBranch: boolean;
  readonly explicitModel: boolean;
  readonly explicitStorePath: boolean;
  readonly explicitRunsDir: boolean;
  readonly help: boolean;
}

export interface PipelineStageSummary {
  readonly runId: string | null;
  readonly workflowId: string | null;
  readonly status: string;
  readonly overallStatus: string | null;
  readonly evidenceFilePath: string | null;
  readonly startedAt: string | null;
  readonly endedAt: string | null;
  readonly skipped?: boolean;
  readonly resumed?: boolean;
  readonly retried?: boolean;
  readonly failureKind?: PipelineStageFailureKind;
  readonly error?: string;
}

export interface PipelineFindingCounts {
  readonly stage1FileCount: number | null;
  readonly stage1NpmVulnerabilityTotal: number | null;
  readonly stage1TrackedSensitiveFiles: number | null;
  readonly stage2OpenIssues: number | null;
  readonly stage2TotalReported: number | null;
  readonly stage2FailingQualityGateConditions: number | null;
  readonly stage2AlertStatus: string | null;
  readonly stage3TotalOriginalFindings: number | null;
  readonly stage3AssessedCount: number | null;
  readonly stage3FailedCount: number | null;
  readonly stage3MissingOrMismatchedCount: number | null;
  readonly stage3PriorityCounts: Readonly<Record<string, number>> | null;
}

export interface NightWatchPipelineSummary {
  readonly schemaVersion: typeof PIPELINE_SUMMARY_SCHEMA_VERSION;
  readonly pipelineId: string;
  readonly manifestFilePath: string;
  readonly resumed: boolean;
  readonly interrupted: boolean;
  readonly interruptionSignal: PipelineSignalName | null;
  readonly exitCode: number;
  readonly overallStatus: "completed" | "failed" | "interrupted";
  readonly failedStage: PipelineStageName | null;
  readonly error: string | null;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly targetRepoPath: string;
  readonly sonarProjectKey: string;
  readonly sonarBranch: string;
  readonly ollamaModel: string;
  readonly remediation: typeof PIPELINE_REMEDIATION_STATUS;
  readonly stages: {
    readonly stage1: PipelineStageSummary;
    readonly stage2: PipelineStageSummary;
    readonly stage3: PipelineStageSummary;
  };
  readonly findingCounts: PipelineFindingCounts;
}

export interface InterruptionController {
  isRequested(): boolean;
  getSignal(): PipelineSignalName | null;
  getRequestedAt(): string | null;
  getSignalCount(): number;
  request(signal: PipelineSignalName): void;
  subscribe(listener: (signal: PipelineSignalName, requestedAt: string, count: number) => void): () => void;
  /**
   * Registers a callback invoked on the 2nd and subsequent SIGINT/SIGTERM signals.
   * Programmatic callers that terminate the process inside `onForceExit` should defer
   * `process.exit()` (e.g. via `setImmediate`) so all cleanup listeners finish first.
   */
  onForceExit(listener: (signal: PipelineSignalName, requestedAt: string) => void): () => void;
}

export function createInterruptionController(): InterruptionController {
  let signalCount = 0;
  let signal: PipelineSignalName | null = null;
  let requestedAt: string | null = null;
  const listeners = new Set<(sig: PipelineSignalName, ts: string, count: number) => void>();
  const forceExitListeners = new Set<(sig: PipelineSignalName, ts: string) => void>();

  return {
    isRequested: () => signalCount > 0,
    getSignal: () => signal,
    getRequestedAt: () => requestedAt,
    getSignalCount: () => signalCount,
    request(sig: PipelineSignalName): void {
      signalCount += 1;
      const now = new Date().toISOString();
      if (signalCount === 1) {
        signal = sig;
        requestedAt = now;
        for (const listener of listeners) {
          listener(sig, now, signalCount);
        }
        return;
      }
      signal = sig;
      for (const listener of forceExitListeners) {
        listener(sig, now);
      }
    },
    subscribe(listener: (sig: PipelineSignalName, ts: string, count: number) => void): () => void {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    onForceExit(listener: (sig: PipelineSignalName, ts: string) => void): () => void {
      forceExitListeners.add(listener);
      return () => {
        forceExitListeners.delete(listener);
      };
    }
  };
}

export interface RunNightWatchPipelineOptions {
  readonly pipelineId?: string;
  readonly resumePipelineId?: string;
  readonly retryFailed?: boolean;
  readonly targetRepoPath?: string;
  readonly sonarProjectKey?: string;
  readonly sonarBranch?: string;
  readonly model?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly ollamaClient?: OllamaClient;
  readonly interruptionController?: InterruptionController;
  readonly checkResumableCheckpoint?: (storePath: string, runId: string) => Promise<void>;
  readonly runStage1?: (options: RunStage1AuditOptions) => Promise<Stage1AuditExecutionResult>;
  readonly resumeStage1?: (options: ResumeStage1AuditOptions) => Promise<Stage1AuditExecutionResult>;
  readonly runStage2?: (options: RunSonarQubeAuditOptions) => Promise<SonarQubeAuditExecutionResult>;
  readonly resumeStage2?: (options: ResumeSonarQubeAuditOptions) => Promise<SonarQubeAuditExecutionResult>;
  readonly runStage3?: (options: RunRiskAnalysisOptions) => Promise<RiskAnalysisExecutionResult>;
  readonly resumeStage3?: (options: ResumeRiskAnalysisOptions) => Promise<RiskAnalysisExecutionResult>;
}

type AnyStageResult =
  | Stage1AuditExecutionResult
  | SonarQubeAuditExecutionResult
  | RiskAnalysisExecutionResult;

function emptyStageSummary(status = "not_run"): PipelineStageSummary {
  return {
    runId: null,
    workflowId: null,
    status,
    overallStatus: null,
    evidenceFilePath: null,
    startedAt: null,
    endedAt: null
  };
}

function formatError(error: unknown, env: NodeJS.ProcessEnv = process.env): string {
  if (
    error instanceof PipelineManifestError ||
    error instanceof TargetRepositoryError ||
    error instanceof SonarQubeError ||
    error instanceof OllamaClientError ||
    error instanceof RiskSchemaError
  ) {
    return redactTextWithEnv(`[${error.code}] ${error.message}`, env);
  }
  if (error instanceof Error) {
    return redactTextWithEnv(error.message, env);
  }
  return redactTextWithEnv(String(error), env);
}

function signalExitCode(signal: PipelineSignalName | null): number {
  if (signal === "SIGINT") return 130;
  if (signal === "SIGTERM") return 143;
  return 1;
}

function buildStageSummary(
  result: AnyStageResult,
  env: NodeJS.ProcessEnv,
  options: {
    readonly error?: string;
    readonly resumed?: boolean;
    readonly retried?: boolean;
    readonly failureKind?: PipelineStageFailureKind;
  } = {}
): PipelineStageSummary {
  return {
    runId: result.record.id,
    workflowId: result.record.workflowId,
    status: result.record.status,
    overallStatus: result.report?.overallStatus ?? null,
    evidenceFilePath: result.evidenceFilePath ?? null,
    startedAt: result.record.startedAt ?? null,
    endedAt: result.record.endedAt ?? null,
    ...(options.resumed ? { resumed: true } : {}),
    ...(options.retried ? { retried: true } : {}),
    ...(options.failureKind !== undefined ? { failureKind: options.failureKind } : {}),
    ...(options.error !== undefined ? { error: redactTextWithEnv(options.error, env) } : {})
  };
}

function buildStageSummaryFromManifest(
  entry: PipelineManifestStageEntry,
  options: { readonly skipped?: boolean } = {}
): PipelineStageSummary {
  return {
    runId: entry.runId,
    workflowId: entry.workflowId,
    status: entry.recordStatus ?? entry.status,
    overallStatus: entry.overallStatus,
    evidenceFilePath: entry.evidenceFilePath,
    startedAt: entry.startedAt,
    endedAt: entry.endedAt,
    ...(options.skipped ? { skipped: true } : {}),
    ...(entry.failureKind !== undefined ? { failureKind: entry.failureKind } : {}),
    ...(entry.error !== undefined ? { error: entry.error } : {})
  };
}

function hasNonEmptyEvidencePath(evidenceFilePath: string | undefined): evidenceFilePath is string {
  return typeof evidenceFilePath === "string" && evidenceFilePath.trim().length > 0;
}

function validateStage1Result(result: Stage1AuditExecutionResult): string | undefined {
  if (result.record.status !== "succeeded" || result.run.status !== "succeeded") {
    return `Stage 1 did not succeed (record=${result.record.status}, run=${result.run.status}).`;
  }
  if (!result.report) {
    return "Stage 1 report is missing.";
  }
  if (result.report.overallStatus !== "completed") {
    return `Stage 1 report is incomplete or had errors (overallStatus=${result.report.overallStatus}).`;
  }
  if (result.report.summary.stepErrors.length > 0) {
    return `Stage 1 report contains step errors: ${result.report.summary.stepErrors.join("; ")}`;
  }
  if (!hasNonEmptyEvidencePath(result.evidenceFilePath)) {
    return "Stage 1 evidence file path is missing.";
  }
  return undefined;
}

function validateStage2Result(result: SonarQubeAuditExecutionResult): string | undefined {
  if (result.record.status !== "succeeded" || result.run.status !== "succeeded") {
    return `Stage 2 did not succeed (record=${result.record.status}, run=${result.run.status}).`;
  }
  if (!result.report) {
    return "Stage 2 report is missing.";
  }
  if (result.report.overallStatus === "not_connected") {
    return "Stage 2 SonarQube Cloud is not connected (overallStatus=not_connected).";
  }
  if (result.report.overallStatus !== "completed") {
    return `Stage 2 report is incomplete or had errors (overallStatus=${result.report.overallStatus}).`;
  }
  if (result.report.issues.status !== "succeeded") {
    return `Stage 2 issues fetch did not succeed (status=${result.report.issues.status}).`;
  }
  if (result.report.issues.truncated) {
    return "Stage 2 issues report is truncated and therefore incomplete.";
  }
  if (result.report.qualityGate.status !== "succeeded") {
    return `Stage 2 Quality Gate fetch did not succeed (status=${result.report.qualityGate.status}).`;
  }
  if (typeof result.report.qualityGate.alertStatus !== "string" || !VALID_ALERT_STATUSES.has(result.report.qualityGate.alertStatus)) {
    return `Stage 2 Quality Gate alertStatus is missing or invalid (${String(result.report.qualityGate.alertStatus)}).`;
  }
  if (result.report.summary.openIssueCount !== result.report.issues.findings.length) {
    return `Stage 2 summary.openIssueCount (${String(result.report.summary.openIssueCount)}) does not match issues.findings.length (${result.report.issues.findings.length}).`;
  }
  if (result.report.summary.stepErrors.length > 0) {
    return `Stage 2 report contains step errors: ${result.report.summary.stepErrors.join("; ")}`;
  }
  if (!hasNonEmptyEvidencePath(result.evidenceFilePath)) {
    return "Stage 2 evidence file path is missing; cannot pass reportPath to Stage 3.";
  }
  return undefined;
}

function validateStage3Result(result: RiskAnalysisExecutionResult): string | undefined {
  if (result.record.status !== "succeeded" || result.run.status !== "succeeded") {
    return `Stage 3 did not succeed (record=${result.record.status}, run=${result.run.status}).`;
  }
  if (!result.report) {
    return "Stage 3 report is missing.";
  }
  if (result.report.overallStatus !== "completed") {
    return `Stage 3 report did not complete cleanly (overallStatus=${result.report.overallStatus}).`;
  }
  if (result.report.summary.stepErrors.length > 0) {
    return `Stage 3 report contains step errors: ${result.report.summary.stepErrors.join("; ")}`;
  }
  if (result.report.summary.failedCount > 0 || result.report.summary.missingOrMismatchedCount > 0) {
    return `Stage 3 report is incomplete (failedCount=${result.report.summary.failedCount}, missingOrMismatchedCount=${result.report.summary.missingOrMismatchedCount}).`;
  }
  if (!hasNonEmptyEvidencePath(result.evidenceFilePath)) {
    return "Stage 3 evidence file path is missing.";
  }
  return undefined;
}

export function parsePipelineArgs(argv: readonly string[]): PipelineCliArgs {
  let targetRepoPath = DEFAULT_PIPELINE_TARGET_REPO;
  let sonarProjectKey = DEFAULT_PIPELINE_SONAR_PROJECT;
  let sonarBranch = DEFAULT_PIPELINE_SONAR_BRANCH;
  let model: string | undefined;
  let storePath: string | undefined;
  let runsDir: string | undefined;
  let resumePipelineId: string | undefined;
  let retryFailed = false;
  let explicitTargetRepoPath = false;
  let explicitSonarProjectKey = false;
  let explicitSonarBranch = false;
  let explicitModel = false;
  let explicitStorePath = false;
  let explicitRunsDir = false;
  let help = false;

  const readRequiredValue = (flag: string, index: number): string => {
    const value = argv[index + 1];
    if (!value || value.startsWith("-")) {
      throw new Error(`Missing value for ${flag}.`);
    }
    return value;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--target") {
      targetRepoPath = readRequiredValue(arg, i);
      explicitTargetRepoPath = true;
      i += 1;
    } else if (arg === "--project") {
      sonarProjectKey = readRequiredValue(arg, i);
      explicitSonarProjectKey = true;
      i += 1;
    } else if (arg === "--branch") {
      sonarBranch = readRequiredValue(arg, i);
      explicitSonarBranch = true;
      i += 1;
    } else if (arg === "--model") {
      model = readRequiredValue(arg, i);
      explicitModel = true;
      i += 1;
    } else if (arg === "--store") {
      storePath = readRequiredValue(arg, i);
      explicitStorePath = true;
      i += 1;
    } else if (arg === "--runs-dir") {
      runsDir = readRequiredValue(arg, i);
      explicitRunsDir = true;
      i += 1;
    } else if (arg === "--resume") {
      resumePipelineId = readRequiredValue(arg, i);
      i += 1;
    } else if (arg === "--retry-failed") {
      retryFailed = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return {
    targetRepoPath,
    sonarProjectKey,
    sonarBranch,
    ...(model !== undefined ? { model } : {}),
    ...(storePath !== undefined ? { storePath } : {}),
    ...(runsDir !== undefined ? { runsDir } : {}),
    ...(resumePipelineId !== undefined ? { resumePipelineId } : {}),
    retryFailed,
    explicitTargetRepoPath,
    explicitSonarProjectKey,
    explicitSonarBranch,
    explicitModel,
    explicitStorePath,
    explicitRunsDir,
    help
  };
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function asNullableNumber(value: unknown): number | null {
  return typeof value === "number" ? value : null;
}

function asNullableString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function asPriorityCounts(value: unknown): Readonly<Record<string, number>> | null {
  const rec = asRecord(value);
  if (!rec) return null;
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (typeof v === "number") out[k] = v;
  }
  return out;
}

function buildFindingCounts(
  stage1Report: Record<string, unknown> | undefined,
  stage2Report: Record<string, unknown> | undefined,
  stage3Report: Record<string, unknown> | undefined
): PipelineFindingCounts {
  const s1 = asRecord(stage1Report?.summary);
  const s2 = asRecord(stage2Report?.summary);
  const s3 = asRecord(stage3Report?.summary);

  return {
    stage1FileCount: asNullableNumber(s1?.fileCount),
    stage1NpmVulnerabilityTotal: asNullableNumber(s1?.npmVulnerabilityTotal),
    stage1TrackedSensitiveFiles: asNullableNumber(s1?.trackedSensitiveFileCount),
    stage2OpenIssues: asNullableNumber(s2?.openIssueCount),
    stage2TotalReported: asNullableNumber(s2?.totalReported),
    stage2FailingQualityGateConditions: asNullableNumber(s2?.failingConditionCount),
    stage2AlertStatus: asNullableString(s2?.alertStatus),
    stage3TotalOriginalFindings: asNullableNumber(s3?.totalOriginalFindings),
    stage3AssessedCount: asNullableNumber(s3?.assessedCount),
    stage3FailedCount: asNullableNumber(s3?.failedCount),
    stage3MissingOrMismatchedCount: asNullableNumber(s3?.missingOrMismatchedCount),
    stage3PriorityCounts: asPriorityCounts(s3?.priorityCounts)
  };
}

function isTerminalToolFailure(entry: PipelineManifestStageEntry): boolean {
  if (entry.failureKind === "terminal_tool_failure") {
    return true;
  }
  if (
    entry.recordStatus === "succeeded" &&
    entry.overallStatus !== null &&
    (entry.overallStatus === "completed_with_errors" ||
      entry.overallStatus === "not_connected" ||
      entry.overallStatus === "ollama_unavailable")
  ) {
    return true;
  }
  return false;
}

function needsResumeOrRetry(entry: PipelineManifestStageEntry): boolean {
  return entry.status === "interrupted" || entry.status === "failed" || entry.status === "running";
}

function isMissingCheckpointError(error: unknown): boolean {
  if (error instanceof PipelineManifestError && error.code === "no_resumable_checkpoint") {
    return true;
  }
  if (error instanceof Error) {
    return /not found|no resumable checkpoint|missing checkpoint|checkpoint.*not found/i.test(error.message);
  }
  return false;
}

function archiveAttempt(entry: PipelineManifestStageEntry): PipelineStageAttempt {
  return {
    runId: entry.runId,
    recordStatus: entry.recordStatus,
    overallStatus: entry.overallStatus,
    evidenceFilePath: entry.evidenceFilePath,
    startedAt: entry.startedAt,
    endedAt: entry.endedAt,
    failureKind: entry.failureKind ?? null,
    ...(entry.error !== undefined ? { error: entry.error } : {})
  };
}

/**
 * Runs NightWatch Stages 1 -> 2 -> 3 sequentially with exclusive per-pipeline locking,
 * durable atomic manifest persistence, strict SHA-256 evidence verification,
 * explicit `--retry-failed` handling for terminal tool-level failures, and optional
 * `--resume <pipeline-id>` recovery. Tirion remediation remains disabled.
 */
export async function runNightWatchPipeline(
  options: RunNightWatchPipelineOptions = {}
): Promise<NightWatchPipelineSummary> {
  const env = options.env ?? process.env;
  const interruption = options.interruptionController ?? createInterruptionController();
  const isResuming = options.resumePipelineId !== undefined;
  const retryFailed = options.retryFailed === true;
  const lookupRunsDir = options.runsDir ?? DEFAULT_RUNS_DIR;

  const targetPipelineId = isResuming
    ? options.resumePipelineId!
    : options.pipelineId ?? generatePipelineId();
  const manifestPath = getPipelineManifestPath(lookupRunsDir, targetPipelineId);

  // Low #9: Avoid creating `<runsDir>/pipelines/` or lock files when resuming a nonexistent ID.
  if (isResuming && !existsSync(manifestPath)) {
    throw new PipelineManifestError(
      "manifest_not_found",
      `Pipeline manifest not found for ID "${targetPipelineId}" at ${manifestPath}.`
    );
  }

  const lockHandle: PipelineLockHandle = acquirePipelineLock(manifestPath, targetPipelineId, env);

  let manifest: PipelineManifest | undefined;
  let forceExitHandled = false;

  const unsubscribeForceExit = interruption.onForceExit((signal, requestedAt) => {
    if (forceExitHandled) {
      lockHandle.release();
      return;
    }
    forceExitHandled = true;
    try {
      if (manifest) {
        writePipelineManifestAtomic(
          manifestPath,
          {
            ...manifest,
            status: "interrupted",
            interruption: {
              requested: true,
              signal,
              requestedAt,
              note: FORCE_EXIT_NOTE
            }
          },
          env
        );
      }
    } catch {
      // Best-effort during forced exit.
    } finally {
      lockHandle.release();
    }
  });

  let unsubscribeSignal: (() => void) | undefined;

  try {
    if (isResuming) {
      const loaded = loadPipelineManifest(lookupRunsDir, targetPipelineId, env);
      manifest = loaded.manifest;

      const overrides: Partial<PipelineManifestConfig> = {
        ...(options.targetRepoPath !== undefined ? { targetRepoPath: options.targetRepoPath } : {}),
        ...(options.sonarProjectKey !== undefined ? { sonarProjectKey: options.sonarProjectKey } : {}),
        ...(options.sonarBranch !== undefined ? { sonarBranch: options.sonarBranch } : {}),
        ...(options.ollamaClient !== undefined
          ? { ollamaModel: options.ollamaClient.model }
          : options.model !== undefined
            ? { ollamaModel: options.model.trim() }
            : {}),
        ...(options.storePath !== undefined ? { storePath: options.storePath } : {}),
        ...(options.runsDir !== undefined ? { runsDir: options.runsDir } : {})
      };
      verifyManifestConfigMatches(manifest.config, overrides);
    } else {
      const startedAt = new Date().toISOString();
      const targetRepoPath = options.targetRepoPath ?? DEFAULT_PIPELINE_TARGET_REPO;
      const sonarProjectKey = options.sonarProjectKey ?? DEFAULT_PIPELINE_SONAR_PROJECT;
      const sonarBranch = options.sonarBranch ?? DEFAULT_PIPELINE_SONAR_BRANCH;
      const ollamaModel =
        options.ollamaClient?.model ??
        options.model?.trim() ??
        (env.OLLAMA_MODEL?.trim() || DEFAULT_OLLAMA_MODEL);
      const storePath = path.resolve(options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH);
      const runsDir = path.resolve(lookupRunsDir);

      manifest = {
        schemaVersion: "nightwatch.pipeline-manifest/v1",
        pipelineId: targetPipelineId,
        status: "running",
        config: {
          targetRepoPath,
          sonarProjectKey,
          sonarBranch,
          ollamaModel,
          storePath,
          runsDir
        },
        currentStage: null,
        failedStage: null,
        error: null,
        startedAt,
        updatedAt: startedAt,
        endedAt: null,
        interruption: null,
        remediation: PIPELINE_REMEDIATION_STATUS,
        stages: {
          stage1: createEmptyManifestStageEntry(),
          stage2: createEmptyManifestStageEntry(),
          stage3: createEmptyManifestStageEntry()
        }
      };
      writePipelineManifestAtomic(manifestPath, manifest, env);
    }

    const activeManifestRef = (): PipelineManifest => manifest!;
    const config = manifest.config;

    // Low #9: If resuming an already-completed pipeline, verify all evidence and return
    // the original completion record without mutating status, updatedAt, or endedAt.
    if (
      isResuming &&
      manifest.status === "completed" &&
      manifest.stages.stage1.status === "completed" &&
      manifest.stages.stage2.status === "completed" &&
      manifest.stages.stage3.status === "completed"
    ) {
      const ev1 = verifyCompletedStageEvidence("stage1", manifest.stages.stage1, config);
      const ev2 = verifyCompletedStageEvidence("stage2", manifest.stages.stage2, config);
      const ev3 = verifyCompletedStageEvidence("stage3", manifest.stages.stage3, config);
      return {
        schemaVersion: PIPELINE_SUMMARY_SCHEMA_VERSION,
        pipelineId: manifest.pipelineId,
        manifestFilePath: manifestPath,
        resumed: true,
        interrupted: false,
        interruptionSignal: null,
        exitCode: 0,
        overallStatus: "completed",
        failedStage: null,
        error: null,
        startedAt: manifest.startedAt,
        endedAt: manifest.endedAt ?? manifest.updatedAt,
        targetRepoPath: config.targetRepoPath,
        sonarProjectKey: config.sonarProjectKey,
        sonarBranch: config.sonarBranch,
        ollamaModel: config.ollamaModel,
        remediation: PIPELINE_REMEDIATION_STATUS,
        stages: {
          stage1: buildStageSummaryFromManifest(manifest.stages.stage1, { skipped: true }),
          stage2: buildStageSummaryFromManifest(manifest.stages.stage2, { skipped: true }),
          stage3: buildStageSummaryFromManifest(manifest.stages.stage3, { skipped: true })
        },
        findingCounts: buildFindingCounts(
          asRecord(ev1.report),
          asRecord(ev2.report),
          asRecord(ev3.report)
        )
      };
    }

    const persistManifest = (next: PipelineManifest): void => {
      manifest = next;
      writePipelineManifestAtomic(manifestPath, manifest, env);
    };

    const updateStageEntry = (
      stage: PipelineStageName,
      patch: Partial<PipelineManifestStageEntry>
    ): void => {
      const cur = activeManifestRef();
      persistManifest({
        ...cur,
        stages: {
          ...cur.stages,
          [stage]: {
            ...cur.stages[stage],
            ...patch
          }
        }
      });
    };

    unsubscribeSignal = interruption.subscribe((signal, requestedAt) => {
      try {
        const cur = activeManifestRef();
        persistManifest({
          ...cur,
          status: "interrupted",
          interruption: {
            requested: true,
            signal,
            requestedAt,
            note: INTERRUPTION_NOTE
          }
        });
      } catch {
        // Best-effort during signal handling; main path surfaces write errors if they persist.
      }
    });

    const reportObjs: Partial<Record<PipelineStageName, Record<string, unknown>>> = {};
    const stageSummaries: Record<PipelineStageName, PipelineStageSummary> = {
      stage1: manifest.stages.stage1.status === "completed"
        ? buildStageSummaryFromManifest(manifest.stages.stage1)
        : emptyStageSummary(),
      stage2: manifest.stages.stage2.status === "completed"
        ? buildStageSummaryFromManifest(manifest.stages.stage2)
        : emptyStageSummary(),
      stage3: manifest.stages.stage3.status === "completed"
        ? buildStageSummaryFromManifest(manifest.stages.stage3)
        : emptyStageSummary()
    };

    const finish = (
      overallStatus: "completed" | "failed" | "interrupted",
      failedStage: PipelineStageName | null,
      error: string | null
    ): NightWatchPipelineSummary => {
      const cur = activeManifestRef();
      const endedAt = new Date().toISOString();
      const signal = interruption.getSignal();
      const redactedError = error !== null ? redactTextWithEnv(error, env) : null;

      persistManifest({
        ...cur,
        status: overallStatus,
        currentStage: overallStatus === "completed" ? null : cur.currentStage,
        failedStage,
        error: redactedError,
        endedAt,
        ...(overallStatus === "interrupted"
          ? {
              interruption: {
                requested: true,
                signal,
                requestedAt: interruption.getRequestedAt(),
                note: interruption.getSignalCount() > 1 ? FORCE_EXIT_NOTE : INTERRUPTION_NOTE
              }
            }
          : overallStatus === "completed"
            ? { interruption: null }
            : {})
      });

      return {
        schemaVersion: PIPELINE_SUMMARY_SCHEMA_VERSION,
        pipelineId: cur.pipelineId,
        manifestFilePath: manifestPath,
        resumed: isResuming,
        interrupted: overallStatus === "interrupted",
        interruptionSignal: overallStatus === "interrupted" ? signal : null,
        exitCode: overallStatus === "completed"
          ? 0
          : overallStatus === "interrupted"
            ? signalExitCode(signal)
            : 1,
        overallStatus,
        failedStage,
        error: redactedError,
        startedAt: cur.startedAt,
        endedAt,
        targetRepoPath: config.targetRepoPath,
        sonarProjectKey: config.sonarProjectKey,
        sonarBranch: config.sonarBranch,
        ollamaModel: config.ollamaModel,
        remediation: PIPELINE_REMEDIATION_STATUS,
        stages: {
          stage1: stageSummaries.stage1,
          stage2: stageSummaries.stage2,
          stage3: stageSummaries.stage3
        },
        findingCounts: buildFindingCounts(
          reportObjs.stage1,
          reportObjs.stage2,
          reportObjs.stage3
        )
      };
    };

    const failInterruptedBeforeStage = (stage: PipelineStageName): NightWatchPipelineSummary => {
      const signal = interruption.getSignal() ?? "SIGINT";
      // Low #8: Do not set failedStage to a stage that never started.
      return finish("interrupted", null, `Pipeline interrupted by ${signal} before ${stage} started.`);
    };

    const verifyResumableCheckpoint =
      options.checkResumableCheckpoint ??
      (async (storePath: string, runId: string) => {
        const store = new NightWatchRunStore(storePath);
        await store.getResumableCheckpoint(runId, "latest");
      });

    const sharedStorageOptions = {
      storePath: config.storePath,
      runsDir: config.runsDir
    };

    const makeOnEvent = (
      stage: PipelineStageName,
      persistRunIdImmediately: boolean
    ) => (event: AgentWorkflowStreamEvent): void => {
      const expectedWorkflowId = STAGE_EXPECTED_WORKFLOW_ID[stage];
      if (event.workflowId && event.workflowId !== expectedWorkflowId) {
        throw new PipelineManifestError(
          "run_id_mismatch",
          `Unexpected workflowId "${event.workflowId}" emitted during ${stage} (expected "${expectedWorkflowId}").`
        );
      }
      if (!event.workflowRunId) return;
      // Medium #3: When resuming, do not overwrite manifest `runId` until Omega lineage is verified.
      if (persistRunIdImmediately && activeManifestRef().stages[stage].runId !== event.workflowRunId) {
        updateStageEntry(stage, {
          runId: event.workflowRunId,
          workflowId: event.workflowId ?? activeManifestRef().stages[stage].workflowId
        });
      }
    };

    const ensureCanResumeStage = async (
      stage: PipelineStageName,
      entry: PipelineManifestStageEntry,
      usingCustomResumer: boolean
    ): Promise<string> => {
      if (!entry.runId) {
        throw new PipelineManifestError(
          "no_resumable_checkpoint",
          `Cannot resume ${stage}: manifest has no stored Omega runId. Refusing to start a duplicate run.`
        );
      }
      if (!usingCustomResumer || options.checkResumableCheckpoint) {
        try {
          await verifyResumableCheckpoint(config.storePath, entry.runId);
        } catch (err) {
          throw new PipelineManifestError(
            "no_resumable_checkpoint",
            `Cannot resume ${stage} (runId=${entry.runId}): no resumable checkpoint available (${formatError(err, env)}). Refusing to start a duplicate run.`
          );
        }
      }
      return entry.runId;
    };

    const executeStage = async <TResult extends AnyStageResult>(spec: {
      readonly stage: PipelineStageName;
      readonly usingCustomResumer: boolean;
      readonly validateResult: (result: TResult) => string | undefined;
      readonly runFresh: (onEvent: (event: AgentWorkflowStreamEvent) => void) => Promise<TResult>;
      readonly runResume: (runId: string, onEvent: (event: AgentWorkflowStreamEvent) => void) => Promise<TResult>;
      readonly onSkipped?: (evidence: Record<string, unknown>) => void;
      readonly onCompleted?: (result: TResult) => void;
    }): Promise<NightWatchPipelineSummary | null> => {
      const { stage } = spec;
      const entry = activeManifestRef().stages[stage];

      if (entry.status === "completed") {
        try {
          const evidence = verifyCompletedStageEvidence(stage, entry, config);
          reportObjs[stage] = asRecord(evidence.report);
          stageSummaries[stage] = buildStageSummaryFromManifest(entry, { skipped: true });
          spec.onSkipped?.(evidence);
          return null;
        } catch (err) {
          const msg = formatError(err, env);
          stageSummaries[stage] = { ...buildStageSummaryFromManifest(entry), error: msg };
          return finish("failed", stage, msg);
        }
      }

      if (interruption.isRequested()) {
        return failInterruptedBeforeStage(stage);
      }

      const terminalFailure = isResuming && isTerminalToolFailure(entry);
      const retryingStage = terminalFailure && retryFailed;
      const resumingStage = isResuming && needsResumeOrRetry(entry) && !terminalFailure;

      if (terminalFailure && !retryFailed) {
        const msg =
          `[terminal_stage_failure] Stage "${stage}" previously ended with a terminal tool-level failure ` +
          `(overallStatus=${entry.overallStatus ?? "unknown"}, runId=${entry.runId ?? "none"}). ` +
          `Resuming the cached Omega record would replay the same failed output. Fix the root cause and re-run with --resume ${targetPipelineId} --retry-failed.`;
        updateStageEntry(stage, { failureKind: "terminal_tool_failure", error: msg });
        stageSummaries[stage] = {
          ...buildStageSummaryFromManifest(activeManifestRef().stages[stage]),
          error: msg
        };
        return finish("failed", stage, msg);
      }

      let runIdToResume: string | undefined;
      if (resumingStage) {
        try {
          runIdToResume = await ensureCanResumeStage(stage, entry, spec.usingCustomResumer);
        } catch (err) {
          const msg = formatError(err, env);
          const interrupted = interruption.isRequested();
          updateStageEntry(stage, {
            status: interrupted ? "interrupted" : "failed",
            failureKind: interrupted ? "interrupted" : "no_checkpoint",
            error: msg
          });
          stageSummaries[stage] = {
            ...buildStageSummaryFromManifest(activeManifestRef().stages[stage]),
            error: msg
          };
          return finish(interrupted ? "interrupted" : "failed", stage, msg);
        }
      }

      const cur = activeManifestRef();
      const nextStageState: PipelineManifestStageEntry = retryingStage
        ? {
            runId: null,
            workflowId: null,
            status: "running",
            recordStatus: null,
            overallStatus: null,
            evidenceFilePath: null,
            startedAt: new Date().toISOString(),
            endedAt: null,
            resumeCount: entry.resumeCount,
            retryCount: entry.retryCount + 1,
            previousAttempts: [...(entry.previousAttempts ?? []), archiveAttempt(entry)]
          }
        : {
            ...entry,
            status: "running",
            startedAt: entry.startedAt ?? new Date().toISOString(),
            endedAt: null,
            resumeCount: resumingStage ? entry.resumeCount + 1 : entry.resumeCount,
            ...(resumingStage && runIdToResume ? { resumedFromRunId: runIdToResume } : {})
          };

      persistManifest({
        ...cur,
        currentStage: stage,
        stages: {
          ...cur.stages,
          [stage]: nextStageState
        }
      });

      const onEvent = makeOnEvent(stage, !resumingStage);

      let result: TResult;
      try {
        result = resumingStage
          ? await spec.runResume(runIdToResume!, onEvent)
          : await spec.runFresh(onEvent);
      } catch (err) {
        const rawMsg = formatError(err, env);
        const isRunIdMismatch = err instanceof PipelineManifestError && err.code === "run_id_mismatch";
        const failureKind: PipelineStageFailureKind = interruption.isRequested()
          ? "interrupted"
          : isRunIdMismatch
            ? "run_id_mismatch"
            : resumingStage && isMissingCheckpointError(err)
              ? "no_checkpoint"
              : "runtime_error";
        const msg = failureKind === "no_checkpoint"
          ? `[no_resumable_checkpoint] Cannot resume ${stage} (runId=${runIdToResume}): ${rawMsg}. Refusing to start a duplicate run.`
          : rawMsg;
        const interrupted = interruption.isRequested();
        updateStageEntry(stage, {
          status: interrupted ? "interrupted" : "failed",
          endedAt: new Date().toISOString(),
          failureKind,
          error: msg
        });
        const updatedEntry = activeManifestRef().stages[stage];
        stageSummaries[stage] = {
          ...emptyStageSummary(interrupted ? "interrupted" : "error"),
          runId: updatedEntry.runId,
          workflowId: updatedEntry.workflowId,
          startedAt: updatedEntry.startedAt,
          endedAt: updatedEntry.endedAt,
          failureKind,
          ...(resumingStage ? { resumed: true } : {}),
          ...(retryingStage ? { retried: true } : {}),
          error: msg
        };
        return finish(interrupted ? "interrupted" : "failed", stage, msg);
      }

      // Omega 1.9.0 runner.resume() assigns a new runId and records `metadata.resumedFromRunId`
      // pointing to the prior run. Reject only if neither matches `runIdToResume`.
      if (resumingStage && runIdToResume) {
        const metaResumedFrom =
          typeof result.record.metadata?.resumedFromRunId === "string"
            ? result.record.metadata.resumedFromRunId
            : undefined;
        const lineageMatches =
          metaResumedFrom === runIdToResume ||
          (metaResumedFrom === undefined && result.record.id === runIdToResume);
        if (!lineageMatches) {
          const msg = `[run_id_mismatch] Resumed ${stage} returned record.id "${result.record.id}" (resumedFromRunId=${metaResumedFrom ?? "none"}) instead of resuming "${runIdToResume}".`;
          updateStageEntry(stage, {
            status: "failed",
            endedAt: new Date().toISOString(),
            failureKind: "run_id_mismatch",
            error: msg
          });
          stageSummaries[stage] = buildStageSummary(result, env, {
            resumed: true,
            failureKind: "run_id_mismatch",
            error: msg
          });
          return finish("failed", stage, msg);
        }
      }

      const stageError = spec.validateResult(result);
      if (stageError) {
        const interrupted = interruption.isRequested();
        const isTerminal = result.record.status === "succeeded";
        const failureKind: PipelineStageFailureKind = isTerminal
          ? "terminal_tool_failure"
          : interrupted
            ? "interrupted"
            : "runtime_error";
        updateStageEntry(stage, {
          runId: result.record.id,
          workflowId: result.record.workflowId,
          status: interrupted ? "interrupted" : "failed",
          recordStatus: result.record.status,
          overallStatus: result.report?.overallStatus ?? null,
          evidenceFilePath: result.evidenceFilePath ?? null,
          startedAt: result.record.startedAt ?? activeManifestRef().stages[stage].startedAt,
          endedAt: result.record.endedAt ?? new Date().toISOString(),
          failureKind,
          error: stageError
        });
        stageSummaries[stage] = buildStageSummary(result, env, {
          error: stageError,
          resumed: resumingStage,
          retried: retryingStage,
          failureKind
        });
        return finish(interrupted ? "interrupted" : "failed", stage, stageError);
      }

      const evidencePath = result.evidenceFilePath!;
      let evidenceSha256: string;
      try {
        evidenceSha256 = computeFileSha256(evidencePath);
      } catch (err) {
        const msg = `[missing_evidence] Completed ${stage} evidence file could not be hashed (${evidencePath}): ${formatError(err, env)}`;
        updateStageEntry(stage, {
          runId: result.record.id,
          workflowId: result.record.workflowId,
          status: interruption.isRequested() ? "interrupted" : "failed",
          recordStatus: result.record.status,
          overallStatus: result.report?.overallStatus ?? null,
          evidenceFilePath: evidencePath,
          startedAt: result.record.startedAt ?? activeManifestRef().stages[stage].startedAt,
          endedAt: result.record.endedAt ?? new Date().toISOString(),
          failureKind: "missing_evidence",
          error: msg
        });
        stageSummaries[stage] = buildStageSummary(result, env, {
          error: msg,
          resumed: resumingStage,
          retried: retryingStage,
          failureKind: "missing_evidence"
        });
        return finish(interruption.isRequested() ? "interrupted" : "failed", stage, msg);
      }

      // Cross-check freshly written evidence against containment & identity invariants.
      try {
        verifyCompletedStageEvidence(
          stage,
          {
            ...activeManifestRef().stages[stage],
            runId: result.record.id,
            workflowId: result.record.workflowId,
            status: "completed",
            evidenceFilePath: evidencePath,
            evidenceSha256
          },
          config
        );
      } catch (err) {
        const msg = formatError(err, env);
        updateStageEntry(stage, {
          runId: result.record.id,
          workflowId: result.record.workflowId,
          status: interruption.isRequested() ? "interrupted" : "failed",
          recordStatus: result.record.status,
          overallStatus: result.report?.overallStatus ?? null,
          evidenceFilePath: evidencePath,
          startedAt: result.record.startedAt ?? activeManifestRef().stages[stage].startedAt,
          endedAt: result.record.endedAt ?? new Date().toISOString(),
          failureKind: "terminal_tool_failure",
          error: msg
        });
        stageSummaries[stage] = buildStageSummary(result, env, {
          error: msg,
          resumed: resumingStage,
          retried: retryingStage,
          failureKind: "terminal_tool_failure"
        });
        return finish(interruption.isRequested() ? "interrupted" : "failed", stage, msg);
      }

      reportObjs[stage] = result.report as unknown as Record<string, unknown>;
      const prevStage = activeManifestRef().stages[stage];
      const nextCompleted: PipelineManifestStageEntry = {
        runId: result.record.id,
        workflowId: result.record.workflowId,
        status: "completed",
        recordStatus: result.record.status,
        overallStatus: result.report!.overallStatus,
        evidenceFilePath: evidencePath,
        evidenceSha256,
        startedAt: result.record.startedAt ?? prevStage.startedAt,
        endedAt: result.record.endedAt ?? new Date().toISOString(),
        resumeCount: prevStage.resumeCount,
        retryCount: prevStage.retryCount,
        ...(prevStage.resumedFromRunId !== undefined ? { resumedFromRunId: prevStage.resumedFromRunId } : {}),
        ...(prevStage.previousAttempts !== undefined ? { previousAttempts: prevStage.previousAttempts } : {})
      };
      persistManifest({
        ...activeManifestRef(),
        stages: {
          ...activeManifestRef().stages,
          [stage]: nextCompleted
        }
      });
      stageSummaries[stage] = buildStageSummary(result, env, {
        resumed: resumingStage,
        retried: retryingStage
      });
      spec.onCompleted?.(result);
      return null;
    };

    if (isResuming) {
      persistManifest({
        ...manifest,
        status: "running",
        failedStage: null,
        error: null,
        endedAt: null,
        interruption: null
      });
    }

    const stage1Runner = options.runStage1 ?? runStage1Audit;
    const stage1Resumer = options.resumeStage1 ?? resumeStage1Audit;
    const stage2Runner = options.runStage2 ?? runSonarQubeAudit;
    const stage2Resumer = options.resumeStage2 ?? resumeSonarQubeAudit;
    const stage3Runner = options.runStage3 ?? runRiskAnalysis;
    const stage3Resumer = options.resumeStage3 ?? resumeRiskAnalysis;

    const stage1Abort = await executeStage<Stage1AuditExecutionResult>({
      stage: "stage1",
      usingCustomResumer: options.resumeStage1 !== undefined,
      validateResult: validateStage1Result,
      runFresh: (onEvent) =>
        stage1Runner({
          repoPath: config.targetRepoPath,
          ...sharedStorageOptions,
          onEvent
        }),
      runResume: (runId, onEvent) =>
        stage1Resumer({
          runId,
          ...sharedStorageOptions,
          onEvent
        })
    });
    if (stage1Abort) return stage1Abort;

    let stage2EvidencePath = "";
    const stage2Abort = await executeStage<SonarQubeAuditExecutionResult>({
      stage: "stage2",
      usingCustomResumer: options.resumeStage2 !== undefined,
      validateResult: validateStage2Result,
      runFresh: (onEvent) =>
        stage2Runner({
          projectKey: config.sonarProjectKey,
          branch: config.sonarBranch,
          ...sharedStorageOptions,
          onEvent
        }),
      runResume: (runId, onEvent) =>
        stage2Resumer({
          runId,
          ...sharedStorageOptions,
          onEvent
        }),
      onSkipped: () => {
        stage2EvidencePath = path.resolve(activeManifestRef().stages.stage2.evidenceFilePath!);
      },
      onCompleted: (result) => {
        stage2EvidencePath = result.evidenceFilePath!;
      }
    });
    if (stage2Abort) return stage2Abort;

    const stage3NeedsClient =
      !options.ollamaClient &&
      ((isResuming && needsResumeOrRetry(activeManifestRef().stages.stage3) && !isTerminalToolFailure(activeManifestRef().stages.stage3))
        ? !options.resumeStage3
        : !options.runStage3);
    let ollamaClient: OllamaClient | undefined = options.ollamaClient;
    if (stage3NeedsClient && activeManifestRef().stages.stage3.status !== "completed") {
      if (interruption.isRequested()) {
        return failInterruptedBeforeStage("stage3");
      }
      try {
        const cfg = loadOllamaConfigFromEnv(env);
        ollamaClient = new OllamaClient({
          baseUrl: cfg.baseUrl,
          model: config.ollamaModel,
          timeoutMs: cfg.timeoutMs
        });
      } catch (error) {
        const message = formatError(error, env);
        updateStageEntry("stage3", {
          status: "failed",
          failureKind: "runtime_error",
          endedAt: new Date().toISOString(),
          error: message
        });
        stageSummaries.stage3 = { ...emptyStageSummary("error"), error: message };
        return finish("failed", "stage3", message);
      }
    }

    const stage3Abort = await executeStage<RiskAnalysisExecutionResult>({
      stage: "stage3",
      usingCustomResumer: options.resumeStage3 !== undefined,
      validateResult: validateStage3Result,
      runFresh: (onEvent) =>
        stage3Runner({
          reportPath: stage2EvidencePath,
          ...(ollamaClient !== undefined ? { client: ollamaClient } : {}),
          ...sharedStorageOptions,
          onEvent
        }),
      runResume: (runId, onEvent) =>
        stage3Resumer({
          runId,
          ...(ollamaClient !== undefined ? { client: ollamaClient } : {}),
          ...sharedStorageOptions,
          onEvent
        })
    });
    if (stage3Abort) return stage3Abort;

    if (interruption.isRequested()) {
      const signal = interruption.getSignal() ?? "SIGINT";
      return finish("interrupted", null, `Pipeline interrupted by ${signal} after stage3 completed.`);
    }

    return finish("completed", null, null);
  } finally {
    unsubscribeSignal?.();
    unsubscribeForceExit();
    lockHandle.release();
  }
}

function printUsage(): void {
  console.log("Usage:");
  console.log("  npm run pipeline -- [options]");
  console.log("  npm run pipeline -- --resume <pipeline-id> [--retry-failed] [options]");
  console.log("");
  console.log("Options:");
  console.log(`  --target <path>        Target repository path (default: ${DEFAULT_PIPELINE_TARGET_REPO})`);
  console.log(`  --project <key>        SonarQube Cloud project key (default: ${DEFAULT_PIPELINE_SONAR_PROJECT})`);
  console.log(`  --branch <name>        SonarQube Cloud branch (default: ${DEFAULT_PIPELINE_SONAR_BRANCH})`);
  console.log(`  --model <name>         Local Ollama model (default: OLLAMA_MODEL or ${DEFAULT_OLLAMA_MODEL})`);
  console.log("  --store <path>         Override Omega workflow store path");
  console.log("  --runs-dir <path>      Override evidence output directory (manifests saved in <runs-dir>/pipelines/)");
  console.log("  --resume <pipeline-id> Resume an interrupted/failed pipeline from its persisted manifest");
  console.log("  --retry-failed         Explicitly start a new attempt for a terminal tool-level failure (preserves completed stages)");
  console.log("  -h, --help             Show this help message");
}

async function main(): Promise<void> {
  const args = parsePipelineArgs(process.argv.slice(2));
  if (args.help) {
    printUsage();
    return;
  }

  const interruptionController = createInterruptionController();
  const unsubForceExit = interruptionController.onForceExit((signal) => {
    console.error(
      `Second ${signal} received; exiting immediately. Any in-flight Omega checkpoint may NOT have been persisted.`
    );
    // Defer exit by one tick so all synchronous force-exit listeners (manifest update + lock release) run first.
    setImmediate(() => process.exit(signalExitCode(signal)));
  });

  const onSigint = () => interruptionController.request("SIGINT");
  const onSigterm = () => interruptionController.request("SIGTERM");
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);

  try {
    const pipelineOptions: RunNightWatchPipelineOptions = {
      interruptionController,
      retryFailed: args.retryFailed,
      ...(args.resumePipelineId !== undefined ? { resumePipelineId: args.resumePipelineId } : {}),
      ...(!args.resumePipelineId || args.explicitTargetRepoPath ? { targetRepoPath: args.targetRepoPath } : {}),
      ...(!args.resumePipelineId || args.explicitSonarProjectKey ? { sonarProjectKey: args.sonarProjectKey } : {}),
      ...(!args.resumePipelineId || args.explicitSonarBranch ? { sonarBranch: args.sonarBranch } : {}),
      ...(args.explicitModel && args.model !== undefined ? { model: args.model } : {}),
      ...(args.explicitStorePath && args.storePath !== undefined ? { storePath: args.storePath } : {}),
      ...(args.explicitRunsDir && args.runsDir !== undefined ? { runsDir: args.runsDir } : {})
    };

    const summary = await runNightWatchPipeline(pipelineOptions);
    console.log(JSON.stringify(redactJsonWithEnv(summary as unknown as JsonObject, process.env), null, 2));
    process.exitCode = summary.exitCode;
  } finally {
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
    unsubForceExit();
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  main().catch((error: unknown) => {
    console.error(`Pipeline error: ${formatError(error, process.env)}`);
    process.exitCode = 1;
  });
}
