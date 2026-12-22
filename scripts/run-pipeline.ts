import path from "node:path";
import { fileURLToPath } from "node:url";
import type { JsonObject } from "@future-agi/omega-core";
import {
  runStage1Audit,
  type RunStage1AuditOptions,
  type Stage1AuditExecutionResult
} from "../omega/audit-workflow.js";
import { loadOllamaConfigFromEnv, OllamaClient, OllamaClientError } from "../omega/ollama-client.js";
import { RiskSchemaError } from "../omega/risk-schema.js";
import { DEFAULT_OLLAMA_MODEL } from "../omega/risk-types.js";
import {
  runRiskAnalysis,
  type RiskAnalysisExecutionResult,
  type RunRiskAnalysisOptions
} from "../omega/risk-workflow.js";
import { redactJson, redactText, TargetRepositoryError } from "../omega/security.js";
import { SonarQubeError } from "../omega/sonarqube-client.js";
import {
  runSonarQubeAudit,
  type RunSonarQubeAuditOptions,
  type SonarQubeAuditExecutionResult
} from "../omega/sonarqube-workflow.js";

export const DEFAULT_PIPELINE_TARGET_REPO = "/home/sharan/nightwatch-sample-app";
export const DEFAULT_PIPELINE_SONAR_PROJECT = "sharan31on_nightwatch-sample-app";
export const DEFAULT_PIPELINE_SONAR_BRANCH = "main";
export const PIPELINE_SUMMARY_SCHEMA_VERSION = "nightwatch.pipeline-summary/v1";

export const PIPELINE_REMEDIATION_STATUS = {
  enabled: false as const,
  tirionInvoked: false as const,
  reason: "Tirion remediation, automatic fixes, and source modifications are disabled in the integrated Stage 1-3 pipeline."
};

export interface PipelineCliArgs {
  readonly targetRepoPath: string;
  readonly sonarProjectKey: string;
  readonly sonarBranch: string;
  readonly model?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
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
  readonly overallStatus: "completed" | "failed";
  readonly failedStage: "stage1" | "stage2" | "stage3" | null;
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

export interface RunNightWatchPipelineOptions {
  readonly targetRepoPath?: string;
  readonly sonarProjectKey?: string;
  readonly sonarBranch?: string;
  readonly model?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly ollamaClient?: OllamaClient;
  readonly runStage1?: (options: RunStage1AuditOptions) => Promise<Stage1AuditExecutionResult>;
  readonly runStage2?: (options: RunSonarQubeAuditOptions) => Promise<SonarQubeAuditExecutionResult>;
  readonly runStage3?: (options: RunRiskAnalysisOptions) => Promise<RiskAnalysisExecutionResult>;
}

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

function formatError(error: unknown): string {
  if (
    error instanceof TargetRepositoryError ||
    error instanceof SonarQubeError ||
    error instanceof OllamaClientError ||
    error instanceof RiskSchemaError
  ) {
    return redactText(`[${error.code}] ${error.message}`);
  }
  if (error instanceof Error) {
    return redactText(error.message);
  }
  return redactText(String(error));
}

function buildStageSummary(
  result: Stage1AuditExecutionResult | SonarQubeAuditExecutionResult | RiskAnalysisExecutionResult,
  error?: string
): PipelineStageSummary {
  return {
    runId: result.record.id,
    workflowId: result.record.workflowId,
    status: result.record.status,
    overallStatus: result.report?.overallStatus ?? null,
    evidenceFilePath: result.evidenceFilePath ?? null,
    startedAt: result.record.startedAt ?? null,
    endedAt: result.record.endedAt ?? null,
    ...(error !== undefined ? { error: redactText(error) } : {})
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
      i += 1;
    } else if (arg === "--project") {
      sonarProjectKey = readRequiredValue(arg, i);
      i += 1;
    } else if (arg === "--branch") {
      sonarBranch = readRequiredValue(arg, i);
      i += 1;
    } else if (arg === "--model") {
      model = readRequiredValue(arg, i);
      i += 1;
    } else if (arg === "--store") {
      storePath = readRequiredValue(arg, i);
      i += 1;
    } else if (arg === "--runs-dir") {
      runsDir = readRequiredValue(arg, i);
      i += 1;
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
    help
  };
}

function buildFindingCounts(
  stage1: Stage1AuditExecutionResult | undefined,
  stage2: SonarQubeAuditExecutionResult | undefined,
  stage3: RiskAnalysisExecutionResult | undefined
): PipelineFindingCounts {
  return {
    stage1FileCount: stage1?.report?.summary.fileCount ?? null,
    stage1NpmVulnerabilityTotal: stage1?.report?.summary.npmVulnerabilityTotal ?? null,
    stage1TrackedSensitiveFiles: stage1?.report?.summary.trackedSensitiveFileCount ?? null,
    stage2OpenIssues: stage2?.report?.summary.openIssueCount ?? null,
    stage2TotalReported: stage2?.report?.summary.totalReported ?? null,
    stage2FailingQualityGateConditions: stage2?.report?.summary.failingConditionCount ?? null,
    stage2AlertStatus: stage2?.report?.summary.alertStatus ?? null,
    stage3TotalOriginalFindings: stage3?.report?.summary.totalOriginalFindings ?? null,
    stage3AssessedCount: stage3?.report?.summary.assessedCount ?? null,
    stage3FailedCount: stage3?.report?.summary.failedCount ?? null,
    stage3MissingOrMismatchedCount: stage3?.report?.summary.missingOrMismatchedCount ?? null,
    stage3PriorityCounts: stage3?.report?.summary.priorityCounts ?? null
  };
}

/**
 * Runs NightWatch Stages 1 -> 2 -> 3 sequentially with strict fail-closed gating.
 * Preserves Omega checkpoints and run-evidence files; Tirion remediation remains disabled.
 */
export async function runNightWatchPipeline(
  options: RunNightWatchPipelineOptions = {}
): Promise<NightWatchPipelineSummary> {
  const env = options.env ?? process.env;
  const startedAt = new Date().toISOString();
  const targetRepoPath = options.targetRepoPath ?? DEFAULT_PIPELINE_TARGET_REPO;
  const sonarProjectKey = options.sonarProjectKey ?? DEFAULT_PIPELINE_SONAR_PROJECT;
  const sonarBranch = options.sonarBranch ?? DEFAULT_PIPELINE_SONAR_BRANCH;
  const resolvedModel =
    options.ollamaClient?.model ??
    options.model?.trim() ??
    (env.OLLAMA_MODEL?.trim() || DEFAULT_OLLAMA_MODEL);

  const stage1Runner = options.runStage1 ?? runStage1Audit;
  const stage2Runner = options.runStage2 ?? runSonarQubeAudit;
  const stage3Runner = options.runStage3 ?? runRiskAnalysis;

  const sharedStorageOptions = {
    ...(options.storePath !== undefined ? { storePath: options.storePath } : {}),
    ...(options.runsDir !== undefined ? { runsDir: options.runsDir } : {})
  };

  let stage1Result: Stage1AuditExecutionResult | undefined;
  let stage2Result: SonarQubeAuditExecutionResult | undefined;
  let stage3Result: RiskAnalysisExecutionResult | undefined;

  let stage1Summary: PipelineStageSummary = emptyStageSummary();
  let stage2Summary: PipelineStageSummary = emptyStageSummary();
  let stage3Summary: PipelineStageSummary = emptyStageSummary();

  const finish = (
    overallStatus: "completed" | "failed",
    failedStage: "stage1" | "stage2" | "stage3" | null,
    error: string | null
  ): NightWatchPipelineSummary => ({
    schemaVersion: PIPELINE_SUMMARY_SCHEMA_VERSION,
    overallStatus,
    failedStage,
    error: error !== null ? redactText(error) : null,
    startedAt,
    endedAt: new Date().toISOString(),
    targetRepoPath,
    sonarProjectKey,
    sonarBranch,
    ollamaModel: resolvedModel,
    remediation: PIPELINE_REMEDIATION_STATUS,
    stages: {
      stage1: stage1Summary,
      stage2: stage2Summary,
      stage3: stage3Summary
    },
    findingCounts: buildFindingCounts(stage1Result, stage2Result, stage3Result)
  });

  // Stage 1: Read-only repository audit
  try {
    stage1Result = await stage1Runner({
      repoPath: targetRepoPath,
      ...sharedStorageOptions
    });
  } catch (error) {
    const message = formatError(error);
    stage1Summary = { ...emptyStageSummary("error"), error: message };
    return finish("failed", "stage1", message);
  }

  const stage1Error = validateStage1Result(stage1Result);
  if (stage1Error) {
    stage1Summary = buildStageSummary(stage1Result, stage1Error);
    return finish("failed", "stage1", stage1Error);
  }
  stage1Summary = buildStageSummary(stage1Result);

  // Stage 2: Read-only SonarQube Cloud audit
  try {
    stage2Result = await stage2Runner({
      projectKey: sonarProjectKey,
      branch: sonarBranch,
      ...sharedStorageOptions
    });
  } catch (error) {
    const message = formatError(error);
    stage2Summary = { ...emptyStageSummary("error"), error: message };
    return finish("failed", "stage2", message);
  }

  const stage2Error = validateStage2Result(stage2Result);
  if (stage2Error) {
    stage2Summary = buildStageSummary(stage2Result, stage2Error);
    return finish("failed", "stage2", stage2Error);
  }
  stage2Summary = buildStageSummary(stage2Result);

  // Stage 3: Local Ollama AI risk analysis (advisory only)
  const stage2EvidencePath = stage2Result.evidenceFilePath!;
  let ollamaClient: OllamaClient | undefined = options.ollamaClient;
  if (!ollamaClient && !options.runStage3) {
    try {
      const cfg = loadOllamaConfigFromEnv(env);
      ollamaClient = new OllamaClient({
        baseUrl: cfg.baseUrl,
        model: options.model?.trim() || cfg.model,
        timeoutMs: cfg.timeoutMs
      });
    } catch (error) {
      const message = formatError(error);
      stage3Summary = { ...emptyStageSummary("error"), error: message };
      return finish("failed", "stage3", message);
    }
  }

  try {
    stage3Result = await stage3Runner({
      reportPath: stage2EvidencePath,
      ...(ollamaClient !== undefined ? { client: ollamaClient } : {}),
      ...sharedStorageOptions
    });
  } catch (error) {
    const message = formatError(error);
    stage3Summary = { ...emptyStageSummary("error"), error: message };
    return finish("failed", "stage3", message);
  }

  const stage3Error = validateStage3Result(stage3Result);
  if (stage3Error) {
    stage3Summary = buildStageSummary(stage3Result, stage3Error);
    return finish("failed", "stage3", stage3Error);
  }
  stage3Summary = buildStageSummary(stage3Result);

  return finish("completed", null, null);
}

function printUsage(): void {
  console.log("Usage:");
  console.log("  npm run pipeline -- [options]");
  console.log("");
  console.log("Options:");
  console.log(`  --target <path>    Target repository path (default: ${DEFAULT_PIPELINE_TARGET_REPO})`);
  console.log(`  --project <key>    SonarQube Cloud project key (default: ${DEFAULT_PIPELINE_SONAR_PROJECT})`);
  console.log(`  --branch <name>    SonarQube Cloud branch (default: ${DEFAULT_PIPELINE_SONAR_BRANCH})`);
  console.log(`  --model <name>     Local Ollama model (default: OLLAMA_MODEL or ${DEFAULT_OLLAMA_MODEL})`);
  console.log("  --store <path>     Override Omega workflow store path");
  console.log("  --runs-dir <path>  Override evidence output directory");
  console.log("  -h, --help         Show this help message");
}

async function main(): Promise<void> {
  const args = parsePipelineArgs(process.argv.slice(2));
  if (args.help) {
    printUsage();
    return;
  }

  const summary = await runNightWatchPipeline({
    targetRepoPath: args.targetRepoPath,
    sonarProjectKey: args.sonarProjectKey,
    sonarBranch: args.sonarBranch,
    ...(args.model !== undefined ? { model: args.model } : {}),
    ...(args.storePath !== undefined ? { storePath: args.storePath } : {}),
    ...(args.runsDir !== undefined ? { runsDir: args.runsDir } : {})
  });

  console.log(JSON.stringify(redactJson(summary as unknown as JsonObject), null, 2));

  if (summary.overallStatus !== "completed") {
    process.exitCode = 1;
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  main().catch((error: unknown) => {
    console.error(`Pipeline error: ${formatError(error)}`);
    process.exitCode = 1;
  });
}
