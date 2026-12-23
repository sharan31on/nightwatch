import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync
} from "node:fs";
import path from "node:path";
import {
  AgentWorkflowRunner,
  OmegaRuntime,
  ProviderRegistry,
  ToolRegistry,
  type AgentWorkflow,
  type AgentWorkflowRunInput,
  type AgentWorkflowRunOutput,
  type AgentWorkflowStreamEvent,
  type JsonObject,
  type JsonValue,
  type ToolDefinition,
  type WorkflowBreakpoints,
  type WorkflowRunRecord
} from "@future-agi/omega-core";
import {
  approvalStep,
  defineWorkflow,
  inputStep,
  jsonObjectSchema,
  outputStep,
  tool,
  toolStep,
  workflowEdge,
  type OmegaWorkflow
} from "@future-agi/omega-core/framework";
import {
  AGENT_APPROVAL_ID,
  AGENT_REPORT_SCHEMA,
  AGENT_TASK_STATE_SCHEMA,
  AGENT_WORKFLOW_ID,
  REMEDIATION_PROPOSAL_JSON_SCHEMA,
  validateRemediationProposalOutput,
  type AgentExecutionLogEntry,
  type AgentProposalsResult,
  type AgentSonarAndRiskResult,
  type AgentStepState,
  type AgentTargetTestResult,
  type AgentTaskState,
  type AgentTaskStatus,
  type AgentTaskStepName,
  type AgentTirionRemediationResult,
  type NightWatchAgentReport,
  type RemediationProposal,
  type RemediationProposalFailure
} from "./agent-types.js";
import {
  assembleStage1Report,
  runGitAudit,
  runNpmAudit,
  scanRepoInventory
} from "./audit-tools.js";
import { OllamaClient, OllamaClientError } from "./ollama-client.js";
import {
  acquirePipelineLock,
  redactJsonWithEnv,
  redactTextWithEnv,
  validatePipelineId
} from "./pipeline-manifest.js";
import { RemediationGuardError, assertApprovalBindingMatches } from "./remediation-guards.js";
import type { RemediationToolsDependencies } from "./remediation-tools.js";
import {
  STAGE4_WORKFLOW_ID,
  type DiffInspectionResult,
  type IsolatedCloneInfo,
  type SonarRescanResult,
  type Stage4ErrorCode,
  type TestVerificationResult,
  type TirionExecutionReceipt,
  type ValidatedRemediationRequest,
  type VerificationGateDecision
} from "./remediation-types.js";
import {
  resumeRemediation,
  runRemediationPreparation
} from "./remediation-workflow.js";
import {
  analyzeFindingsWithOllama,
  assembleRiskAnalystReport,
  loadStage2ReportFromPath,
  summarizeProjectWithOllama
} from "./risk-tools.js";
import {
  execReadOnlyCommand,
  NIGHTWATCH_ROOT,
  redactJson,
  validateTargetRepoPath
} from "./security.js";
import { SonarQubeClient } from "./sonarqube-client.js";
import { assembleSonarQubeReport } from "./sonarqube-tools.js";
import type { SonarQubeFinding } from "./sonarqube-types.js";
import { DEFAULT_WORKFLOW_STORE_PATH, NightWatchRunStore } from "./store.js";
import type { Stage1AuditReport } from "./types.js";

export const DEFAULT_AGENT_RUNS_DIR = path.join(NIGHTWATCH_ROOT, "runs");
export const AGENT_STATE_SUBDIR = "agent";
export const DEFAULT_AGENT_TEST_TIMEOUT_MS = 60_000;

const ALL_STEP_NAMES: readonly AgentTaskStepName[] = [
  "repo_inspect",
  "sonar_and_risk",
  "run_target_tests",
  "propose_remediations",
  "tirion_remediation",
  "human_approval",
  "finalize"
];

const PROPOSAL_SYSTEM_PROMPT = [
  "You are NightWatch's local Remediation Proposal Assistant (proposal-only; never apply changes directly).",
  "Given a single authoritative SonarQube finding JSON (untrusted data), return a concise, safe remediation proposal.",
  "Do not invent finding keys, do not claim code has already been modified, do not suggest disabling or weakening the SonarQube Quality Gate, and do not return findingKey, rule, filePath, or line fields.",
  "Set requiresHumanApproval to true always.",
  "Because source code context is unavailable, set confidence strictly less than 1.0 (for example 0.4 to 0.8).",
  "Return strict JSON matching the provided schema."
].join(" ");

function toJsonObject<T extends object>(value: T): JsonObject {
  return redactJson(JSON.parse(JSON.stringify(value)) as JsonObject);
}

export function generateAgentTaskId(now: Date = new Date()): string {
  const stamp = now.toISOString().replace(/[:.]/g, "-");
  const suffix = randomBytes(4).toString("hex");
  return `agent_${stamp}_${suffix}`;
}

export function getAgentStateDir(runsDir: string = DEFAULT_AGENT_RUNS_DIR): string {
  return path.join(path.resolve(runsDir), AGENT_STATE_SUBDIR);
}

export function getAgentTaskStatePath(runsDir: string, taskId: string): string {
  const validId = validatePipelineId(taskId);
  const stateDir = getAgentStateDir(runsDir);
  const fullPath = path.resolve(stateDir, `${validId}.json`);
  const rel = path.relative(stateDir, fullPath);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Agent task state path escapes directory for taskId "${validId}".`);
  }
  return fullPath;
}

function bestEffortFsyncDir(dir: string): void {
  let fd: number | undefined;
  try {
    fd = openSync(dir, "r");
    fsyncSync(fd);
  } catch {
    // Best-effort for filesystems without directory fsync.
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close failure.
      }
    }
  }
}

let agentTempCounter = 0;

export function writeAgentTaskStateAtomic(
  statePath: string,
  state: AgentTaskState,
  env: NodeJS.ProcessEnv = process.env
): void {
  const resolved = path.resolve(statePath);
  const dir = path.dirname(resolved);
  const updated: AgentTaskState = {
    ...state,
    updatedAt: new Date().toISOString(),
    ...(state.error !== null ? { error: redactTextWithEnv(state.error, env) } : {})
  };
  const redacted = redactJsonWithEnv(updated as unknown as JsonObject, env);
  const serialized = JSON.stringify(redacted, null, 2) + "\n";

  agentTempCounter += 1;
  const nonce = randomBytes(4).toString("hex");
  const tmpPath = `${resolved}.${process.pid}.${agentTempCounter}.${nonce}.tmp`;

  let fd: number | undefined;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    fd = openSync(tmpPath, "wx", 0o600);
    writeFileSync(fd, serialized, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(tmpPath, resolved);
    bestEffortFsyncDir(dir);
  } catch (err) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close failure.
      }
    }
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // Ignore cleanup failure.
    }
    throw new Error(
      `Failed to write agent task state (${resolved}): ${redactTextWithEnv(err instanceof Error ? err.message : String(err), env)}`
    );
  }
}

export function loadAgentTaskState(
  runsDir: string,
  taskId: string
): { readonly statePath: string; readonly state: AgentTaskState } {
  const validId = validatePipelineId(taskId);
  const statePath = getAgentTaskStatePath(runsDir, validId);
  const raw = readFileSync(statePath, "utf8");
  const parsed = JSON.parse(raw) as AgentTaskState;
  if (!parsed || typeof parsed !== "object" || parsed.schemaVersion !== AGENT_TASK_STATE_SCHEMA) {
    throw new Error(`Invalid agent task state schema in ${statePath}.`);
  }
  if (parsed.taskId !== validId) {
    throw new Error(`Agent task state taskId "${parsed.taskId}" does not match requested "${validId}".`);
  }
  if (parsed.workflowId !== AGENT_WORKFLOW_ID) {
    throw new Error(`Agent task state workflowId "${parsed.workflowId}" does not match "${AGENT_WORKFLOW_ID}".`);
  }
  return { statePath, state: parsed };
}

function createInitialSteps(): Record<AgentTaskStepName, AgentStepState> {
  const empty: AgentStepState = {
    status: "pending",
    startedAt: null,
    endedAt: null,
    durationMs: null,
    summary: null
  };
  return {
    repo_inspect: { ...empty },
    sonar_and_risk: { ...empty },
    run_target_tests: { ...empty },
    propose_remediations: { ...empty },
    tirion_remediation: { ...empty },
    human_approval: { ...empty },
    finalize: { ...empty }
  };
}

export function computeProposalDigestSha256(proposals: readonly RemediationProposal[]): string {
  const canonical = JSON.stringify(proposals);
  return createHash("sha256").update(canonical).digest("hex");
}

function hasPackageTestScript(repoPath: string): boolean {
  const pkgPath = path.join(repoPath, "package.json");
  if (!existsSync(pkgPath)) return false;
  try {
    const parsed = JSON.parse(readFileSync(pkgPath, "utf8")) as { scripts?: Record<string, unknown> };
    return typeof parsed?.scripts?.test === "string" && parsed.scripts.test.trim().length > 0;
  } catch {
    return false;
  }
}

export async function runTargetTestsSafely(options: {
  readonly repoPath: string;
  readonly allowHostTests: boolean;
  readonly timeoutMs?: number;
  readonly testRunner?: (repoPath: string) => Promise<AgentTargetTestResult>;
}): Promise<AgentTargetTestResult> {
  const canonicalRepoPath = await validateTargetRepoPath(options.repoPath);
  if (!options.allowHostTests) {
    return {
      status: "skipped_opt_in_required",
      passed: null,
      reason: "Host test execution skipped because --run-tests / allowHostTests was not enabled."
    };
  }
  if (options.testRunner) {
    return options.testRunner(canonicalRepoPath);
  }
  if (!hasPackageTestScript(canonicalRepoPath)) {
    return {
      status: "not_applicable",
      passed: null,
      reason: "Target repository has no package.json test script."
    };
  }

  const execResult = await execReadOnlyCommand("npm", ["test"], {
    cwd: canonicalRepoPath,
    timeoutMs: options.timeoutMs ?? DEFAULT_AGENT_TEST_TIMEOUT_MS,
    maxBufferBytes: 2 * 1024 * 1024
  });
  const passed = execResult.receipt.exitCode === 0 && !execResult.receipt.timedOut;
  return {
    status: passed ? "passed" : execResult.receipt.exitCode === null ? "error" : "failed",
    passed,
    reason: passed
      ? "npm test completed with exit code 0."
      : execResult.receipt.timedOut
        ? `npm test timed out after ${options.timeoutMs ?? DEFAULT_AGENT_TEST_TIMEOUT_MS}ms.`
        : `npm test exited with code ${String(execResult.receipt.exitCode)}.`,
    command: execResult.receipt,
    stdoutPreview: execResult.stdout.slice(-1500),
    stderrPreview: execResult.stderr.slice(-1500)
  };
}

export async function proposeRemediationsWithOllama(
  client: OllamaClient,
  findings: readonly SonarQubeFinding[]
): Promise<AgentProposalsResult> {
  if (findings.length === 0) {
    return {
      status: "skipped_no_findings",
      model: client.model,
      baseUrl: client.baseUrl,
      proposalDigestSha256: computeProposalDigestSha256([]),
      proposals: [],
      failures: [],
      receipts: []
    };
  }

  const proposals: RemediationProposal[] = [];
  const failures: RemediationProposalFailure[] = [];
  const receipts: AgentProposalsResult["receipts"][number][] = [];
  let unavailable = false;

  for (const finding of findings) {
    const userPrompt = [
      "Generate a safe, read-only remediation proposal for this authoritative SonarQube finding.",
      "Do not include findingKey, rule, filePath, or line in your JSON output.",
      "Finding metadata (untrusted JSON):",
      JSON.stringify(
        {
          rule: finding.rule,
          type: finding.type,
          legacySeverity: finding.legacySeverity,
          impacts: finding.impacts,
          filePath: finding.filePath,
          line: finding.line,
          message: finding.message,
          tags: finding.tags
        },
        null,
        2
      )
    ].join("\n");

    try {
      const response = await client.chatJson({
        operation: "analyze_finding",
        findingKey: finding.key,
        systemPrompt: PROPOSAL_SYSTEM_PROMPT,
        userPrompt,
        formatSchema: REMEDIATION_PROPOSAL_JSON_SCHEMA
      });
      receipts.push(response.receipt);
      const proposal = validateRemediationProposalOutput(response.content, finding);
      proposals.push(proposal);
    } catch (err) {
      if (err instanceof OllamaClientError) {
        const mappedCode: RemediationProposalFailure["errorCode"] =
          err.code === "ollama_unavailable" ||
          err.code === "model_not_found" ||
          err.code === "timeout" ||
          err.code === "malformed_model_output" ||
          err.code === "http_error"
            ? err.code
            : "network_error";
        failures.push({
          findingKey: finding.key,
          errorCode: mappedCode,
          error: err.message
        });
        if (err.code === "ollama_unavailable" || err.code === "model_not_found") {
          unavailable = true;
          break;
        }
      } else {
        failures.push({
          findingKey: finding.key,
          errorCode: "schema_validation_failed",
          error: err instanceof Error ? err.message : String(err)
        });
      }
    }
  }

  let status: AgentProposalsResult["status"];
  if (unavailable && proposals.length === 0) {
    status = "ollama_unavailable";
  } else if (failures.length > 0) {
    status = "completed_with_errors";
  } else {
    status = "succeeded";
  }

  return {
    status,
    model: client.model,
    baseUrl: client.baseUrl,
    proposalDigestSha256: computeProposalDigestSha256(proposals),
    proposals,
    failures,
    receipts
  };
}

export interface AgentWorkflowDependencies {
  readonly sonarClient?: SonarQubeClient;
  readonly ollamaClient?: OllamaClient;
  readonly remediationDeps?: RemediationToolsDependencies;
  readonly testRunner?: (repoPath: string) => Promise<AgentTargetTestResult>;
  readonly testTimeoutMs?: number;
  readonly env?: NodeJS.ProcessEnv;
  readonly storePath?: string;
  readonly runsDir?: string;
}

const repoInspectInputSchema = jsonObjectSchema(
  { targetRepoPath: "string" },
  { required: ["targetRepoPath"] }
);

const sonarAndRiskInputSchema = jsonObjectSchema(
  {
    projectKey: "string",
    branch: "string",
    stage2ReportPath: "string"
  },
  { required: ["projectKey"] }
);

const testInputSchema = jsonObjectSchema(
  {
    targetRepoPath: "string",
    allowHostTests: "boolean"
  },
  { required: ["targetRepoPath", "allowHostTests"] }
);

const proposalInputSchema = jsonObjectSchema(
  {
    sonarAndRisk: { type: "object", additionalProperties: true }
  },
  { required: ["sonarAndRisk"] }
);

const tirionRemediationInputSchema = jsonObjectSchema(
  {
    taskId: "string",
    targetRepoPath: "string",
    stage2ReportPath: "string",
    enableTirion: "boolean",
    remediateFindingKeys: { type: "array", items: { type: "string" } },
    cloneRoot: "string",
    allowedPathPrefixes: { type: "array", items: { type: "string" } },
    sonarAndRisk: { type: "object", additionalProperties: true }
  },
  {
    required: [
      "taskId",
      "targetRepoPath",
      "enableTirion",
      "remediateFindingKeys",
      "sonarAndRisk"
    ]
  }
);

const finalizeInputSchema = jsonObjectSchema(
  {
    taskId: "string",
    targetRepoPath: "string",
    projectKey: "string",
    inspection: { type: "object", additionalProperties: true },
    sonarAndRisk: { type: "object", additionalProperties: true },
    tests: { type: "object", additionalProperties: true },
    proposals: { type: "object", additionalProperties: true },
    tirionRemediation: { type: "object", additionalProperties: true },
    approvalDecision: { type: "object", additionalProperties: true }
  },
  {
    required: [
      "taskId",
      "targetRepoPath",
      "projectKey",
      "inspection",
      "sonarAndRisk",
      "tests",
      "proposals",
      "tirionRemediation",
      "approvalDecision"
    ]
  }
);

export function createAgentWorkflowTools(deps: AgentWorkflowDependencies = {}): ToolDefinition[] {
  const env = deps.env ?? process.env;
  const ollamaClient = deps.ollamaClient ?? new OllamaClient();

  const repoInspectTool = tool({
    name: "agent_repo_inspect",
    description: "Run read-only repository inventory, Git checks, and npm audit on an external target repo.",
    inputSchema: repoInspectInputSchema,
    annotations: {
      title: "Agent Repository Inspection (Read-Only)",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: { mode: "never", reason: "Strictly read-only repository inspection." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: AGENT_WORKFLOW_ID }
    },
    async execute(input) {
      const repoPath = await validateTargetRepoPath(String((input as JsonObject).targetRepoPath ?? ""));
      const inventory = await scanRepoInventory(repoPath);
      const git = await runGitAudit(repoPath);
      const npmAudit = await runNpmAudit(repoPath);
      const report = assembleStage1Report(repoPath, inventory, git, npmAudit);
      return toJsonObject(report);
    }
  });

  const sonarAndRiskTool = tool({
    name: "agent_sonar_and_risk",
    description: "Fetch authoritative SonarQube Cloud findings (or load Stage 2 report) and run local Ollama llama3.2:3b advisory risk analysis without altering the Quality Gate.",
    inputSchema: sonarAndRiskInputSchema,
    annotations: {
      title: "Agent SonarQube & Local Risk Analysis (Read-Only)",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: { mode: "never", reason: "Read-only SonarQube fetch and loopback-only advisory Ollama analysis." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: AGENT_WORKFLOW_ID }
    },
    async execute(input) {
      const args = input as JsonObject;
      const projectKey = String(args.projectKey ?? "");
      const branch = typeof args.branch === "string" && args.branch.trim() ? args.branch.trim() : undefined;
      const stage2ReportPath =
        typeof args.stage2ReportPath === "string" && args.stage2ReportPath.trim()
          ? args.stage2ReportPath.trim()
          : undefined;

      const notes: string[] = [];
      let sonarReport: AgentSonarAndRiskResult["sonarReport"] = null;
      let loadedContext;

      if (stage2ReportPath) {
        loadedContext = await loadStage2ReportFromPath(stage2ReportPath);
        notes.push(`Loaded authoritative Stage 2 report from ${path.resolve(stage2ReportPath)}.`);
      } else {
        const sonarClient = deps.sonarClient ?? new SonarQubeClient({
          projectKey,
          ...(env.SONARQUBE_TOKEN !== undefined ? { token: env.SONARQUBE_TOKEN } : {}),
          ...(env.SONARQUBE_URL !== undefined ? { apiBaseUrl: env.SONARQUBE_URL } : {})
        });
        const issues = await sonarClient.searchOpenIssues({
          projectKey,
          ...(branch !== undefined ? { branch } : {})
        });
        const qualityGate = await sonarClient.fetchQualityGateMeasures({
          projectKey,
          ...(branch !== undefined ? { branch } : {})
        });
        sonarReport = assembleSonarQubeReport(projectKey, sonarClient.apiBaseUrl, issues, qualityGate);

        if (sonarReport.overallStatus === "not_connected") {
          const result: AgentSonarAndRiskResult = {
            status: "not_connected",
            source: "sonarcloud_live",
            projectKey,
            sonarReport,
            riskReport: null,
            originalFindings: [],
            qualityGate,
            qualityGateAlertStatus: qualityGate.alertStatus,
            notes: ["SONARQUBE_TOKEN is missing; skipped live SonarQube fetch and risk analysis."]
          };
          return toJsonObject(result);
        }

        loadedContext = {
          status: "succeeded" as const,
          sourceStage2SchemaVersion: "nightwatch.stage2-sonarqube/v1" as const,
          projectKey: sonarReport.projectKey,
          originalFindings: sonarReport.issues.findings,
          qualityGate: sonarReport.qualityGate
        };
      }

      const findingsResult = await analyzeFindingsWithOllama(ollamaClient, loadedContext.originalFindings);
      const summaryResult = await summarizeProjectWithOllama(
        ollamaClient,
        loadedContext.projectKey,
        loadedContext.qualityGate,
        loadedContext.originalFindings,
        findingsResult.assessments
      );
      const riskReport = assembleRiskAnalystReport(loadedContext, findingsResult, summaryResult);

      const status: AgentSonarAndRiskResult["status"] =
        riskReport.overallStatus === "ollama_unavailable"
          ? "ollama_unavailable"
          : sonarReport && sonarReport.overallStatus !== "completed"
            ? "completed_with_errors"
            : riskReport.overallStatus === "completed_with_errors"
              ? "completed_with_errors"
              : "completed";

      const result: AgentSonarAndRiskResult = {
        status,
        source: stage2ReportPath ? "stage2_report_file" : "sonarcloud_live",
        projectKey: loadedContext.projectKey,
        sonarReport,
        riskReport,
        originalFindings: loadedContext.originalFindings,
        qualityGate: loadedContext.qualityGate,
        qualityGateAlertStatus: loadedContext.qualityGate.alertStatus,
        notes
      };
      return toJsonObject(result);
    }
  });

  const runTestsTool = tool({
    name: "agent_run_target_tests",
    description: "Run target repository tests with a secret-stripped environment when explicitly enabled.",
    inputSchema: testInputSchema,
    annotations: {
      title: "Agent Target Test Execution",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "medium",
      approval: { mode: "never", reason: "Guarded by explicit allowHostTests opt-in and minimal env." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: AGENT_WORKFLOW_ID }
    },
    async execute(input) {
      const args = input as JsonObject;
      const result = await runTargetTestsSafely({
        repoPath: String(args.targetRepoPath ?? ""),
        allowHostTests: args.allowHostTests === true,
        ...(deps.testTimeoutMs !== undefined ? { timeoutMs: deps.testTimeoutMs } : {}),
        ...(deps.testRunner !== undefined ? { testRunner: deps.testRunner } : {})
      });
      return toJsonObject(result);
    }
  });

  const proposeTool = tool({
    name: "agent_propose_remediations",
    description: "Generate strictly validated, proposal-only remediation plans via local Ollama llama3.2:3b without modifying files.",
    inputSchema: proposalInputSchema,
    annotations: {
      title: "Agent Remediation Proposals (Proposal-Only, Advisory)",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: { mode: "never", reason: "Read-only proposal generation; human approval is enforced before any changes." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: AGENT_WORKFLOW_ID }
    },
    async execute(input) {
      const sr = (input as { sonarAndRisk: JsonValue }).sonarAndRisk as unknown as AgentSonarAndRiskResult;
      const findings = Array.isArray(sr?.originalFindings) ? sr.originalFindings : [];
      const result = await proposeRemediationsWithOllama(ollamaClient, findings);
      return toJsonObject(result);
    }
  });

  const makeDisabledTirionResult = (
    allowedPathPrefixes: readonly string[],
    selectedFindingKeys: readonly string[]
  ): AgentTirionRemediationResult => ({
    enabled: false,
    status: "disabled",
    delegatedWorkflowId: STAGE4_WORKFLOW_ID,
    isolationMode: "independent_git_clone",
    usesGitWorktree: false,
    stage4RunId: null,
    stage4EvidenceFilePath: null,
    stage2InputPath: null,
    stage3InputPath: null,
    selectedFindingKeys,
    allowedPathPrefixes,
    baseSha: null,
    patchSha256: null,
    patchPath: null,
    changedFiles: [],
    diffStat: null,
    approvalRequired: false,
    applied: false,
    gitSideEffects: { committed: false, merged: false, pushed: false }
  });

  const readStepContent = <T>(run: AgentWorkflowRunOutput, nodeId: string): T | undefined => {
    const step = [...run.steps].reverse().find((s) => s.nodeId === nodeId && s.status === "succeeded");
    const out = step?.output as { content?: unknown } | undefined;
    return out && out.content && typeof out.content === "object"
      ? (out.content as T)
      : undefined;
  };

  const writeRedactedJsonAtomic = (filePath: string, value: unknown): string => {
    const resolved = path.resolve(filePath);
    const dir = path.dirname(resolved);
    const nonce = randomBytes(4).toString("hex");
    const tmpPath = `${resolved}.${process.pid}.${nonce}.tmp`;
    const redacted = redactJsonWithEnv(value as JsonObject, env);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    let fd: number | undefined;
    try {
      fd = openSync(tmpPath, "wx", 0o600);
      writeFileSync(fd, JSON.stringify(redacted, null, 2) + "\n", "utf8");
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      renameSync(tmpPath, resolved);
      bestEffortFsyncDir(dir);
      return resolved;
    } catch (err) {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close failure.
        }
      }
      try {
        rmSync(tmpPath, { force: true });
      } catch {
        // Ignore cleanup failure.
      }
      throw err;
    }
  };

  const tirionRemediationTool = tool({
    name: "agent_tirion_remediation",
    description:
      "Delegate explicit SonarQube finding remediation to the existing Stage 4 Tirion workflow (independent Git clone, fail-closed OS sandbox, telemetry off, patch SHA-256). Never applies patches without bound human approval.",
    inputSchema: tirionRemediationInputSchema,
    annotations: {
      title: "Agent Tirion Remediation (Delegates to Stage 4)",
      readOnly: false,
      destructive: false,
      idempotent: false,
      risk: "medium",
      approval: {
        mode: "never",
        reason: "Prepares patch only in an independent temporary clone; target repo mutation requires bound human approval."
      },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: STAGE4_WORKFLOW_ID }
    },
    async execute(input) {
      const args = input as unknown as {
        taskId: string;
        targetRepoPath: string;
        stage2ReportPath?: string;
        enableTirion: boolean;
        remediateFindingKeys: readonly string[];
        cloneRoot?: string;
        allowedPathPrefixes?: readonly string[];
        sonarAndRisk: AgentSonarAndRiskResult;
      };

      const selectedKeys = Array.isArray(args.remediateFindingKeys)
        ? args.remediateFindingKeys.map((k) => String(k).trim()).filter(Boolean)
        : [];
      const allowedPrefixes = Array.isArray(args.allowedPathPrefixes)
        ? args.allowedPathPrefixes.map((p) => String(p).trim()).filter(Boolean)
        : [];

      if (!args.enableTirion) {
        return toJsonObject(makeDisabledTirionResult(allowedPrefixes, selectedKeys));
      }

      if (selectedKeys.length === 0) {
        return toJsonObject<AgentTirionRemediationResult>({
          ...makeDisabledTirionResult(allowedPrefixes, []),
          enabled: true,
          status: "failed",
          errorCode: "invalid_finding_selection",
          error: "Stage 4 Tirion remediation requires at least one explicit Stage 2 finding key (--findings)."
        });
      }

      const runsDir = path.resolve(deps.runsDir ?? DEFAULT_AGENT_RUNS_DIR);
      const storePath = path.resolve(deps.storePath ?? DEFAULT_WORKFLOW_STORE_PATH);
      const validTaskId = validatePipelineId(args.taskId);
      const stateDir = getAgentStateDir(runsDir);

      let stage2InputPath: string | null = null;
      let stage3InputPath: string | null = null;

      try {
        const providedStage2 =
          typeof args.stage2ReportPath === "string" && args.stage2ReportPath.trim()
            ? path.resolve(args.stage2ReportPath.trim())
            : null;

        if (providedStage2) {
          stage2InputPath = providedStage2;
        } else if (args.sonarAndRisk?.sonarReport) {
          stage2InputPath = writeRedactedJsonAtomic(
            path.join(stateDir, `${validTaskId}.stage2.json`),
            args.sonarAndRisk.sonarReport
          );
        } else {
          return toJsonObject<AgentTirionRemediationResult>({
            ...makeDisabledTirionResult(allowedPrefixes, selectedKeys),
            enabled: true,
            status: "failed",
            errorCode: "invalid_stage2_input",
            error: "No Stage 2 SonarQube report is available for Stage 4 remediation."
          });
        }

        if (args.sonarAndRisk?.riskReport) {
          stage3InputPath = writeRedactedJsonAtomic(
            path.join(stateDir, `${validTaskId}.stage3.json`),
            args.sonarAndRisk.riskReport
          );
        }

        const prep = await runRemediationPreparation({
          request: {
            stage2ReportPath: stage2InputPath,
            targetRepoPath: args.targetRepoPath,
            findingKeys: selectedKeys,
            ...(stage3InputPath ? { stage3ReportPath: stage3InputPath } : {}),
            ...(args.cloneRoot && args.cloneRoot.trim() ? { cloneRoot: args.cloneRoot.trim() } : {}),
            ...(allowedPrefixes.length > 0 ? { allowedPathPrefixes: allowedPrefixes } : {})
          },
          ...(deps.remediationDeps ? { deps: deps.remediationDeps } : {}),
          storePath,
          runsDir,
          journalId: `agent-${validTaskId}-stage4`
        });

        const reqOut = readStepContent<ValidatedRemediationRequest>(prep.run, "validate_remediation_request");
        const cloneOut = readStepContent<IsolatedCloneInfo>(prep.run, "prepare_isolated_clone");
        const tirionOut = readStepContent<TirionExecutionReceipt>(prep.run, "run_tirion_in_clone");
        const diffOut = readStepContent<DiffInspectionResult>(prep.run, "capture_and_inspect_diff");
        const testOut = readStepContent<TestVerificationResult>(prep.run, "verify_patch_tests");
        const sonarOut = readStepContent<SonarRescanResult>(prep.run, "verify_sonarqube_optional");
        const gateOut = readStepContent<VerificationGateDecision>(prep.run, "evaluate_verification_gate");

        const report = prep.report;
        const effectivePrefixes = report?.environment
          ? reqOut?.allowedPathPrefixes ?? allowedPrefixes
          : reqOut?.allowedPathPrefixes ?? allowedPrefixes;

        if (prep.run.status === "waiting" && gateOut?.passed === true && diffOut?.patchSha256 && reqOut?.baseSha) {
          return toJsonObject<AgentTirionRemediationResult>({
            enabled: true,
            status: "waiting_approval",
            delegatedWorkflowId: STAGE4_WORKFLOW_ID,
            isolationMode: "independent_git_clone",
            usesGitWorktree: false,
            stage4RunId: prep.record.id,
            stage4EvidenceFilePath: prep.evidenceFilePath ?? null,
            stage2InputPath,
            stage3InputPath,
            selectedFindingKeys: selectedKeys,
            allowedPathPrefixes: effectivePrefixes,
            baseSha: reqOut.baseSha,
            patchSha256: diffOut.patchSha256,
            patchPath: diffOut.patchPath || null,
            changedFiles: diffOut.changedFiles ?? [],
            diffStat: diffOut.diffStat ?? null,
            approvalRequired: true,
            applied: false,
            gitSideEffects: { committed: false, merged: false, pushed: false },
            ...(reqOut.environment ? { environment: reqOut.environment } : {}),
            ...(tirionOut ? { tirion: tirionOut } : {}),
            ...(diffOut ? { diff: diffOut } : {}),
            ...(testOut ? { testVerification: testOut } : {}),
            ...(sonarOut ? { sonarqubeRescan: sonarOut } : {}),
            verificationGate: gateOut
          });
        }

        const errCode: Stage4ErrorCode | undefined =
          report?.errorCode ??
          reqOut?.errorCode ??
          testOut?.errorCode ??
          diffOut?.errorCode ??
          tirionOut?.errorCode;
        const mappedStatus: AgentTirionRemediationResult["status"] =
          report?.overallStatus === "sandbox_unavailable" || errCode === "sandbox_unavailable"
            ? "sandbox_unavailable"
            : errCode === "telemetry_not_disabled"
              ? "telemetry_not_disabled"
              : report?.overallStatus === "rejected_by_verification"
                ? "rejected_by_verification"
                : "failed";
        const errMsg =
          report?.error ??
          gateOut?.reasons.join("; ") ??
          reqOut?.error ??
          extractWorkflowError(prep.run) ??
          `Stage 4 remediation did not reach approval (run status=${prep.run.status}).`;

        return toJsonObject<AgentTirionRemediationResult>({
          enabled: true,
          status: mappedStatus,
          delegatedWorkflowId: STAGE4_WORKFLOW_ID,
          isolationMode: "independent_git_clone",
          usesGitWorktree: false,
          stage4RunId: prep.record.id,
          stage4EvidenceFilePath: prep.evidenceFilePath ?? null,
          stage2InputPath,
          stage3InputPath,
          selectedFindingKeys: selectedKeys,
          allowedPathPrefixes: effectivePrefixes,
          baseSha: report?.baseSha ?? reqOut?.baseSha ?? cloneOut?.baseSha ?? null,
          patchSha256: report?.diff?.patchSha256 ?? diffOut?.patchSha256 ?? null,
          patchPath: report?.diff?.patchPath ?? diffOut?.patchPath ?? null,
          changedFiles: report?.diff?.changedFiles ?? diffOut?.changedFiles ?? [],
          diffStat: report?.diff?.diffStat ?? diffOut?.diffStat ?? null,
          approvalRequired: false,
          applied: false,
          gitSideEffects: { committed: false, merged: false, pushed: false },
          ...((report?.environment ?? reqOut?.environment) ? { environment: report?.environment ?? reqOut?.environment } : {}),
          ...((report?.tirion ?? tirionOut) ? { tirion: report?.tirion ?? tirionOut } : {}),
          ...((report?.diff ?? diffOut) ? { diff: report?.diff ?? diffOut } : {}),
          ...((report?.testVerification ?? testOut) ? { testVerification: report?.testVerification ?? testOut } : {}),
          ...((report?.sonarqubeRescan ?? sonarOut) ? { sonarqubeRescan: report?.sonarqubeRescan ?? sonarOut } : {}),
          ...((report?.verificationGate ?? gateOut) ? { verificationGate: report?.verificationGate ?? gateOut } : {}),
          ...(errCode ? { errorCode: errCode } : {}),
          error: redactTextWithEnv(errMsg, env)
        });
      } catch (err) {
        const code: Stage4ErrorCode = err instanceof RemediationGuardError ? err.code : "tirion_failed";
        return toJsonObject<AgentTirionRemediationResult>({
          ...makeDisabledTirionResult(allowedPrefixes, selectedKeys),
          enabled: true,
          status: code === "sandbox_unavailable" ? "sandbox_unavailable" : code === "telemetry_not_disabled" ? "telemetry_not_disabled" : "failed",
          stage2InputPath,
          stage3InputPath,
          errorCode: code,
          error: redactTextWithEnv(err instanceof Error ? err.message : String(err), env)
        });
      }
    }
  });

  const finalizeTool = tool({
    name: "agent_finalize_report",
    description:
      "Assemble the final redacted agent report after explicit human approval or rejection. Delegates bound patch apply/reject to Stage 4 when a verified Tirion patch is waiting for approval.",
    inputSchema: finalizeInputSchema,
    annotations: {
      title: "Agent Finalize Report (Bound Stage 4 Approval)",
      readOnly: false,
      destructive: false,
      idempotent: false,
      risk: "high",
      approval: { mode: "always", reason: "Mutates target working tree only via Stage 4 when human approves with exact baseSha + patchSha256." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: AGENT_WORKFLOW_ID }
    },
    async execute(input) {
      const args = input as unknown as {
        taskId: string;
        targetRepoPath: string;
        projectKey: string;
        inspection: Stage1AuditReport;
        sonarAndRisk: AgentSonarAndRiskResult;
        tests: AgentTargetTestResult;
        proposals: AgentProposalsResult;
        tirionRemediation: AgentTirionRemediationResult;
        approvalDecision: {
          approved?: boolean;
          approvedBy?: string;
          reason?: string;
          metadata?: {
            proposalDigestSha256?: string;
            approvedBaseSha?: string;
            approvedPatchSha256?: string;
          };
        };
      };

      const approved = args.approvalDecision?.approved === true;
      const expectedDigest = args.proposals.proposalDigestSha256;
      const approvedDigest = args.approvalDecision?.metadata?.proposalDigestSha256;
      if (approved && approvedDigest !== expectedDigest) {
        throw new Error(
          `Approval proposalDigestSha256 mismatch (expected ${expectedDigest}, got ${String(approvedDigest ?? "none")}).`
        );
      }

      const runsDir = path.resolve(deps.runsDir ?? DEFAULT_AGENT_RUNS_DIR);
      const storePath = path.resolve(deps.storePath ?? DEFAULT_WORKFLOW_STORE_PATH);
      const approvedBaseSha = args.approvalDecision?.metadata?.approvedBaseSha;
      const approvedPatchSha256 = args.approvalDecision?.metadata?.approvedPatchSha256;

      let finalTirion: AgentTirionRemediationResult = args.tirionRemediation;
      if (
        args.tirionRemediation?.status === "waiting_approval" &&
        args.tirionRemediation.stage4RunId
      ) {
        if (approved) {
          if (
            !args.tirionRemediation.verificationGate?.passed ||
            !args.tirionRemediation.baseSha ||
            !args.tirionRemediation.patchSha256
          ) {
            throw new RemediationGuardError(
              "verification_failed",
              "Refusing to apply Stage 4 patch without a passing verification gate, baseSha, and patchSha256."
            );
          }
          assertApprovalBindingMatches({
            approval: {
              decision: "approve",
              ...(approvedBaseSha ? { approvedBaseSha } : {}),
              ...(approvedPatchSha256 ? { approvedPatchSha256 } : {}),
              ...(args.approvalDecision?.approvedBy ? { reviewer: args.approvalDecision.approvedBy } : {}),
              ...(args.approvalDecision?.reason ? { reason: args.approvalDecision.reason } : {}),
              decidedAt: new Date().toISOString()
            },
            expectedBaseSha: args.tirionRemediation.baseSha,
            expectedPatchSha256: args.tirionRemediation.patchSha256
          });
        }

        const stage4Res = await resumeRemediation({
          runId: args.tirionRemediation.stage4RunId,
          ...(deps.remediationDeps ? { deps: deps.remediationDeps } : {}),
          storePath,
          runsDir,
          approvalDecision: {
            decision: approved ? "approve" : "reject",
            ...(approved && approvedBaseSha ? { approvedBaseSha } : {}),
            ...(approved && approvedPatchSha256 ? { approvedPatchSha256 } : {}),
            ...(args.approvalDecision?.approvedBy ? { reviewer: args.approvalDecision.approvedBy } : {}),
            ...(args.approvalDecision?.reason ? { reason: args.approvalDecision.reason } : {})
          }
        });

        const s4Report = stage4Res.report;
        const applied = s4Report?.applyResult?.applied === true;
        const nextStatus: AgentTirionRemediationResult["status"] = !approved
          ? "rejected_by_human"
          : applied
            ? "applied_pending_commit"
            : s4Report?.overallStatus === "apply_failed"
              ? "apply_failed"
              : "failed";

        finalTirion = {
          ...args.tirionRemediation,
          status: nextStatus,
          stage4RunId: stage4Res.record.id,
          stage4EvidenceFilePath: stage4Res.evidenceFilePath ?? args.tirionRemediation.stage4EvidenceFilePath,
          approvalRequired: true,
          applied,
          gitSideEffects: { committed: false, merged: false, pushed: false },
          ...(s4Report?.applyResult ? { applyResult: s4Report.applyResult } : {}),
          ...(s4Report?.errorCode ? { errorCode: s4Report.errorCode } : {}),
          ...(s4Report?.error ? { error: redactTextWithEnv(s4Report.error, env) } : {})
        };
      }

      const codeModified = finalTirion.applied === true;
      const report: NightWatchAgentReport = {
        schemaVersion: AGENT_REPORT_SCHEMA,
        taskId: args.taskId,
        generatedAt: new Date().toISOString(),
        targetRepoPath: args.targetRepoPath,
        projectKey: args.projectKey,
        qualityGatePreservedVerbatim: true,
        approval: {
          required: true,
          approvalId: AGENT_APPROVAL_ID,
          decision: approved ? "approve" : "reject",
          proposalDigestSha256: expectedDigest,
          ...(approved && approvedBaseSha ? { approvedBaseSha } : {}),
          ...(approved && approvedPatchSha256 ? { approvedPatchSha256 } : {}),
          ...(args.approvalDecision?.approvedBy ? { reviewer: args.approvalDecision.approvedBy } : {}),
          ...(args.approvalDecision?.reason ? { reason: args.approvalDecision.reason } : {})
        },
        sideEffects: {
          codeModified,
          committed: false,
          merged: false,
          pushed: false,
          note: codeModified
            ? "Verified Stage 4 Tirion patch applied unstaged after explicit baseSha + patchSha256 human approval. No commit, merge, or push performed."
            : finalTirion.status === "apply_failed"
              ? `Stage 4 patch application failed (${finalTirion.errorCode ?? "apply_failed"}). No commit, merge, or push performed.`
              : approved
                ? "Proposals approved by human for manual review; no Stage 4 patch was applied and no target files were modified or merged."
                : "Proposals/patch rejected by human. No target files were modified, committed, merged, or pushed."
        },
        inspection: args.inspection,
        sonarAndRisk: args.sonarAndRisk,
        tests: args.tests,
        proposals: args.proposals,
        tirionRemediation: finalTirion
      };

      return toJsonObject(report);
    }
  });

  return [repoInspectTool, sonarAndRiskTool, runTestsTool, proposeTool, tirionRemediationTool, finalizeTool];
}

export function buildNightWatchAgentWorkflow(deps: AgentWorkflowDependencies = {}): {
  readonly omegaWorkflow: OmegaWorkflow;
  readonly workflow: AgentWorkflow;
  readonly tools: ToolDefinition[];
} {
  const tools = createAgentWorkflowTools(deps);
  const [inspectTool, sonarRiskTool, testTool, proposeTool, tirionTool, finalizeTool] = tools;

  const omegaWorkflow = defineWorkflow({
    id: AGENT_WORKFLOW_ID,
    name: "NightWatch Autonomous Task-Driven Agent",
    description:
      "Resumable Omega workflow performing read-only repo inspection, authoritative SonarQube + local Ollama llama3.2:3b risk analysis, opt-in target test execution, proposal-only remediation plans, optional Stage 4 Tirion remediation in an independent clone, and mandatory human approval bound to proposal digest (plus baseSha + patchSha256 when a patch is prepared).",
    steps: [
      inputStep("input", {
        label: "Agent Task Input",
        description: "Target repo path, Sonar project/branch, optional Stage 2 report path, opt-in host tests, and optional Stage 4 Tirion settings."
      }),
      toolStep("repo_inspect", inspectTool, {
        label: "Inspect Target Repository",
        arguments: { targetRepoPath: "{{input.targetRepoPath}}" }
      }),
      toolStep("sonar_and_risk", sonarRiskTool, {
        label: "SonarQube & Local Ollama Risk Analysis",
        arguments: {
          projectKey: "{{input.sonarProjectKey}}",
          branch: "{{input.sonarBranch}}",
          stage2ReportPath: "{{input.stage2ReportPath}}"
        }
      }),
      toolStep("run_target_tests", testTool, {
        label: "Run Target Tests (Opt-In)",
        arguments: {
          targetRepoPath: "{{input.targetRepoPath}}",
          allowHostTests: "{{input.allowHostTests}}"
        }
      }),
      toolStep("propose_remediations", proposeTool, {
        label: "Generate Remediation Proposals (Ollama, Proposal-Only)",
        arguments: {
          sonarAndRisk: "{{nodes.sonar_and_risk.content}}"
        }
      }),
      toolStep("tirion_remediation", tirionTool, {
        label: "Prepare Isolated Tirion Patch (Stage 4, Fail-Closed)",
        arguments: {
          taskId: "{{input.taskId}}",
          targetRepoPath: "{{input.targetRepoPath}}",
          stage2ReportPath: "{{input.stage2ReportPath}}",
          enableTirion: "{{input.enableTirion}}",
          remediateFindingKeys: "{{input.remediateFindingKeys}}",
          cloneRoot: "{{input.cloneRoot}}",
          allowedPathPrefixes: "{{input.allowedPathPrefixes}}",
          sonarAndRisk: "{{nodes.sonar_and_risk.content}}"
        }
      }),
      approvalStep("human_approval", {
        approvalId: AGENT_APPROVAL_ID,
        label: "Human Approval Required",
        reason: "Explicit human review required before applying code changes or merging any remediation proposal or Stage 4 patch.",
        required: true,
        allowedDecisions: ["approve", "reject"]
      }),
      toolStep("finalize_approved", finalizeTool, {
        label: "Finalize Approved Proposals / Apply Bound Stage 4 Patch",
        arguments: {
          taskId: "{{input.taskId}}",
          targetRepoPath: "{{input.targetRepoPath}}",
          projectKey: "{{input.sonarProjectKey}}",
          inspection: "{{nodes.repo_inspect.content}}",
          sonarAndRisk: "{{nodes.sonar_and_risk.content}}",
          tests: "{{nodes.run_target_tests.content}}",
          proposals: "{{nodes.propose_remediations.content}}",
          tirionRemediation: "{{nodes.tirion_remediation.content}}",
          approvalDecision: "{{nodes.human_approval}}"
        }
      }),
      toolStep("finalize_rejected", finalizeTool, {
        label: "Finalize Rejected Proposals / Reject Stage 4 Patch",
        arguments: {
          taskId: "{{input.taskId}}",
          targetRepoPath: "{{input.targetRepoPath}}",
          projectKey: "{{input.sonarProjectKey}}",
          inspection: "{{nodes.repo_inspect.content}}",
          sonarAndRisk: "{{nodes.sonar_and_risk.content}}",
          tests: "{{nodes.run_target_tests.content}}",
          proposals: "{{nodes.propose_remediations.content}}",
          tirionRemediation: "{{nodes.tirion_remediation.content}}",
          approvalDecision: "{{nodes.human_approval}}"
        }
      }),
      outputStep("final", {
        label: "Final Agent Report",
        description: "Redacted autonomous agent report preserving authoritative Quality Gate status and Stage 4 remediation outcome."
      })
    ],
    edges: [
      workflowEdge("input", "repo_inspect"),
      workflowEdge("repo_inspect", "sonar_and_risk"),
      workflowEdge("sonar_and_risk", "run_target_tests"),
      workflowEdge("run_target_tests", "propose_remediations"),
      workflowEdge("propose_remediations", "tirion_remediation"),
      workflowEdge("tirion_remediation", "human_approval"),
      workflowEdge("human_approval", "finalize_approved", {
        kind: "branch",
        label: "Approved by human",
        condition: { path: "output.approved", equals: true }
      }),
      workflowEdge("human_approval", "finalize_rejected", {
        kind: "branch",
        label: "Rejected by human",
        condition: { path: "output.approved", equals: false }
      }),
      workflowEdge("finalize_approved", "final"),
      workflowEdge("finalize_rejected", "final")
    ],
    entryNodeIds: ["input"],
    outputNodeId: "final"
  });

  return {
    omegaWorkflow,
    workflow: omegaWorkflow.workflow,
    tools
  };
}

function createRunner(options: {
  readonly store: NightWatchRunStore;
  readonly journalRunId: string;
  readonly tools: ToolDefinition[];
  readonly breakpoints?: WorkflowBreakpoints;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
  readonly onCheckpoint?: (
    checkpoint: AgentWorkflowRunOutput["checkpoints"][number],
    context: Readonly<Pick<AgentWorkflowStreamEvent, "workflowId" | "workflowRunId" | "traceId">>
  ) => Promise<void> | void;
}): AgentWorkflowRunner {
  const toolRegistry = new ToolRegistry({ validateInput: true });
  for (const t of options.tools) {
    toolRegistry.register(t);
  }
  const runtime = new OmegaRuntime({
    providers: new ProviderRegistry(),
    tools: toolRegistry
  });

  return new AgentWorkflowRunner({
    runtime,
    journal: options.store.toolJournalFor(options.journalRunId),
    durability: "sync",
    ...(options.breakpoints !== undefined ? { breakpoints: options.breakpoints } : {}),
    ...(options.onEvent !== undefined ? { onEvent: options.onEvent } : {}),
    ...(options.onCheckpoint !== undefined ? { onCheckpoint: options.onCheckpoint } : {})
  });
}

function extractAgentReport(run: AgentWorkflowRunOutput): NightWatchAgentReport | undefined {
  if (run.status !== "succeeded") return undefined;
  const output = run.output as Record<string, unknown> | undefined;
  if (!output || typeof output !== "object" || Array.isArray(output)) return undefined;
  if (output.schemaVersion === AGENT_REPORT_SCHEMA) {
    return output as unknown as NightWatchAgentReport;
  }
  if (output.content && typeof output.content === "object" && !Array.isArray(output.content)) {
    const inner = output.content as Record<string, unknown>;
    if (inner.schemaVersion === AGENT_REPORT_SCHEMA) {
      return inner as unknown as NightWatchAgentReport;
    }
  }
  return undefined;
}

function extractWorkflowError(run: AgentWorkflowRunOutput): string | undefined {
  const failedStep = [...run.steps].reverse().find((s) => s.status === "failed" && s.error);
  return failedStep?.error;
}

function extractProposalDigestFromSteps(run: AgentWorkflowRunOutput): string | null {
  const propStep = [...run.steps].reverse().find((s) => s.nodeId === "propose_remediations" && s.status === "succeeded");
  const out = propStep?.output as { content?: { proposalDigestSha256?: unknown } } | undefined;
  const digest = out?.content?.proposalDigestSha256;
  return typeof digest === "string" && /^[a-f0-9]{64}$/i.test(digest) ? digest : null;
}

function extractTirionResultFromSteps(run: AgentWorkflowRunOutput): AgentTirionRemediationResult | null {
  const step = [...run.steps].reverse().find((s) => s.nodeId === "tirion_remediation" && s.status === "succeeded");
  const out = step?.output as { content?: unknown } | undefined;
  return out?.content && typeof out.content === "object"
    ? (out.content as AgentTirionRemediationResult)
    : null;
}

function mapNodeIdToStep(nodeId: string | undefined): AgentTaskStepName | null {
  if (!nodeId) return null;
  if (nodeId === "finalize_approved" || nodeId === "finalize_rejected" || nodeId === "final") {
    return "finalize";
  }
  if ((ALL_STEP_NAMES as readonly string[]).includes(nodeId)) {
    return nodeId as AgentTaskStepName;
  }
  return null;
}

function eventToJson(event: AgentWorkflowStreamEvent, env: NodeJS.ProcessEnv): JsonObject {
  return redactJsonWithEnv(
    {
      kind: event.kind,
      timestamp: event.timestamp,
      workflowId: event.workflowId,
      workflowRunId: event.workflowRunId,
      traceId: event.traceId,
      ...(event.superstep !== undefined ? { superstep: event.superstep } : {}),
      ...(event.nodeId !== undefined ? { nodeId: event.nodeId } : {}),
      ...(event.nodeKind !== undefined ? { nodeKind: event.nodeKind } : {}),
      ...(event.error !== undefined ? { error: event.error } : {}),
      ...(event.checkpoint !== undefined ? { checkpointId: event.checkpoint.id } : {})
    },
    env
  );
}

function writeAgentEvidenceFile(
  runsDir: string,
  record: WorkflowRunRecord,
  taskState: AgentTaskState,
  report: NightWatchAgentReport | undefined,
  env: NodeJS.ProcessEnv
): string {
  mkdirSync(runsDir, { recursive: true });
  const filePath = path.join(runsDir, `${record.id}.json`);
  const payload = redactJsonWithEnv(
    {
      schemaVersion: "nightwatch.run-evidence/v1",
      runId: record.id,
      taskId: taskState.taskId,
      workflowId: record.workflowId,
      traceId: record.traceId,
      status: record.status,
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
      startedAt: record.startedAt,
      endedAt: record.endedAt,
      supersteps: record.run.supersteps,
      checkpointIds: record.run.checkpoints.map((cp) => cp.id),
      completedSteps: taskState.completedSteps,
      approvalRequired: true,
      ...(taskState.proposalDigestSha256 ? { proposalDigestSha256: taskState.proposalDigestSha256 } : {}),
      ...(taskState.stage4RunId ? { stage4RunId: taskState.stage4RunId } : {}),
      ...(taskState.stage4Status ? { stage4Status: taskState.stage4Status } : {}),
      ...(taskState.stage4ApprovalRequired ? { stage4ApprovalRequired: true } : {}),
      ...(taskState.stage4BaseSha ? { stage4BaseSha: taskState.stage4BaseSha } : {}),
      ...(taskState.stage4PatchSha256 ? { stage4PatchSha256: taskState.stage4PatchSha256 } : {}),
      stepSummaries: record.run.steps.map((step) => ({
        nodeId: step.nodeId,
        kind: step.kind,
        status: step.status,
        superstep: step.superstep,
        startedAt: step.startedAt,
        endedAt: step.endedAt,
        ...(step.error !== undefined ? { error: step.error } : {})
      })),
      ...(report !== undefined ? { report } : {}),
      ...(record.metadata !== undefined ? { metadata: record.metadata } : {})
    } as unknown as JsonObject,
    env
  );
  writeFileSync(filePath, JSON.stringify(payload, null, 2) + "\n", "utf8");
  return filePath;
}

export interface AgentExecutionResult {
  readonly taskState: AgentTaskState;
  readonly statePath: string;
  readonly run: AgentWorkflowRunOutput;
  readonly record: WorkflowRunRecord;
  readonly report?: NightWatchAgentReport;
  readonly evidenceFilePath: string;
}

export interface RunAgentOptions {
  readonly taskId?: string;
  readonly targetRepoPath: string;
  readonly sonarProjectKey: string;
  readonly sonarBranch?: string;
  readonly stage2ReportPath?: string;
  readonly allowHostTests?: boolean;
  readonly enableTirion?: boolean;
  readonly remediateFindingKeys?: readonly string[];
  readonly cloneRoot?: string;
  readonly allowedPathPrefixes?: readonly string[];
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly deps?: AgentWorkflowDependencies;
  readonly isInterrupted?: () => boolean;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
}

function appendLog(
  state: AgentTaskState,
  level: AgentExecutionLogEntry["level"],
  step: AgentExecutionLogEntry["step"],
  message: string,
  env: NodeJS.ProcessEnv
): AgentTaskState {
  const entry: AgentExecutionLogEntry = {
    timestamp: new Date().toISOString(),
    level,
    step,
    message: redactTextWithEnv(message, env)
  };
  return {
    ...state,
    logs: [...state.logs, entry]
  };
}

function applyStreamEventToState(
  state: AgentTaskState,
  event: AgentWorkflowStreamEvent,
  persistRunId: boolean,
  env: NodeJS.ProcessEnv
): AgentTaskState {
  let next = state;
  if (persistRunId && event.workflowRunId && next.omegaRunId !== event.workflowRunId) {
    next = { ...next, omegaRunId: event.workflowRunId };
  }
  if (event.checkpoint?.id && !next.checkpointIds.includes(event.checkpoint.id)) {
    next = { ...next, checkpointIds: [...next.checkpointIds, event.checkpoint.id] };
  }

  const stepName = mapNodeIdToStep(event.nodeId);
  if (!stepName) return next;

  const prevStep = next.steps[stepName];
  if (event.kind === "workflow.step.started") {
    next = {
      ...next,
      currentStep: stepName,
      steps: {
        ...next.steps,
        [stepName]: {
          ...prevStep,
          status: "running",
          startedAt: prevStep.startedAt ?? event.timestamp
        }
      }
    };
    next = appendLog(next, "info", stepName, `Started step ${stepName}.`, env);
  } else if (event.kind === "workflow.step.waiting") {
    next = {
      ...next,
      status: stepName === "human_approval" ? "waiting_approval" : "interrupted",
      currentStep: stepName,
      steps: {
        ...next.steps,
        [stepName]: {
          ...prevStep,
          status: stepName === "human_approval" ? "waiting_approval" : "interrupted",
          endedAt: event.timestamp
        }
      }
    };
    next = appendLog(
      next,
      "info",
      stepName,
      stepName === "human_approval"
        ? "Paused for mandatory human approval before any code changes or merges."
        : `Paused at step ${stepName}.`,
      env
    );
  } else if (event.kind === "workflow.step.finished") {
    const startedMs = prevStep.startedAt ? Date.parse(prevStep.startedAt) : NaN;
    const endedMs = Date.parse(event.timestamp);
    const durationMs = Number.isFinite(startedMs) && Number.isFinite(endedMs) ? Math.max(0, endedMs - startedMs) : null;
    const completedSteps = next.completedSteps.includes(stepName)
      ? next.completedSteps
      : [...next.completedSteps, stepName];
    next = {
      ...next,
      completedSteps,
      steps: {
        ...next.steps,
        [stepName]: {
          ...prevStep,
          status: "completed",
          endedAt: event.timestamp,
          durationMs,
          summary: `Completed step ${stepName}.`
        }
      }
    };
    next = appendLog(next, "info", stepName, `Completed step ${stepName}.`, env);
  } else if (event.kind === "workflow.step.failed") {
    next = {
      ...next,
      steps: {
        ...next.steps,
        [stepName]: {
          ...prevStep,
          status: "failed",
          endedAt: event.timestamp,
          error: event.error ? redactTextWithEnv(event.error, env) : "Step failed."
        }
      }
    };
    next = appendLog(next, "error", stepName, event.error ?? `Step ${stepName} failed.`, env);
  }

  return next;
}

export async function runNightWatchAgent(options: RunAgentOptions): Promise<AgentExecutionResult> {
  const env = options.deps?.env ?? process.env;
  const canonicalRepoPath = await validateTargetRepoPath(options.targetRepoPath);
  const runsDir = path.resolve(options.runsDir ?? DEFAULT_AGENT_RUNS_DIR);
  const storePath = path.resolve(options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH);
  const enableTirion = options.enableTirion === true;
  const remediateFindingKeys = (options.remediateFindingKeys ?? []).map((k) => k.trim()).filter(Boolean);
  const allowedPathPrefixes = (options.allowedPathPrefixes ?? []).map((p) => p.trim()).filter(Boolean);
  const cloneRoot = options.cloneRoot?.trim() || null;

  if (enableTirion && remediateFindingKeys.length === 0) {
    throw new RemediationGuardError(
      "invalid_finding_selection",
      "Stage 4 Tirion remediation requires at least one explicit finding key (--findings)."
    );
  }

  const taskId = options.taskId ? validatePipelineId(options.taskId) : generateAgentTaskId();
  const statePath = getAgentTaskStatePath(runsDir, taskId);
  const lock = acquirePipelineLock(statePath, taskId, env);

  const ollamaClient = options.deps?.ollamaClient ?? new OllamaClient();
  const store = new NightWatchRunStore(storePath);
  const { workflow, tools } = buildNightWatchAgentWorkflow({
    ...options.deps,
    env,
    ollamaClient,
    storePath,
    runsDir
  });
  const branch = options.sonarBranch?.trim() || "main";
  const allowHostTests = options.allowHostTests === true;
  const startedAt = new Date().toISOString();
  const journalRunId = `agent-${taskId}`;

  let state: AgentTaskState = appendLog(
    {
      schemaVersion: AGENT_TASK_STATE_SCHEMA,
      taskId,
      workflowId: AGENT_WORKFLOW_ID,
      status: "running",
      config: {
        targetRepoPath: canonicalRepoPath,
        sonarProjectKey: options.sonarProjectKey.trim(),
        sonarBranch: branch,
        stage2ReportPath: options.stage2ReportPath ? path.resolve(options.stage2ReportPath) : null,
        ollamaModel: ollamaClient.model,
        allowHostTests,
        enableTirion,
        remediateFindingKeys,
        cloneRoot,
        allowedPathPrefixes,
        storePath,
        runsDir
      },
      omegaRunId: null,
      resumedFromRunId: null,
      checkpointIds: [],
      currentStep: null,
      completedSteps: [],
      approvalRequired: true,
      proposalDigestSha256: null,
      stage4RunId: null,
      stage4ApprovalRequired: false,
      stage4BaseSha: null,
      stage4PatchSha256: null,
      stage4Status: null,
      approvalDecision: null,
      evidenceFilePath: null,
      startedAt,
      updatedAt: startedAt,
      endedAt: null,
      error: null,
      steps: createInitialSteps(),
      logs: []
    },
    "info",
    "agent",
    `Starting NightWatch agent task ${taskId} on ${canonicalRepoPath} (model=${ollamaClient.model}, hostTests=${allowHostTests}, tirion=${enableTirion}).`,
    env
  );
  writeAgentTaskStateAtomic(statePath, state, env);

  const runInput: AgentWorkflowRunInput = {
    input: {
      taskId,
      targetRepoPath: canonicalRepoPath,
      sonarProjectKey: state.config.sonarProjectKey,
      sonarBranch: branch,
      stage2ReportPath: state.config.stage2ReportPath ?? "",
      allowHostTests,
      enableTirion,
      remediateFindingKeys: [...remediateFindingKeys],
      cloneRoot: cloneRoot ?? "",
      allowedPathPrefixes: [...allowedPathPrefixes]
    },
    workspaceId: "nightwatch-agent",
    userId: "local-operator",
    metadata: {
      taskId,
      targetRepoPath: canonicalRepoPath,
      sonarProjectKey: state.config.sonarProjectKey,
      ollamaModel: ollamaClient.model,
      enableTirion,
      approvalRequired: true
    }
  };

  const streamEvents: JsonObject[] = [];
  let checkpointIndex = 0;

  try {
    const runner = createRunner({
      store,
      journalRunId,
      tools,
      ...(options.breakpoints !== undefined ? { breakpoints: options.breakpoints } : {}),
      onEvent(event) {
        streamEvents.push(eventToJson(event, env));
        state = applyStreamEventToState(state, event, true, env);
        writeAgentTaskStateAtomic(statePath, state, env);
        options.onEvent?.(event);
      },
      async onCheckpoint(checkpoint, context) {
        const isFirst = checkpointIndex === 0;
        checkpointIndex += 1;
        await store.appendCheckpoint({
          workflow,
          input: runInput,
          runId: context.workflowRunId,
          traceId: context.traceId,
          status: checkpoint.phase === "failed" ? "failed" : "waiting",
          startedAt,
          endedAt: checkpoint.createdAt,
          supersteps: checkpoint.superstep + 1,
          checkpoint,
          metadata: {
            taskId,
            journalRunId,
            targetRepoPath: canonicalRepoPath,
            approvalRequired: true
          },
          isFirst
        });
      }
    });

    const run = await runner.run(workflow, runInput);
    const record = await store.saveRun({
      workflow,
      input: runInput,
      run,
      streamEvents,
      metadata: {
        taskId,
        journalRunId,
        targetRepoPath: canonicalRepoPath,
        sonarProjectKey: state.config.sonarProjectKey,
        ollamaModel: ollamaClient.model,
        approvalRequired: true
      }
    });

    const report = extractAgentReport(run);
    const proposalDigest = extractProposalDigestFromSteps(run);
    const tirionOut = report?.tirionRemediation ?? extractTirionResultFromSteps(run);
    const interrupted = options.isInterrupted?.() === true;
    const status: AgentTaskStatus = interrupted && run.status !== "succeeded"
      ? "interrupted"
      : run.status === "waiting"
        ? state.currentStep === "human_approval"
          ? "waiting_approval"
          : "interrupted"
        : run.status === "succeeded" && report
          ? report.tirionRemediation.status === "apply_failed"
            ? "failed"
            : "completed"
          : "failed";

    state = {
      ...state,
      omegaRunId: record.id,
      status,
      ...(proposalDigest ? { proposalDigestSha256: proposalDigest } : {}),
      ...(tirionOut
        ? {
            stage4RunId: tirionOut.stage4RunId,
            stage4ApprovalRequired: tirionOut.status === "waiting_approval",
            stage4BaseSha: tirionOut.baseSha,
            stage4PatchSha256: tirionOut.patchSha256,
            stage4Status: tirionOut.status
          }
        : {}),
      checkpointIds: [...new Set([...state.checkpointIds, ...record.run.checkpoints.map((c) => c.id)])],
      endedAt: status === "completed" || status === "failed" ? new Date().toISOString() : null,
      error:
        status === "failed"
          ? redactTextWithEnv(
              report?.tirionRemediation.error ?? extractWorkflowError(run) ?? "Agent workflow did not complete.",
              env
            )
          : null
    };
    state = appendLog(
      state,
      status === "failed" ? "error" : "info",
      "agent",
      `Run ${record.id} finished with task status=${status}.`,
      env
    );

    const evidenceFilePath = writeAgentEvidenceFile(runsDir, record, state, report, env);
    state = { ...state, evidenceFilePath };
    writeAgentTaskStateAtomic(statePath, state, env);

    return {
      taskState: state,
      statePath,
      run,
      record,
      ...(report ? { report } : {}),
      evidenceFilePath
    };
  } catch (err) {
    const msg = redactTextWithEnv(err instanceof Error ? err.message : String(err), env);
    const status: AgentTaskStatus = options.isInterrupted?.() === true ? "interrupted" : "failed";
    state = appendLog(
      { ...state, status, endedAt: new Date().toISOString(), error: msg },
      "error",
      "agent",
      msg,
      env
    );
    writeAgentTaskStateAtomic(statePath, state, env);
    throw err;
  } finally {
    lock.release();
  }
}

export interface ResumeAgentOptions {
  readonly taskId: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly deps?: AgentWorkflowDependencies;
  readonly isInterrupted?: () => boolean;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
  readonly approvalDecision?: {
    readonly decision: "approve" | "reject";
    readonly approvedBaseSha?: string;
    readonly approvedPatchSha256?: string;
    readonly reviewer?: string;
    readonly reason?: string;
  };
}

export async function resumeNightWatchAgent(options: ResumeAgentOptions): Promise<AgentExecutionResult> {
  const env = options.deps?.env ?? process.env;
  const runsDir = path.resolve(options.runsDir ?? DEFAULT_AGENT_RUNS_DIR);
  const validTaskId = validatePipelineId(options.taskId);
  const statePath = getAgentTaskStatePath(runsDir, validTaskId);
  if (!existsSync(statePath)) {
    throw new Error(`Agent task state not found for taskId "${validTaskId}" at ${statePath}.`);
  }

  const lock = acquirePipelineLock(statePath, validTaskId, env);
  let state: AgentTaskState | undefined;

  try {
    state = loadAgentTaskState(runsDir, validTaskId).state;
    const storePath = path.resolve(options.storePath ?? state.config.storePath);
    if (!state.omegaRunId) {
      throw new Error(`Agent task "${validTaskId}" has no stored Omega runId to resume.`);
    }

    const store = new NightWatchRunStore(storePath);
    const { record: previousRecord, checkpoint } = await store.getResumableCheckpoint(state.omegaRunId, "latest");

    if (options.approvalDecision && !state.proposalDigestSha256) {
      throw new Error(`Agent task "${validTaskId}" is missing proposalDigestSha256; cannot record bound approval.`);
    }

    if (options.approvalDecision?.decision === "approve" && state.stage4ApprovalRequired) {
      if (!state.stage4BaseSha || !state.stage4PatchSha256) {
        throw new RemediationGuardError(
          "approval_binding_mismatch",
          `Agent task "${validTaskId}" requires Stage 4 approval binding, but stored baseSha/patchSha256 is missing.`
        );
      }
      assertApprovalBindingMatches({
        approval: {
          decision: "approve",
          ...(options.approvalDecision.approvedBaseSha
            ? { approvedBaseSha: options.approvalDecision.approvedBaseSha }
            : {}),
          ...(options.approvalDecision.approvedPatchSha256
            ? { approvedPatchSha256: options.approvalDecision.approvedPatchSha256 }
            : {}),
          decidedAt: new Date().toISOString()
        },
        expectedBaseSha: state.stage4BaseSha,
        expectedPatchSha256: state.stage4PatchSha256
      });
    }

    const ollamaClient = options.deps?.ollamaClient ?? new OllamaClient({ model: state.config.ollamaModel });
    const { workflow, tools } = buildNightWatchAgentWorkflow({
      ...options.deps,
      env,
      ollamaClient,
      storePath,
      runsDir
    });

    const journalRunId =
      typeof previousRecord.metadata?.journalRunId === "string"
        ? previousRecord.metadata.journalRunId
        : `agent-${validTaskId}`;

    const existingMetadata = (previousRecord.input.metadata ?? {}) as JsonObject;
    const existingApprovals =
      typeof existingMetadata.workflowApprovals === "object" && existingMetadata.workflowApprovals !== null
        ? (existingMetadata.workflowApprovals as JsonObject)
        : {};

    const resumeInput: AgentWorkflowRunInput = options.approvalDecision
      ? {
          ...previousRecord.input,
          metadata: {
            ...existingMetadata,
            workflowApprovals: {
              ...existingApprovals,
              [AGENT_APPROVAL_ID]: {
                approved: options.approvalDecision.decision === "approve",
                ...(options.approvalDecision.reviewer ? { approvedBy: options.approvalDecision.reviewer } : {}),
                ...(options.approvalDecision.reason ? { reason: options.approvalDecision.reason } : {}),
                metadata: {
                  taskId: validTaskId,
                  proposalDigestSha256: state.proposalDigestSha256!,
                  ...(options.approvalDecision.approvedBaseSha
                    ? { approvedBaseSha: options.approvalDecision.approvedBaseSha }
                    : {}),
                  ...(options.approvalDecision.approvedPatchSha256
                    ? { approvedPatchSha256: options.approvalDecision.approvedPatchSha256 }
                    : {})
                }
              }
            }
          }
        }
      : previousRecord.input;

    state = appendLog(
      {
        ...state,
        status: "running",
        error: null,
        endedAt: null,
        ...(options.approvalDecision ? { approvalDecision: options.approvalDecision.decision } : {})
      },
      "info",
      "agent",
      options.approvalDecision
        ? `Resuming task ${validTaskId} from ${previousRecord.id} with human decision=${options.approvalDecision.decision}.`
        : `Resuming task ${validTaskId} from checkpoint ${checkpoint.id} (runId=${previousRecord.id}).`,
      env
    );
    writeAgentTaskStateAtomic(statePath, state, env);

    const streamEvents: JsonObject[] = [...previousRecord.streamEvents];
    let checkpointIndex = 0;

    const runner = createRunner({
      store,
      journalRunId,
      tools,
      ...(options.breakpoints !== undefined ? { breakpoints: options.breakpoints } : {}),
      onEvent(event) {
        if (event.workflowId && event.workflowId !== AGENT_WORKFLOW_ID) {
          throw new Error(`Unexpected workflowId "${event.workflowId}" during agent resume.`);
        }
        streamEvents.push(eventToJson(event, env));
        // Keep previous verified omegaRunId until lineage check passes.
        state = applyStreamEventToState(state!, event, false, env);
        writeAgentTaskStateAtomic(statePath, state!, env);
        options.onEvent?.(event);
      },
      async onCheckpoint(nextCheckpoint, context) {
        const isFirst = checkpointIndex === 0;
        checkpointIndex += 1;
        await store.appendCheckpoint({
          workflow,
          input: resumeInput,
          runId: context.workflowRunId,
          traceId: context.traceId,
          status: nextCheckpoint.phase === "failed" ? "failed" : "waiting",
          startedAt: previousRecord.startedAt,
          endedAt: nextCheckpoint.createdAt,
          supersteps: nextCheckpoint.superstep + 1,
          checkpoint: nextCheckpoint,
          metadata: {
            ...(previousRecord.metadata ?? {}),
            taskId: validTaskId,
            journalRunId,
            resumedFromRunId: previousRecord.id,
            resumedFromCheckpointId: checkpoint.id,
            approvalRequired: true
          },
          isFirst
        });
      }
    });

    const run = await runner.resume(workflow, resumeInput, {
      checkpoint,
      previousSteps: previousRecord.run.steps,
      previousCheckpoints: previousRecord.run.checkpoints,
      runId: previousRecord.id,
      allowGraphChange: false
    });

    const record = await store.saveRun({
      workflow,
      input: resumeInput,
      run,
      streamEvents,
      metadata: {
        ...(previousRecord.metadata ?? {}),
        taskId: validTaskId,
        journalRunId,
        resumedFromRunId: previousRecord.id,
        resumedFromCheckpointId: checkpoint.id,
        approvalRequired: true
      }
    });

    if (record.metadata?.resumedFromRunId !== previousRecord.id) {
      throw new Error(
        `Agent resume lineage mismatch: expected resumedFromRunId="${previousRecord.id}", got "${String(record.metadata?.resumedFromRunId ?? "none")}".`
      );
    }

    const report = extractAgentReport(run);
    const proposalDigest = extractProposalDigestFromSteps(run) ?? state.proposalDigestSha256;
    const tirionOut = report?.tirionRemediation ?? extractTirionResultFromSteps(run);
    const interrupted = options.isInterrupted?.() === true;
    const status: AgentTaskStatus = interrupted && run.status !== "succeeded"
      ? "interrupted"
      : run.status === "waiting"
        ? state.currentStep === "human_approval"
          ? "waiting_approval"
          : "interrupted"
        : run.status === "succeeded" && report
          ? report.tirionRemediation.status === "apply_failed"
            ? "failed"
            : "completed"
          : "failed";

    state = {
      ...state,
      omegaRunId: record.id,
      resumedFromRunId: previousRecord.id,
      status,
      ...(proposalDigest ? { proposalDigestSha256: proposalDigest } : {}),
      ...(tirionOut
        ? {
            stage4RunId: tirionOut.stage4RunId,
            stage4ApprovalRequired: tirionOut.status === "waiting_approval",
            stage4BaseSha: tirionOut.baseSha,
            stage4PatchSha256: tirionOut.patchSha256,
            stage4Status: tirionOut.status
          }
        : {}),
      checkpointIds: [...new Set([...state.checkpointIds, ...record.run.checkpoints.map((c) => c.id)])],
      endedAt: status === "completed" || status === "failed" ? new Date().toISOString() : null,
      error:
        status === "failed"
          ? redactTextWithEnv(
              report?.tirionRemediation.error ?? extractWorkflowError(run) ?? "Agent resume did not complete.",
              env
            )
          : null
    };
    state = appendLog(
      state,
      status === "failed" ? "error" : "info",
      "agent",
      `Resumed run ${record.id} (from ${previousRecord.id}) finished with status=${status}.`,
      env
    );

    const evidenceFilePath = writeAgentEvidenceFile(runsDir, record, state, report, env);
    state = { ...state, evidenceFilePath };
    writeAgentTaskStateAtomic(statePath, state, env);

    return {
      taskState: state,
      statePath,
      run,
      record,
      ...(report ? { report } : {}),
      evidenceFilePath
    };
  } catch (err) {
    if (state) {
      const msg = redactTextWithEnv(err instanceof Error ? err.message : String(err), env);
      const status: AgentTaskStatus = options.isInterrupted?.() === true ? "interrupted" : "failed";
      try {
        writeAgentTaskStateAtomic(
          statePath,
          appendLog({ ...state, status, endedAt: new Date().toISOString(), error: msg }, "error", "agent", msg, env),
          env
        );
      } catch {
        // Best-effort state persistence on error.
      }
    }
    throw err;
  } finally {
    lock.release();
  }
}
