import { mkdir, writeFile } from "node:fs/promises";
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
  type WorkflowBreakpoints,
  type WorkflowRunRecord
} from "@future-agi/omega-core";
import {
  defineWorkflow,
  inputStep,
  outputStep,
  toolStep,
  workflowEdge,
  type OmegaWorkflow
} from "@future-agi/omega-core/framework";
import { createStage1AuditTools } from "./audit-tools.js";
import { NIGHTWATCH_ROOT, redactJson, validateTargetRepoPath } from "./security.js";
import { DEFAULT_WORKFLOW_STORE_PATH, NightWatchRunStore } from "./store.js";
import type { Stage1AuditReport } from "./types.js";

export const STAGE1_WORKFLOW_ID = "nightwatch-stage1-audit";
export const DEFAULT_RUNS_DIR = path.join(NIGHTWATCH_ROOT, "runs");

export interface BuildStage1WorkflowResult {
  readonly omegaWorkflow: OmegaWorkflow;
  readonly workflow: AgentWorkflow;
  readonly tools: ReturnType<typeof createStage1AuditTools>;
}

/**
 * Builds the deterministic, strictly read-only Stage 1 Omega workflow:
 *   input -> repo_inventory -> git_audit -> npm_audit -> audit_report_assemble -> output
 *
 * Notice: no LLM calls, no write tools, and Tirion remediation is intentionally absent/disabled.
 */
export function buildStage1AuditWorkflow(): BuildStage1WorkflowResult {
  const tools = createStage1AuditTools();
  const [repoInventoryTool, gitAuditTool, npmAuditTool, assembleTool] = tools;

  const omegaWorkflow = defineWorkflow({
    id: STAGE1_WORKFLOW_ID,
    name: "NightWatch Stage 1 Read-Only Audit",
    description:
      "Deterministic read-only repository audit using real filesystem inventory, git checks, and npm audit with persistent Omega checkpoints. Tirion remediation is disabled in Stage 1.",
    steps: [
      inputStep("input", {
        label: "Target Repository Input",
        description: "Validated absolute path to a separate sample repository."
      }),
      toolStep("repo_inventory", repoInventoryTool, {
        label: "Repository Inventory",
        description: "Read-only filesystem scan of target repository.",
        arguments: {
          repoPath: "{{input.repoPath}}"
        }
      }),
      toolStep("git_audit", gitAuditTool, {
        label: "Git Audit",
        description: "Read-only Git checks via execFile.",
        arguments: {
          repoPath: "{{input.repoPath}}"
        }
      }),
      toolStep("npm_audit", npmAuditTool, {
        label: "npm Audit",
        description: "Read-only npm audit when package.json and lockfile exist.",
        arguments: {
          repoPath: "{{input.repoPath}}"
        }
      }),
      toolStep("audit_report_assemble", assembleTool, {
        label: "Assemble Audit Report",
        description: "Combines real tool receipts into a redacted Stage 1 report.",
        arguments: {
          repoPath: "{{input.repoPath}}",
          inventory: "{{nodes.repo_inventory.content}}",
          git: "{{nodes.git_audit.content}}",
          npmAudit: "{{nodes.npm_audit.content}}"
        }
      }),
      outputStep("final", {
        label: "Final Audit Report",
        description: "Redacted Stage 1 audit report.",
        inputFrom: "nodes.audit_report_assemble.content"
      })
    ],
    edges: [
      workflowEdge("input", "repo_inventory"),
      workflowEdge("repo_inventory", "git_audit"),
      workflowEdge("git_audit", "npm_audit"),
      workflowEdge("npm_audit", "audit_report_assemble"),
      workflowEdge("audit_report_assemble", "final")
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

function createStage1Runner(options: {
  readonly store: NightWatchRunStore;
  readonly journalRunId: string;
  readonly tools: ReturnType<typeof createStage1AuditTools>;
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

function eventToJson(event: AgentWorkflowStreamEvent): JsonObject {
  return redactJson({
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
  });
}

export interface RunStage1AuditOptions {
  readonly repoPath: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly writeEvidenceFile?: boolean;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly journalId?: string;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
}

export interface Stage1AuditExecutionResult {
  readonly run: AgentWorkflowRunOutput;
  readonly record: WorkflowRunRecord;
  readonly report?: Stage1AuditReport;
  readonly evidenceFilePath?: string;
  readonly storePath: string;
}

async function writeSafeEvidenceFile(
  runsDir: string,
  record: WorkflowRunRecord,
  report: Stage1AuditReport | undefined
): Promise<string> {
  await mkdir(runsDir, { recursive: true });
  const filePath = path.join(runsDir, `${record.id}.json`);
  const payload = redactJson({
    schemaVersion: "nightwatch.run-evidence/v1",
    runId: record.id,
    workflowId: record.workflowId,
    traceId: record.traceId,
    status: record.status,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    startedAt: record.startedAt,
    endedAt: record.endedAt,
    supersteps: record.run.supersteps,
    checkpointIds: record.run.checkpoints.map((cp) => cp.id),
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
  } as unknown as JsonObject);

  await writeFile(filePath, JSON.stringify(payload, null, 2) + "\n", "utf8");
  return filePath;
}

function extractReport(run: AgentWorkflowRunOutput): Stage1AuditReport | undefined {
  if (run.status !== "succeeded") return undefined;
  if (!run.output || typeof run.output !== "object" || Array.isArray(run.output)) {
    return undefined;
  }
  const obj = run.output as Record<string, unknown>;
  if (obj.schemaVersion === "nightwatch.stage1-audit/v1") {
    return obj as unknown as Stage1AuditReport;
  }
  return undefined;
}

/**
 * Executes a real read-only Stage 1 audit workflow against a separate sample repository,
 * persisting every superstep checkpoint into FileWorkflowRunStore.
 */
export async function runStage1Audit(options: RunStage1AuditOptions): Promise<Stage1AuditExecutionResult> {
  const canonicalRepoPath = await validateTargetRepoPath(options.repoPath);
  const storePath = options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH;
  const runsDir = options.runsDir ?? DEFAULT_RUNS_DIR;
  const store = new NightWatchRunStore(storePath);
  const { workflow, tools } = buildStage1AuditWorkflow();

  const runInput: AgentWorkflowRunInput = {
    input: {
      repoPath: canonicalRepoPath
    },
    workspaceId: "nightwatch-stage1",
    userId: "local-operator",
    metadata: {
      targetRepoPath: canonicalRepoPath,
      stage: "stage1-read-only-audit",
      remediationEnabled: false
    }
  };

  const streamEvents: JsonObject[] = [];
  const journalRunId = options.journalId ?? `stage1-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const startedAt = new Date().toISOString();
  let checkpointIndex = 0;

  const runner = createStage1Runner({
    store,
    journalRunId,
    tools,
    ...(options.breakpoints !== undefined ? { breakpoints: options.breakpoints } : {}),
    onEvent(event) {
      streamEvents.push(eventToJson(event));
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
          targetRepoPath: canonicalRepoPath,
          journalRunId,
          remediationEnabled: false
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
      targetRepoPath: canonicalRepoPath,
      stage: "stage1-read-only-audit",
      journalRunId,
      remediationEnabled: false
    }
  });

  const report = extractReport(run);
  const evidenceFilePath = options.writeEvidenceFile === false
    ? undefined
    : await writeSafeEvidenceFile(runsDir, record, report);

  return {
    run,
    record,
    ...(report !== undefined ? { report } : {}),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: store.filePath
  };
}

export interface ResumeStage1AuditOptions {
  readonly runId: string;
  readonly checkpointId?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly writeEvidenceFile?: boolean;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
}

/**
 * Resumes a paused or failed Stage 1 audit workflow run directly from its persisted
 * checkpoint in FileWorkflowRunStore without re-running completed nodes.
 */
export async function resumeStage1Audit(options: ResumeStage1AuditOptions): Promise<Stage1AuditExecutionResult> {
  const storePath = options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH;
  const runsDir = options.runsDir ?? DEFAULT_RUNS_DIR;
  const store = new NightWatchRunStore(storePath);
  const { record: previousRecord, checkpoint } = await store.getResumableCheckpoint(
    options.runId,
    options.checkpointId ?? "latest"
  );

  const rawRepoPath = (previousRecord.input.input as { repoPath?: string } | null)?.repoPath;
  if (!rawRepoPath) {
    throw new Error(`Stored workflow run ${options.runId} is missing input.repoPath.`);
  }
  const canonicalRepoPath = await validateTargetRepoPath(rawRepoPath);
  const { workflow, tools } = buildStage1AuditWorkflow();

  const journalRunId =
    typeof previousRecord.metadata?.journalRunId === "string"
      ? previousRecord.metadata.journalRunId
      : previousRecord.id;

  const streamEvents: JsonObject[] = [...previousRecord.streamEvents];
  let checkpointIndex = 0;

  const runner = createStage1Runner({
    store,
    journalRunId,
    tools,
    ...(options.breakpoints !== undefined ? { breakpoints: options.breakpoints } : {}),
    onEvent(event) {
      streamEvents.push(eventToJson(event));
      options.onEvent?.(event);
    },
    async onCheckpoint(nextCheckpoint, context) {
      const isFirst = checkpointIndex === 0;
      checkpointIndex += 1;
      await store.appendCheckpoint({
        workflow,
        input: previousRecord.input,
        runId: context.workflowRunId,
        traceId: context.traceId,
        status: nextCheckpoint.phase === "failed" ? "failed" : "waiting",
        startedAt: previousRecord.startedAt,
        endedAt: nextCheckpoint.createdAt,
        supersteps: nextCheckpoint.superstep + 1,
        checkpoint: nextCheckpoint,
        metadata: {
          targetRepoPath: canonicalRepoPath,
          journalRunId,
          resumedFromRunId: previousRecord.id,
          resumedFromCheckpointId: checkpoint.id,
          remediationEnabled: false
        },
        isFirst
      });
    }
  });

  const run = await runner.resume(workflow, previousRecord.input, {
    checkpoint,
    previousSteps: previousRecord.run.steps,
    previousCheckpoints: previousRecord.run.checkpoints,
    runId: previousRecord.id,
    allowGraphChange: false
  });

  const record = await store.saveRun({
    workflow,
    input: previousRecord.input,
    run,
    streamEvents,
    metadata: {
      ...(previousRecord.metadata ?? {}),
      targetRepoPath: canonicalRepoPath,
      journalRunId,
      resumedFromRunId: previousRecord.id,
      resumedFromCheckpointId: checkpoint.id,
      remediationEnabled: false
    }
  });

  const report = extractReport(run);
  const evidenceFilePath = options.writeEvidenceFile === false
    ? undefined
    : await writeSafeEvidenceFile(runsDir, record, report);

  return {
    run,
    record,
    ...(report !== undefined ? { report } : {}),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: store.filePath
  };
}
