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
import { OllamaClient } from "./ollama-client.js";
import { createRiskAnalystTools } from "./risk-tools.js";
import type { RiskAnalystReport } from "./risk-types.js";
import { NIGHTWATCH_ROOT, redactJson } from "./security.js";
import { DEFAULT_WORKFLOW_STORE_PATH, NightWatchRunStore } from "./store.js";

export const STAGE3_RISK_WORKFLOW_ID = "nightwatch-stage3-risk-analyst";
const DEFAULT_RUNS_DIR = path.join(NIGHTWATCH_ROOT, "runs");

export interface BuildRiskWorkflowResult {
  readonly omegaWorkflow: OmegaWorkflow;
  readonly workflow: AgentWorkflow;
  readonly tools: ReturnType<typeof createRiskAnalystTools>;
}

/**
 * Deterministic Stage 3 AI Risk Analyst Omega workflow (local Ollama only, read-only):
 *   input -> load_stage2_report -> risk_analyze_findings -> risk_summarize_project -> risk_report_assemble -> final
 *
 * Checkpoint granularity: Omega checkpoints persist at workflow-step boundaries only.
 * Individual per-finding Ollama calls inside `risk_analyze_findings` are NOT independently
 * checkpointed and will repeat if the process crashes before that step finishes.
 */
export function buildRiskAnalystWorkflow(
  client: OllamaClient = new OllamaClient()
): BuildRiskWorkflowResult {
  const tools = createRiskAnalystTools(client);
  const [loadTool, analyzeTool, summarizeTool, assembleTool] = tools;

  const omegaWorkflow = defineWorkflow({
    id: STAGE3_RISK_WORKFLOW_ID,
    name: "NightWatch Stage 3 AI Risk Analyst",
    description:
      "Advisory risk analysis over real Stage 2 SonarQube Cloud reports using local Ollama llama3.2:3b. Preserves authoritative SonarQube data separately. Checkpoints occur at workflow-step boundaries.",
    steps: [
      inputStep("input", {
        label: "Stage 2 Report Input",
        description: "Path to a verified nightwatch.stage2-sonarqube/v1 report or run-evidence JSON file."
      }),
      toolStep("load_stage2_report", loadTool, {
        label: "Load Stage 2 Report",
        description: "Validates schema and preserves original findings & Quality Gate verbatim.",
        arguments: {
          reportPath: "{{input.reportPath}}"
        }
      }),
      toolStep("risk_analyze_findings", analyzeTool, {
        label: "Analyze Findings (Local Ollama)",
        description: "Produces advisory per-finding assessments. Step-level checkpoint only.",
        arguments: {
          loaded: "{{nodes.load_stage2_report.content}}"
        }
      }),
      toolStep("risk_summarize_project", summarizeTool, {
        label: "Summarize Project Risk (Local Ollama)",
        description: "Produces advisory project-level summary grounded in authoritative Quality Gate.",
        arguments: {
          loaded: "{{nodes.load_stage2_report.content}}",
          findingsResult: "{{nodes.risk_analyze_findings.content}}"
        }
      }),
      toolStep("risk_report_assemble", assembleTool, {
        label: "Assemble Risk Report",
        description: "Separates authoritative SonarQube facts from advisory AI recommendations.",
        arguments: {
          loaded: "{{nodes.load_stage2_report.content}}",
          findingsResult: "{{nodes.risk_analyze_findings.content}}",
          summaryResult: "{{nodes.risk_summarize_project.content}}"
        }
      }),
      outputStep("final", {
        label: "Final Stage 3 Risk Report",
        description: "Secret-redacted advisory risk analysis report.",
        inputFrom: "nodes.risk_report_assemble.content"
      })
    ],
    edges: [
      workflowEdge("input", "load_stage2_report"),
      workflowEdge("load_stage2_report", "risk_analyze_findings"),
      workflowEdge("risk_analyze_findings", "risk_summarize_project"),
      workflowEdge("risk_summarize_project", "risk_report_assemble"),
      workflowEdge("risk_report_assemble", "final")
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
  readonly tools: ReturnType<typeof createRiskAnalystTools>;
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

function extractReport(run: AgentWorkflowRunOutput): RiskAnalystReport | undefined {
  if (run.status !== "succeeded") return undefined;
  if (!run.output || typeof run.output !== "object" || Array.isArray(run.output)) {
    return undefined;
  }
  const obj = run.output as Record<string, unknown>;
  if (obj.schemaVersion === "nightwatch.stage3-risk-analysis/v1") {
    return obj as unknown as RiskAnalystReport;
  }
  return undefined;
}

async function writeSafeEvidenceFile(
  runsDir: string,
  record: WorkflowRunRecord,
  report: RiskAnalystReport | undefined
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

export interface RunRiskAnalysisOptions {
  readonly reportPath: string;
  readonly client?: OllamaClient;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly writeEvidenceFile?: boolean;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly journalId?: string;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
}

export interface RiskAnalysisExecutionResult {
  readonly run: AgentWorkflowRunOutput;
  readonly record: WorkflowRunRecord;
  readonly report?: RiskAnalystReport;
  readonly evidenceFilePath?: string;
  readonly storePath: string;
}

export async function runRiskAnalysis(
  options: RunRiskAnalysisOptions
): Promise<RiskAnalysisExecutionResult> {
  const client = options.client ?? new OllamaClient();
  const reportPath = path.resolve(options.reportPath);
  const storePath = options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH;
  const runsDir = options.runsDir ?? DEFAULT_RUNS_DIR;
  const store = new NightWatchRunStore(storePath);
  const { workflow, tools } = buildRiskAnalystWorkflow(client);

  const runInput: AgentWorkflowRunInput = {
    input: { reportPath },
    workspaceId: "nightwatch-stage3",
    userId: "local-operator",
    metadata: {
      reportPath,
      model: client.model,
      ollamaBaseUrl: client.baseUrl,
      stage: "stage3-risk-analyst",
      checkpointGranularity: "workflow_step",
      remediationEnabled: false
    }
  };

  const streamEvents: JsonObject[] = [];
  const journalRunId = options.journalId ?? `stage3-risk-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const startedAt = new Date().toISOString();
  let checkpointIndex = 0;

  const runner = createRunner({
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
          reportPath,
          model: client.model,
          journalRunId,
          checkpointGranularity: "workflow_step",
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
      reportPath,
      model: client.model,
      ollamaBaseUrl: client.baseUrl,
      stage: "stage3-risk-analyst",
      journalRunId,
      checkpointGranularity: "workflow_step",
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

export interface ResumeRiskAnalysisOptions {
  readonly runId: string;
  readonly client?: OllamaClient;
  readonly checkpointId?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly writeEvidenceFile?: boolean;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
}

/**
 * Resumes a paused or failed Stage 3 run from its last persisted workflow-step checkpoint
 * without repeating completed steps. Note: if a crash occurred mid-`risk_analyze_findings`,
 * that step restarts from its beginning.
 */
export async function resumeRiskAnalysis(
  options: ResumeRiskAnalysisOptions
): Promise<RiskAnalysisExecutionResult> {
  const storePath = options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH;
  const runsDir = options.runsDir ?? DEFAULT_RUNS_DIR;
  const store = new NightWatchRunStore(storePath);
  const { record: previousRecord, checkpoint } = await store.getResumableCheckpoint(
    options.runId,
    options.checkpointId ?? "latest"
  );

  const client = options.client ?? new OllamaClient();
  const { workflow, tools } = buildRiskAnalystWorkflow(client);

  const journalRunId =
    typeof previousRecord.metadata?.journalRunId === "string"
      ? previousRecord.metadata.journalRunId
      : previousRecord.id;

  const streamEvents: JsonObject[] = [...previousRecord.streamEvents];
  let checkpointIndex = 0;

  const runner = createRunner({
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
          ...(previousRecord.metadata ?? {}),
          journalRunId,
          resumedFromRunId: previousRecord.id,
          resumedFromCheckpointId: checkpoint.id,
          checkpointGranularity: "workflow_step",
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
      journalRunId,
      resumedFromRunId: previousRecord.id,
      resumedFromCheckpointId: checkpoint.id,
      checkpointGranularity: "workflow_step",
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
