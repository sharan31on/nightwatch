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
import { NIGHTWATCH_ROOT, redactJson } from "./security.js";
import { SonarQubeClient } from "./sonarqube-client.js";
import { createSonarQubeTools } from "./sonarqube-tools.js";
import type { SonarQubeAuditReport } from "./sonarqube-types.js";
import { DEFAULT_WORKFLOW_STORE_PATH, NightWatchRunStore } from "./store.js";

export const STAGE2_SONAR_WORKFLOW_ID = "nightwatch-stage2-sonarqube";
const DEFAULT_RUNS_DIR = path.join(NIGHTWATCH_ROOT, "runs");

export interface BuildSonarQubeWorkflowResult {
  readonly omegaWorkflow: OmegaWorkflow;
  readonly workflow: AgentWorkflow;
  readonly tools: ReturnType<typeof createSonarQubeTools>;
}

/**
 * Deterministic, read-only Stage 2 SonarQube Cloud Omega workflow:
 *   input -> sonarqube_issues_search -> sonarqube_quality_gate_measures -> sonarqube_report_assemble -> final
 */
export function buildSonarQubeAuditWorkflow(
  client: SonarQubeClient = new SonarQubeClient()
): BuildSonarQubeWorkflowResult {
  const tools = createSonarQubeTools(client);
  const [issuesTool, measuresTool, assembleTool] = tools;

  const omegaWorkflow = defineWorkflow({
    id: STAGE2_SONAR_WORKFLOW_ID,
    name: "NightWatch Stage 2 SonarQube Cloud Audit",
    description:
      "Read-only SonarQube Cloud Web API V1 issue search and quality gate measures workflow with persistent Omega checkpoints. No fixes or issue mutations.",
    steps: [
      inputStep("input", {
        label: "SonarQube Target Input",
        description: "Project key, API base URL, and optional branch/pullRequest."
      }),
      toolStep("sonarqube_issues_search", issuesTool, {
        label: "SonarQube Issues Search",
        description: "Fetches real open issues via GET /api/issues/search.",
        arguments: {
          projectKey: "{{input.projectKey}}",
          branch: "{{input.branch}}",
          pullRequest: "{{input.pullRequest}}"
        }
      }),
      toolStep("sonarqube_quality_gate_measures", measuresTool, {
        label: "SonarQube Quality Gate Measures",
        description: "Fetches alert_status and quality_gate_details via GET /api/measures/component.",
        arguments: {
          projectKey: "{{input.projectKey}}",
          branch: "{{input.branch}}",
          pullRequest: "{{input.pullRequest}}"
        }
      }),
      toolStep("sonarqube_report_assemble", assembleTool, {
        label: "Assemble SonarQube Report",
        description: "Combines real issue and quality gate results with remediation disabled.",
        arguments: {
          projectKey: "{{input.projectKey}}",
          apiBaseUrl: "{{input.apiBaseUrl}}",
          issues: "{{nodes.sonarqube_issues_search.content}}",
          qualityGate: "{{nodes.sonarqube_quality_gate_measures.content}}"
        }
      }),
      outputStep("final", {
        label: "Final SonarQube Report",
        description: "Secret-redacted Stage 2 SonarQube Cloud report.",
        inputFrom: "nodes.sonarqube_report_assemble.content"
      })
    ],
    edges: [
      workflowEdge("input", "sonarqube_issues_search"),
      workflowEdge("sonarqube_issues_search", "sonarqube_quality_gate_measures"),
      workflowEdge("sonarqube_quality_gate_measures", "sonarqube_report_assemble"),
      workflowEdge("sonarqube_report_assemble", "final")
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
  readonly tools: ReturnType<typeof createSonarQubeTools>;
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

function extractReport(run: AgentWorkflowRunOutput): SonarQubeAuditReport | undefined {
  if (run.status !== "succeeded") return undefined;
  if (!run.output || typeof run.output !== "object" || Array.isArray(run.output)) {
    return undefined;
  }
  const obj = run.output as Record<string, unknown>;
  if (obj.schemaVersion === "nightwatch.stage2-sonarqube/v1") {
    return obj as unknown as SonarQubeAuditReport;
  }
  return undefined;
}

async function writeSafeEvidenceFile(
  runsDir: string,
  record: WorkflowRunRecord,
  report: SonarQubeAuditReport | undefined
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

export interface RunSonarQubeAuditOptions {
  readonly client?: SonarQubeClient;
  readonly projectKey?: string;
  readonly branch?: string;
  readonly pullRequest?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly writeEvidenceFile?: boolean;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly journalId?: string;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
}

export interface SonarQubeAuditExecutionResult {
  readonly run: AgentWorkflowRunOutput;
  readonly record: WorkflowRunRecord;
  readonly report?: SonarQubeAuditReport;
  readonly evidenceFilePath?: string;
  readonly storePath: string;
}

export async function runSonarQubeAudit(
  options: RunSonarQubeAuditOptions = {}
): Promise<SonarQubeAuditExecutionResult> {
  const client = options.client ?? new SonarQubeClient(
    options.projectKey ? { projectKey: options.projectKey } : {}
  );
  const projectKey = (options.projectKey ?? client.projectKey).trim();
  const storePath = options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH;
  const runsDir = options.runsDir ?? DEFAULT_RUNS_DIR;
  const store = new NightWatchRunStore(storePath);
  const { workflow, tools } = buildSonarQubeAuditWorkflow(client);

  const runInput: AgentWorkflowRunInput = {
    input: {
      projectKey,
      apiBaseUrl: client.apiBaseUrl,
      branch: options.branch ?? "",
      pullRequest: options.pullRequest ?? ""
    },
    workspaceId: "nightwatch-stage2",
    userId: "local-operator",
    metadata: {
      projectKey,
      apiBaseUrl: client.apiBaseUrl,
      stage: "stage2-sonarqube-readonly",
      remediationEnabled: false
    }
  };

  const streamEvents: JsonObject[] = [];
  const journalRunId = options.journalId ?? `stage2-sonar-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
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
          projectKey,
          apiBaseUrl: client.apiBaseUrl,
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
      projectKey,
      apiBaseUrl: client.apiBaseUrl,
      stage: "stage2-sonarqube-readonly",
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

export interface ResumeSonarQubeAuditOptions {
  readonly runId: string;
  readonly client?: SonarQubeClient;
  readonly checkpointId?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly writeEvidenceFile?: boolean;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
}

export async function resumeSonarQubeAudit(
  options: ResumeSonarQubeAuditOptions
): Promise<SonarQubeAuditExecutionResult> {
  const storePath = options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH;
  const runsDir = options.runsDir ?? DEFAULT_RUNS_DIR;
  const store = new NightWatchRunStore(storePath);
  const { record: previousRecord, checkpoint } = await store.getResumableCheckpoint(
    options.runId,
    options.checkpointId ?? "latest"
  );

  const rawInput = previousRecord.input.input as { projectKey?: string; apiBaseUrl?: string } | null;
  const projectKey = rawInput?.projectKey?.trim();
  if (!projectKey) {
    throw new Error(`Stored workflow run ${options.runId} is missing input.projectKey.`);
  }

  const client = options.client ?? new SonarQubeClient({
    projectKey,
    ...(rawInput?.apiBaseUrl ? { apiBaseUrl: rawInput.apiBaseUrl } : {})
  });
  const { workflow, tools } = buildSonarQubeAuditWorkflow(client);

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
          projectKey,
          apiBaseUrl: client.apiBaseUrl,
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
      projectKey,
      apiBaseUrl: client.apiBaseUrl,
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
