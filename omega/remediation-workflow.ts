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
  approvalStep,
  defineWorkflow,
  inputStep,
  outputStep,
  toolStep,
  workflowEdge,
  type OmegaWorkflow
} from "@future-agi/omega-core/framework";
import {
  createRemediationTools,
  type RemediationToolsDependencies
} from "./remediation-tools.js";
import {
  STAGE4_WORKFLOW_ID,
  type RemediationRequestInput,
  type Stage4RemediationReport
} from "./remediation-types.js";
import { NIGHTWATCH_ROOT, redactJson } from "./security.js";
import { DEFAULT_WORKFLOW_STORE_PATH, NightWatchRunStore } from "./store.js";

const DEFAULT_RUNS_DIR = path.join(NIGHTWATCH_ROOT, "runs");
export const STAGE4_APPROVAL_ID = "stage4_human_approval";

export interface BuildRemediationWorkflowResult {
  readonly omegaWorkflow: OmegaWorkflow;
  readonly workflow: AgentWorkflow;
  readonly tools: ReturnType<typeof createRemediationTools>;
}

/**
 * Deterministic Stage 4 Remediation Omega workflow (independent Git clone, fail-closed sandbox,
 * explicit human approval bound to baseSha + patchSha256, NO commit/merge/push):
 *
 *   input
 *     -> validate_remediation_request
 *     -> prepare_isolated_clone
 *     -> run_tirion_in_clone
 *     -> capture_and_inspect_diff
 *     -> verify_patch_tests
 *     -> verify_sonarqube_optional
 *     -> evaluate_verification_gate
 *          |-- [passed == false] -> finalize_rejected_report -> final
 *          '-- [passed == true]  -> human_approval (Omega approvalStep, status="waiting")
 *                                     |-- [approved == false] -> finalize_human_rejected_report -> final
 *                                     '-- [approved == true]  -> apply_approved_patch -> finalize_applied_report -> final
 */
export function buildRemediationWorkflow(
  deps: RemediationToolsDependencies = {}
): BuildRemediationWorkflowResult {
  const tools = createRemediationTools(deps);
  const [
    validateTool,
    cloneTool,
    tirionTool,
    diffTool,
    testTool,
    sonarTool,
    gateTool,
    applyTool,
    finalizeTool
  ] = tools;

  const omegaWorkflow = defineWorkflow({
    id: STAGE4_WORKFLOW_ID,
    name: "NightWatch Stage 4 Remediation (Isolated Clone + Human Approval)",
    description:
      "Fail-closed remediation orchestration using an independent temporary Git clone (never git worktree), telemetry-disabled Tirion behind a verified OS sandbox, reproducible patch SHA-256 verification, and human approval bound to baseSha + patchSha256.",
    steps: [
      inputStep("input", {
        label: "Remediation Request Input",
        description: "Stage 2 report path, external target repo path, explicit finding keys, optional Stage 3 context."
      }),
      toolStep("validate_remediation_request", validateTool, {
        label: "Validate Request & Environment",
        description: "Checks target repo, explicit finding keys, sandbox availability, telemetry disablement, and patch-storage .gitignore.",
        arguments: {
          stage2ReportPath: "{{input.stage2ReportPath}}",
          targetRepoPath: "{{input.targetRepoPath}}",
          findingKeys: "{{input.findingKeys}}",
          stage3ReportPath: "{{input.stage3ReportPath}}",
          cloneRoot: "{{input.cloneRoot}}",
          allowedPathPrefixes: "{{input.allowedPathPrefixes}}"
        }
      }),
      toolStep("prepare_isolated_clone", cloneTool, {
        label: "Prepare Independent Git Clone",
        description: "Creates detached --no-hardlinks clone outside both repos and removes origin.",
        arguments: {
          payload: "{{nodes.validate_remediation_request.content}}"
        }
      }),
      toolStep("run_tirion_in_clone", tirionTool, {
        label: "Run Tirion in Clone (Fail-Closed)",
        description: "Refuses execution unless verified OS sandbox and telemetry disablement both pass.",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          cloneInfo: "{{nodes.prepare_isolated_clone.content}}"
        }
      }),
      toolStep("capture_and_inspect_diff", diffTool, {
        label: "Capture & Inspect Patch",
        description: "Checks original repo snapshot invariance, diff scope/sensitivity/symlinks/binaries, and computes patchSha256.",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          cloneInfo: "{{nodes.prepare_isolated_clone.content}}",
          tirionReceipt: "{{nodes.run_tirion_in_clone.content}}"
        }
      }),
      toolStep("verify_patch_tests", testTool, {
        label: "Verify Tests (Isolated Only)",
        description: "Runs target tests only inside a verified isolated backend; fails closed otherwise.",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          cloneInfo: "{{nodes.prepare_isolated_clone.content}}",
          diff: "{{nodes.capture_and_inspect_diff.content}}"
        }
      }),
      toolStep("verify_sonarqube_optional", sonarTool, {
        label: "Optional SonarQube Rescan",
        description: "Reports not_available honestly when sonar-scanner or credentials are absent.",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          cloneInfo: "{{nodes.prepare_isolated_clone.content}}"
        }
      }),
      toolStep("evaluate_verification_gate", gateTool, {
        label: "Evaluate Verification Gate",
        description: "Deterministic pass/fail gate before human approval.",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          tirionReceipt: "{{nodes.run_tirion_in_clone.content}}",
          diff: "{{nodes.capture_and_inspect_diff.content}}",
          testVerification: "{{nodes.verify_patch_tests.content}}",
          sonarqubeRescan: "{{nodes.verify_sonarqube_optional.content}}"
        }
      }),
      approvalStep("human_approval", {
        approvalId: STAGE4_APPROVAL_ID,
        label: "Human Approval (Bound to baseSha + patchSha256)",
        reason: "Explicit human review required before applying the verified patch to the original target repository.",
        required: true,
        allowedDecisions: ["approve", "reject"]
      }),
      toolStep("apply_approved_patch", applyTool, {
        label: "Apply Approved Patch",
        description: "Revalidates binding, HEAD, clean tree, and patch SHA-256, then git apply only (no commit/merge/push).",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          diff: "{{nodes.capture_and_inspect_diff.content}}",
          approvalDecision: "{{nodes.human_approval}}"
        }
      }),
      toolStep("finalize_rejected_report", finalizeTool, {
        label: "Finalize Verification-Rejected Report",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          cloneInfo: "{{nodes.prepare_isolated_clone.content}}",
          tirionReceipt: "{{nodes.run_tirion_in_clone.content}}",
          diff: "{{nodes.capture_and_inspect_diff.content}}",
          testVerification: "{{nodes.verify_patch_tests.content}}",
          sonarqubeRescan: "{{nodes.verify_sonarqube_optional.content}}",
          verificationGate: "{{nodes.evaluate_verification_gate.content}}"
        }
      }),
      toolStep("finalize_human_rejected_report", finalizeTool, {
        label: "Finalize Human-Rejected Report",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          cloneInfo: "{{nodes.prepare_isolated_clone.content}}",
          tirionReceipt: "{{nodes.run_tirion_in_clone.content}}",
          diff: "{{nodes.capture_and_inspect_diff.content}}",
          testVerification: "{{nodes.verify_patch_tests.content}}",
          sonarqubeRescan: "{{nodes.verify_sonarqube_optional.content}}",
          verificationGate: "{{nodes.evaluate_verification_gate.content}}",
          approvalDecision: "{{nodes.human_approval}}"
        }
      }),
      toolStep("finalize_applied_report", finalizeTool, {
        label: "Finalize Applied Report",
        arguments: {
          request: "{{nodes.validate_remediation_request.content}}",
          cloneInfo: "{{nodes.prepare_isolated_clone.content}}",
          tirionReceipt: "{{nodes.run_tirion_in_clone.content}}",
          diff: "{{nodes.capture_and_inspect_diff.content}}",
          testVerification: "{{nodes.verify_patch_tests.content}}",
          sonarqubeRescan: "{{nodes.verify_sonarqube_optional.content}}",
          verificationGate: "{{nodes.evaluate_verification_gate.content}}",
          approvalDecision: "{{nodes.human_approval}}",
          applyResult: "{{nodes.apply_approved_patch.content}}"
        }
      }),
      outputStep("final", {
        label: "Final Stage 4 Remediation Report",
        description: "Redacted Stage 4 remediation evidence report."
      })
    ],
    edges: [
      workflowEdge("input", "validate_remediation_request"),
      workflowEdge("validate_remediation_request", "prepare_isolated_clone"),
      workflowEdge("prepare_isolated_clone", "run_tirion_in_clone"),
      workflowEdge("run_tirion_in_clone", "capture_and_inspect_diff"),
      workflowEdge("capture_and_inspect_diff", "verify_patch_tests"),
      workflowEdge("verify_patch_tests", "verify_sonarqube_optional"),
      workflowEdge("verify_sonarqube_optional", "evaluate_verification_gate"),
      workflowEdge("evaluate_verification_gate", "human_approval", {
        kind: "branch",
        label: "Verification passed",
        condition: { path: "output.content.passed", equals: true }
      }),
      workflowEdge("evaluate_verification_gate", "finalize_rejected_report", {
        kind: "branch",
        label: "Verification failed",
        condition: { path: "output.content.passed", equals: false }
      }),
      workflowEdge("human_approval", "apply_approved_patch", {
        kind: "branch",
        label: "Approved by human",
        condition: { path: "output.approved", equals: true }
      }),
      workflowEdge("human_approval", "finalize_human_rejected_report", {
        kind: "branch",
        label: "Rejected by human",
        condition: { path: "output.approved", equals: false }
      }),
      workflowEdge("apply_approved_patch", "finalize_applied_report"),
      workflowEdge("finalize_rejected_report", "final"),
      workflowEdge("finalize_human_rejected_report", "final"),
      workflowEdge("finalize_applied_report", "final")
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
  readonly tools: ReturnType<typeof createRemediationTools>;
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

function extractReport(run: AgentWorkflowRunOutput): Stage4RemediationReport | undefined {
  if (run.status !== "succeeded") return undefined;
  const output = run.output as Record<string, unknown> | undefined;
  if (!output || typeof output !== "object" || Array.isArray(output)) return undefined;
  if (output.schemaVersion === "nightwatch.stage4-remediation/v1") {
    return output as unknown as Stage4RemediationReport;
  }
  if (output.content && typeof output.content === "object" && !Array.isArray(output.content)) {
    const inner = output.content as Record<string, unknown>;
    if (inner.schemaVersion === "nightwatch.stage4-remediation/v1") {
      return inner as unknown as Stage4RemediationReport;
    }
  }
  return undefined;
}

async function writeSafeEvidenceFile(
  runsDir: string,
  record: WorkflowRunRecord,
  report: Stage4RemediationReport | undefined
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

export interface RunRemediationOptions {
  readonly request: RemediationRequestInput;
  readonly deps?: RemediationToolsDependencies;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly writeEvidenceFile?: boolean;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly journalId?: string;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
}

export interface RemediationExecutionResult {
  readonly run: AgentWorkflowRunOutput;
  readonly record: WorkflowRunRecord;
  readonly report?: Stage4RemediationReport;
  readonly evidenceFilePath?: string;
  readonly storePath: string;
}

export async function runRemediationPreparation(
  options: RunRemediationOptions
): Promise<RemediationExecutionResult> {
  const storePath = options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH;
  const runsDir = options.runsDir ?? DEFAULT_RUNS_DIR;
  const store = new NightWatchRunStore(storePath);
  const { workflow, tools } = buildRemediationWorkflow(options.deps);

  const runInput: AgentWorkflowRunInput = {
    input: {
      stage2ReportPath: path.resolve(options.request.stage2ReportPath),
      targetRepoPath: path.resolve(options.request.targetRepoPath),
      findingKeys: [...options.request.findingKeys],
      stage3ReportPath: options.request.stage3ReportPath ? path.resolve(options.request.stage3ReportPath) : "",
      cloneRoot: options.request.cloneRoot ?? "",
      allowedPathPrefixes: options.request.allowedPathPrefixes ? [...options.request.allowedPathPrefixes] : []
    },
    workspaceId: "nightwatch-stage4",
    userId: "local-operator",
    metadata: {
      stage: "stage4-remediation",
      isolationMode: "independent_git_clone",
      usesGitWorktree: false,
      checkpointGranularity: "workflow_step"
    }
  };

  const streamEvents: JsonObject[] = [];
  const journalRunId = options.journalId ?? `stage4-rem-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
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
          stage: "stage4-remediation",
          journalRunId,
          isolationMode: "independent_git_clone",
          usesGitWorktree: false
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
      stage: "stage4-remediation",
      journalRunId,
      isolationMode: "independent_git_clone",
      usesGitWorktree: false,
      checkpointGranularity: "workflow_step"
    }
  });

  const report = extractReport(run);
  const evidenceFilePath =
    options.writeEvidenceFile === false ? undefined : await writeSafeEvidenceFile(runsDir, record, report);

  return {
    run,
    record,
    ...(report !== undefined ? { report } : {}),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: store.filePath
  };
}

export interface ResumeRemediationOptions {
  readonly runId: string;
  readonly deps?: RemediationToolsDependencies;
  readonly checkpointId?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly writeEvidenceFile?: boolean;
  readonly breakpoints?: WorkflowBreakpoints;
  readonly onEvent?: (event: AgentWorkflowStreamEvent) => void;
  readonly approvalDecision?: {
    readonly decision: "approve" | "reject";
    readonly approvedBaseSha?: string;
    readonly approvedPatchSha256?: string;
    readonly reviewer?: string;
    readonly reason?: string;
  };
}

export async function resumeRemediation(
  options: ResumeRemediationOptions
): Promise<RemediationExecutionResult> {
  const storePath = options.storePath ?? DEFAULT_WORKFLOW_STORE_PATH;
  const runsDir = options.runsDir ?? DEFAULT_RUNS_DIR;
  const store = new NightWatchRunStore(storePath);
  const { record: previousRecord, checkpoint } = await store.getResumableCheckpoint(
    options.runId,
    options.checkpointId ?? "latest"
  );

  const { workflow, tools } = buildRemediationWorkflow(options.deps);
  const journalRunId =
    typeof previousRecord.metadata?.journalRunId === "string"
      ? previousRecord.metadata.journalRunId
      : previousRecord.id;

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
            [STAGE4_APPROVAL_ID]: {
              approved: options.approvalDecision.decision === "approve",
              ...(options.approvalDecision.reviewer ? { approvedBy: options.approvalDecision.reviewer } : {}),
              ...(options.approvalDecision.reason ? { reason: options.approvalDecision.reason } : {}),
              metadata: {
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
          journalRunId,
          resumedFromRunId: previousRecord.id,
          resumedFromCheckpointId: checkpoint.id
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
      journalRunId,
      resumedFromRunId: previousRecord.id,
      resumedFromCheckpointId: checkpoint.id
    }
  });

  const report = extractReport(run);
  const evidenceFilePath =
    options.writeEvidenceFile === false ? undefined : await writeSafeEvidenceFile(runsDir, record, report);

  return {
    run,
    record,
    ...(report !== undefined ? { report } : {}),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: store.filePath
  };
}
