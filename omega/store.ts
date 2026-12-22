import path from "node:path";
import {
  FileWorkflowRunStore,
  summarizeWorkflowRunRecord,
  workflowRunCheckpoint,
  workflowRunEvidence,
  workflowRunStoreToolJournal,
  type AgentWorkflow,
  type AgentWorkflowCheckpoint,
  type AgentWorkflowRunInput,
  type AgentWorkflowRunOutput,
  type AgentWorkflowRunStatus,
  type JsonObject,
  type RuntimeJournalOptions,
  type WorkflowRunEvidence,
  type WorkflowRunRecord
} from "@future-agi/omega-core";
import { NIGHTWATCH_ROOT } from "./security.js";

export const DEFAULT_WORKFLOW_STORE_PATH = path.join(NIGHTWATCH_ROOT, "state", "workflow-runs.json");

export class NightWatchRunStore {
  readonly filePath: string;
  readonly inner: FileWorkflowRunStore;

  constructor(filePath: string = DEFAULT_WORKFLOW_STORE_PATH) {
    this.filePath = path.resolve(filePath);
    this.inner = new FileWorkflowRunStore(this.filePath);
  }

  toolJournalFor(runId: string): RuntimeJournalOptions | undefined {
    return workflowRunStoreToolJournal(this.inner, runId);
  }

  async saveRun(params: {
    readonly workflow: AgentWorkflow;
    readonly input: AgentWorkflowRunInput;
    readonly run: AgentWorkflowRunOutput;
    readonly streamEvents?: readonly JsonObject[];
    readonly metadata?: JsonObject;
    readonly createdAt?: string;
  }): Promise<WorkflowRunRecord> {
    return this.inner.save({
      workflow: params.workflow,
      input: params.input,
      run: params.run,
      ...(params.streamEvents !== undefined ? { streamEvents: params.streamEvents } : {}),
      ...(params.metadata !== undefined ? { metadata: params.metadata } : {}),
      ...(params.createdAt !== undefined ? { createdAt: params.createdAt } : {})
    });
  }

  async appendCheckpoint(params: {
    readonly workflow: AgentWorkflow;
    readonly input: AgentWorkflowRunInput;
    readonly runId: string;
    readonly traceId: string;
    readonly status: AgentWorkflowRunStatus;
    readonly startedAt: string;
    readonly endedAt: string;
    readonly supersteps: number;
    readonly checkpoint: AgentWorkflowCheckpoint;
    readonly metadata?: JsonObject;
    readonly isFirst?: boolean;
  }): Promise<WorkflowRunRecord> {
    return this.inner.appendCheckpoint({
      workflow: params.workflow,
      input: params.input,
      runId: params.runId,
      workflowId: params.workflow.id,
      traceId: params.traceId,
      status: params.status,
      startedAt: params.startedAt,
      endedAt: params.endedAt,
      supersteps: params.supersteps,
      checkpoint: params.checkpoint,
      ...(params.metadata !== undefined ? { metadata: params.metadata } : {}),
      ...(params.isFirst !== undefined ? { isFirst: params.isFirst } : {})
    });
  }

  async getRun(runId: string): Promise<WorkflowRunRecord | undefined> {
    return this.inner.get(runId);
  }

  async listRuns(status?: AgentWorkflowRunStatus): Promise<WorkflowRunRecord[]> {
    return this.inner.list(status);
  }

  async listRunSummaries(status?: AgentWorkflowRunStatus): Promise<JsonObject[]> {
    const runs = await this.listRuns(status);
    return runs.map((record) => summarizeWorkflowRunRecord(record));
  }

  async getRunEvidence(runId: string): Promise<WorkflowRunEvidence | undefined> {
    const record = await this.getRun(runId);
    return record ? workflowRunEvidence(record) : undefined;
  }

  async getResumableCheckpoint(
    runId: string,
    checkpointId: string = "latest"
  ): Promise<{ readonly record: WorkflowRunRecord; readonly checkpoint: AgentWorkflowCheckpoint }> {
    const record = await this.getRun(runId);
    if (!record) {
      throw new Error(`Workflow run not found in store (${this.filePath}): ${runId}`);
    }
    const checkpoint = workflowRunCheckpoint(record, checkpointId);
    return { record, checkpoint };
  }
}
