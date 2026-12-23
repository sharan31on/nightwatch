import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import type { AgentWorkflowStreamEvent } from "@future-agi/omega-core";
import { runStage1Audit, type Stage1AuditExecutionResult } from "../omega/audit-workflow.js";
import {
  acquirePipelineLock,
  computeFileSha256,
  getPipelineManifestDir,
  getPipelineManifestPath,
  loadPipelineManifest,
  PipelineManifestError,
  PIPELINE_MANIFEST_SCHEMA_VERSION,
  redactTextWithEnv,
  verifyCompletedStageEvidence,
  writePipelineManifestAtomic
} from "../omega/pipeline-manifest.js";
import type { RiskAnalysisExecutionResult } from "../omega/risk-workflow.js";
import { NIGHTWATCH_ROOT } from "../omega/security.js";
import type { SonarQubeAuditExecutionResult } from "../omega/sonarqube-workflow.js";
import { NightWatchRunStore } from "../omega/store.js";
import {
  createInterruptionController,
  DEFAULT_PIPELINE_SONAR_BRANCH,
  DEFAULT_PIPELINE_SONAR_PROJECT,
  DEFAULT_PIPELINE_TARGET_REPO,
  parsePipelineArgs,
  runNightWatchPipeline
} from "../scripts/run-pipeline.js";

function withTempDir(prefix: string, fn: (dir: string) => Promise<void> | void): Promise<void> {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => {
      rmSync(dir, { recursive: true, force: true });
    });
}

function initTempGitRepo(repoDir: string): void {
  const git = (args: string[]) =>
    execFileSync("git", args, {
      cwd: repoDir,
      stdio: "pipe",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "Test User",
        GIT_AUTHOR_EMAIL: "test@example.com",
        GIT_COMMITTER_NAME: "Test User",
        GIT_COMMITTER_EMAIL: "test@example.com"
      }
    });

  git(["init", "-b", "main"]);
  writeFileSync(path.join(repoDir, "README.md"), "# Sample Target\n", "utf8");
  writeFileSync(path.join(repoDir, "index.js"), "console.log('ok');\n", "utf8");
  git(["add", "."]);
  git(["commit", "-m", "initial commit"]);
}

function writeEvidenceFile(
  runsDir: string,
  runId: string,
  workflowId: string,
  report: Record<string, unknown>,
  status = "succeeded"
): string {
  const filePath = path.join(runsDir, `${runId}.json`);
  writeFileSync(
    filePath,
    JSON.stringify(
      {
        schemaVersion: "nightwatch.run-evidence/v1",
        runId,
        workflowId,
        status,
        report
      },
      null,
      2
    ) + "\n",
    "utf8"
  );
  return filePath;
}

function makeStage1Report(
  overallStatus: "completed" | "completed_with_errors" = "completed",
  targetRepoPath = DEFAULT_PIPELINE_TARGET_REPO
): Record<string, unknown> {
  return {
    schemaVersion: "nightwatch.stage1-audit/v1",
    targetRepoPath,
    overallStatus,
    summary: {
      fileCount: 12,
      isGitRepo: true,
      isDirty: false,
      trackedSensitiveFileCount: 0,
      npmAuditStatus: "not_applicable",
      npmVulnerabilityTotal: 0,
      stepErrors: overallStatus === "completed" ? [] : ["git_audit: failed"]
    }
  };
}

function makeStage2Report(overrides: {
  projectKey?: string;
  overallStatus?: "completed" | "not_connected" | "completed_with_errors";
  issuesStatus?: "succeeded" | "not_connected" | "failed";
  qualityGateStatus?: "succeeded" | "not_connected" | "failed";
  alertStatus?: string | null;
  openIssueCount?: number | null;
  truncated?: boolean;
  stepErrors?: readonly string[];
} = {}): Record<string, unknown> {
  const overallStatus = overrides.overallStatus ?? "completed";
  const issuesStatus = overrides.issuesStatus ?? "succeeded";
  const qualityGateStatus = overrides.qualityGateStatus ?? "succeeded";
  const truncated = overrides.truncated ?? false;
  const stepErrors = overrides.stepErrors ?? [];
  const findings = issuesStatus === "not_connected"
    ? []
    : [{ key: "F1" }, { key: "F2" }, { key: "F3" }];
  const alertStatus = "alertStatus" in overrides
    ? overrides.alertStatus
    : qualityGateStatus === "succeeded"
      ? "ERROR"
      : null;
  const openIssueCount = "openIssueCount" in overrides
    ? overrides.openIssueCount
    : issuesStatus === "not_connected"
      ? null
      : findings.length;

  return {
    schemaVersion: "nightwatch.stage2-sonarqube/v1",
    projectKey: overrides.projectKey ?? DEFAULT_PIPELINE_SONAR_PROJECT,
    overallStatus,
    issues: {
      status: issuesStatus,
      truncated,
      findings
    },
    qualityGate: {
      status: qualityGateStatus,
      alertStatus
    },
    summary: {
      openIssueCount,
      totalReported: issuesStatus === "not_connected" ? null : findings.length,
      truncated,
      alertStatus,
      failingConditionCount: qualityGateStatus === "succeeded" ? 1 : null,
      impactCounts: { "SECURITY:HIGH": 1, "SECURITY:MEDIUM": 1, "RELIABILITY:MEDIUM": 1 },
      legacySeverityCounts: { CRITICAL: 1, MAJOR: 2 },
      stepErrors
    }
  };
}

function makeStage3Report(
  overallStatus: "completed" | "ollama_unavailable" | "completed_with_errors" = "completed",
  projectKey = DEFAULT_PIPELINE_SONAR_PROJECT
): Record<string, unknown> {
  return {
    schemaVersion: "nightwatch.stage3-risk-analysis/v1",
    projectKey,
    overallStatus,
    summary: {
      totalOriginalFindings: 3,
      assessedCount: overallStatus === "completed" ? 3 : 2,
      failedCount: overallStatus === "completed" ? 0 : 1,
      missingOrMismatchedCount: 0,
      priorityCounts: { critical: 1, medium: 2 },
      qualityGateAlertStatus: "ERROR",
      qualityGateFailingConditions: 1,
      stepErrors: overallStatus === "completed" ? [] : ["risk_analyze_findings: failed"]
    }
  };
}

function makeStage1Result(
  runsDir: string,
  overrides: {
    runId?: string;
    targetRepoPath?: string;
    recordStatus?: "succeeded" | "failed" | "refused";
    runStatus?: "succeeded" | "failed";
    overallStatus?: "completed" | "completed_with_errors";
    evidenceFilePath?: string | undefined;
    omitReport?: boolean;
  } = {}
): Stage1AuditExecutionResult {
  const runId = overrides.runId ?? "stage1-run-001";
  const recordStatus = overrides.recordStatus ?? "succeeded";
  const runStatus = overrides.runStatus ?? "succeeded";
  const overallStatus = overrides.overallStatus ?? "completed";
  const report = overrides.omitReport
    ? undefined
    : makeStage1Report(overallStatus, overrides.targetRepoPath);
  const evidenceFilePath = "evidenceFilePath" in overrides
    ? overrides.evidenceFilePath
    : report
      ? writeEvidenceFile(runsDir, runId, "nightwatch-stage1-audit", report, recordStatus)
      : path.join(runsDir, `${runId}.json`);

  return {
    run: { status: runStatus } as Stage1AuditExecutionResult["run"],
    record: {
      id: runId,
      workflowId: "nightwatch-stage1-audit",
      status: recordStatus,
      startedAt: "2026-12-22T10:00:00.000Z",
      endedAt: "2026-12-22T10:00:02.000Z"
    } as Stage1AuditExecutionResult["record"],
    ...(report ? { report: report as unknown as Stage1AuditExecutionResult["report"] } : {}),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: path.join(runsDir, "workflow-runs.json")
  };
}

function makeStage2Result(
  runsDir: string,
  overrides: {
    runId?: string;
    projectKey?: string;
    recordStatus?: "succeeded" | "failed" | "refused";
    runStatus?: "succeeded" | "failed";
    overallStatus?: "completed" | "not_connected" | "completed_with_errors";
    issuesStatus?: "succeeded" | "not_connected" | "failed";
    qualityGateStatus?: "succeeded" | "not_connected" | "failed";
    alertStatus?: string | null;
    openIssueCount?: number | null;
    truncated?: boolean;
    stepErrors?: readonly string[];
    evidenceFilePath?: string | undefined;
    omitReport?: boolean;
  } = {}
): SonarQubeAuditExecutionResult {
  const runId = overrides.runId ?? "stage2-run-002";
  const recordStatus = overrides.recordStatus ?? "succeeded";
  const runStatus = overrides.runStatus ?? "succeeded";
  const report = overrides.omitReport
    ? undefined
    : makeStage2Report({
        ...(overrides.projectKey !== undefined ? { projectKey: overrides.projectKey } : {}),
        ...(overrides.overallStatus !== undefined ? { overallStatus: overrides.overallStatus } : {}),
        ...(overrides.issuesStatus !== undefined ? { issuesStatus: overrides.issuesStatus } : {}),
        ...(overrides.qualityGateStatus !== undefined ? { qualityGateStatus: overrides.qualityGateStatus } : {}),
        ...("alertStatus" in overrides ? { alertStatus: overrides.alertStatus } : {}),
        ...("openIssueCount" in overrides ? { openIssueCount: overrides.openIssueCount } : {}),
        ...(overrides.truncated !== undefined ? { truncated: overrides.truncated } : {}),
        ...(overrides.stepErrors !== undefined ? { stepErrors: overrides.stepErrors } : {})
      });
  const evidenceFilePath = "evidenceFilePath" in overrides
    ? overrides.evidenceFilePath
    : report
      ? writeEvidenceFile(runsDir, runId, "nightwatch-stage2-sonarqube", report, recordStatus)
      : path.join(runsDir, `${runId}.json`);

  return {
    run: { status: runStatus } as SonarQubeAuditExecutionResult["run"],
    record: {
      id: runId,
      workflowId: "nightwatch-stage2-sonarqube",
      status: recordStatus,
      startedAt: "2026-12-22T10:00:03.000Z",
      endedAt: "2026-12-22T10:00:06.000Z"
    } as SonarQubeAuditExecutionResult["record"],
    ...(report ? { report: report as unknown as SonarQubeAuditExecutionResult["report"] } : {}),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: path.join(runsDir, "workflow-runs.json")
  };
}

function makeStage3Result(
  runsDir: string,
  overrides: {
    runId?: string;
    projectKey?: string;
    recordStatus?: "succeeded" | "failed" | "refused";
    runStatus?: "succeeded" | "failed";
    overallStatus?: "completed" | "ollama_unavailable" | "completed_with_errors";
    evidenceFilePath?: string | undefined;
    omitReport?: boolean;
  } = {}
): RiskAnalysisExecutionResult {
  const runId = overrides.runId ?? "stage3-run-003";
  const recordStatus = overrides.recordStatus ?? "succeeded";
  const runStatus = overrides.runStatus ?? "succeeded";
  const overallStatus = overrides.overallStatus ?? "completed";
  const report = overrides.omitReport
    ? undefined
    : makeStage3Report(overallStatus, overrides.projectKey);
  const evidenceFilePath = "evidenceFilePath" in overrides
    ? overrides.evidenceFilePath
    : report
      ? writeEvidenceFile(runsDir, runId, "nightwatch-stage3-risk-analyst", report, recordStatus)
      : path.join(runsDir, `${runId}.json`);

  return {
    run: { status: runStatus } as RiskAnalysisExecutionResult["run"],
    record: {
      id: runId,
      workflowId: "nightwatch-stage3-risk-analyst",
      status: recordStatus,
      startedAt: "2026-12-22T10:00:07.000Z",
      endedAt: "2026-12-22T10:00:19.000Z"
    } as RiskAnalysisExecutionResult["record"],
    ...(report ? { report: report as unknown as RiskAnalysisExecutionResult["report"] } : {}),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: path.join(runsDir, "workflow-runs.json")
  };
}

function fakeCheckpointEvent(workflowRunId: string, workflowId: string): AgentWorkflowStreamEvent {
  return {
    kind: "workflow.checkpointed",
    timestamp: "2026-12-22T10:00:01.000Z",
    workflowId,
    workflowRunId,
    traceId: "trace-test"
  } as AgentWorkflowStreamEvent;
}

describe("Integrated Stage 1-3 NightWatch pipeline", () => {
  it("runs Stage 1 -> Stage 2 -> Stage 3 sequentially with defaults, persists SHA-256 manifest atomically, and cleans up lock", async () => {
    await withTempDir("nw-pipe-ok-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      const callOrder: string[] = [];
      let capturedRepoPath: string | undefined;
      let capturedProjectKey: string | undefined;
      let capturedBranch: string | undefined;
      let capturedReportPath: string | undefined;

      const summary = await runNightWatchPipeline({
        pipelineId: "pipe-normal-01",
        runsDir,
        storePath,
        env: {},
        async runStage1(opts) {
          callOrder.push("stage1");
          capturedRepoPath = opts.repoPath;
          opts.onEvent?.(fakeCheckpointEvent("stage1-run-001", "nightwatch-stage1-audit"));
          return makeStage1Result(runsDir);
        },
        async runStage2(opts) {
          callOrder.push("stage2");
          capturedProjectKey = opts.projectKey;
          capturedBranch = opts.branch;
          opts.onEvent?.(fakeCheckpointEvent("stage2-run-002", "nightwatch-stage2-sonarqube"));
          return makeStage2Result(runsDir, { runId: "stage2-actual" });
        },
        async runStage3(opts) {
          callOrder.push("stage3");
          capturedReportPath = opts.reportPath;
          opts.onEvent?.(fakeCheckpointEvent("stage3-run-003", "nightwatch-stage3-risk-analyst"));
          return makeStage3Result(runsDir);
        }
      });

      assert.deepEqual(callOrder, ["stage1", "stage2", "stage3"]);
      assert.equal(capturedRepoPath, DEFAULT_PIPELINE_TARGET_REPO);
      assert.equal(capturedProjectKey, DEFAULT_PIPELINE_SONAR_PROJECT);
      assert.equal(capturedBranch, DEFAULT_PIPELINE_SONAR_BRANCH);
      assert.equal(capturedReportPath, path.join(runsDir, "stage2-actual.json"));
      assert.equal(summary.overallStatus, "completed");
      assert.equal(summary.exitCode, 0);
      assert.equal(summary.remediation.enabled, false);
      assert.equal(summary.remediation.tirionInvoked, false);

      // Atomic manifest written cleanly, restrictive dir mode, SHA-256 recorded, no lock or .tmp left.
      const manifestDir = getPipelineManifestDir(runsDir);
      assert.deepEqual(readdirSync(manifestDir), ["pipe-normal-01.json"]);
      assert.equal(statSync(manifestDir).mode & 0o777, 0o700);
      const { manifest } = loadPipelineManifest(runsDir, "pipe-normal-01");
      assert.equal(manifest.schemaVersion, PIPELINE_MANIFEST_SCHEMA_VERSION);
      assert.equal(manifest.status, "completed");
      assert.match(manifest.stages.stage1.evidenceSha256 ?? "", /^[a-f0-9]{64}$/);
      assert.match(manifest.stages.stage2.evidenceSha256 ?? "", /^[a-f0-9]{64}$/);
      assert.match(manifest.stages.stage3.evidenceSha256 ?? "", /^[a-f0-9]{64}$/);
    });
  });

  it("High #1: refuses plain --resume on terminal tool-level failures and supports explicit --retry-failed", async () => {
    await withTempDir("nw-pipe-term-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");

      const first = await runNightWatchPipeline({
        pipelineId: "pipe-not-conn",
        runsDir,
        storePath,
        env: {},
        async runStage1() {
          return makeStage1Result(runsDir, { runId: "s1-ok" });
        },
        async runStage2() {
          return makeStage2Result(runsDir, {
            runId: "s2-unconn",
            recordStatus: "succeeded",
            runStatus: "succeeded",
            overallStatus: "not_connected",
            issuesStatus: "not_connected",
            qualityGateStatus: "not_connected"
          });
        }
      });

      assert.equal(first.overallStatus, "failed");
      assert.equal(first.failedStage, "stage2");
      assert.equal(first.stages.stage2.failureKind, "terminal_tool_failure");

      // Plain --resume must FAIL CLOSED instead of replaying cached not_connected output or creating a duplicate run.
      let freshStage2Called = false;
      let resumeStage2Called = false;
      const blocked = await runNightWatchPipeline({
        resumePipelineId: "pipe-not-conn",
        runsDir,
        storePath,
        env: {},
        async runStage2() {
          freshStage2Called = true;
          return makeStage2Result(runsDir);
        },
        async resumeStage2() {
          resumeStage2Called = true;
          return makeStage2Result(runsDir);
        }
      });
      assert.equal(blocked.overallStatus, "failed");
      assert.equal(blocked.failedStage, "stage2");
      assert.equal(freshStage2Called, false);
      assert.equal(resumeStage2Called, false);
      assert.match(blocked.error ?? "", /terminal_stage_failure/);
      assert.match(blocked.error ?? "", /--retry-failed/);

      // Explicit --resume --retry-failed skips completed Stage 1, archives prior attempt, runs fresh Stage 2, then Stage 3.
      const calls: string[] = [];
      const retried = await runNightWatchPipeline({
        resumePipelineId: "pipe-not-conn",
        retryFailed: true,
        runsDir,
        storePath,
        env: {},
        async runStage1() {
          throw new Error("stage1 must be skipped");
        },
        async runStage2() {
          calls.push("runStage2-retry");
          return makeStage2Result(runsDir, { runId: "s2-retry-ok" });
        },
        async resumeStage2() {
          throw new Error("must not replay cached not_connected run");
        },
        async runStage3(opts) {
          calls.push(`runStage3:${path.basename(opts.reportPath)}`);
          return makeStage3Result(runsDir, { runId: "s3-ok" });
        }
      });

      assert.deepEqual(calls, ["runStage2-retry", "runStage3:s2-retry-ok.json"]);
      assert.equal(retried.overallStatus, "completed");
      assert.equal(retried.stages.stage1.skipped, true);
      assert.equal(retried.stages.stage2.retried, true);

      const { manifest } = loadPipelineManifest(runsDir, "pipe-not-conn");
      assert.equal(manifest.stages.stage2.retryCount, 1);
      assert.equal(manifest.stages.stage2.previousAttempts?.length, 1);
      assert.equal(manifest.stages.stage2.previousAttempts?.[0]?.runId, "s2-unconn");
      assert.equal(manifest.stages.stage2.previousAttempts?.[0]?.failureKind, "terminal_tool_failure");
    });
  });

  it("Medium #2: enforces exclusive per-pipeline lock and releases it on exit", async () => {
    await withTempDir("nw-pipe-lock-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      const manifestPath = getPipelineManifestPath(runsDir, "locked-pipe");
      const lock = acquirePipelineLock(manifestPath, "locked-pipe");

      try {
        await assert.rejects(
          () =>
            runNightWatchPipeline({
              pipelineId: "locked-pipe",
              runsDir,
              storePath,
              env: {},
              async runStage1() {
                throw new Error("must not start while locked");
              }
            }),
          (err: unknown) => err instanceof PipelineManifestError && err.code === "pipeline_locked"
        );
      } finally {
        lock.release();
      }

      assert.equal(existsSync(lock.lockPath), false);
    });
  });

  it("Medium #4: strictly validates evidence containment, identity, stepErrors, failedCount, and SHA-256", async () => {
    await withTempDir("nw-pipe-ev-", async (outerDir) => {
      const runsDir = path.join(outerDir, "runs");
      const outsideDir = path.join(outerDir, "outside");
      mkdirSync(runsDir, { recursive: true });
      mkdirSync(outsideDir, { recursive: true });

      const config = {
        targetRepoPath: DEFAULT_PIPELINE_TARGET_REPO,
        sonarProjectKey: DEFAULT_PIPELINE_SONAR_PROJECT,
        sonarBranch: DEFAULT_PIPELINE_SONAR_BRANCH,
        ollamaModel: "llama3.2:3b",
        storePath: path.join(runsDir, "workflow-runs.json"),
        runsDir
      };

      // 1. Path escaping runsDir rejected.
      const outsideFile = writeEvidenceFile(outsideDir, "s1-out", "nightwatch-stage1-audit", makeStage1Report());
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage1",
            {
              runId: "s1-out",
              workflowId: "nightwatch-stage1-audit",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: outsideFile,
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence"
      );

      // 2. Symlink escaping runsDir rejected.
      const linkPath = path.join(runsDir, "s1-link.json");
      symlinkSync(outsideFile, linkPath);
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage1",
            {
              runId: "s1-out",
              workflowId: "nightwatch-stage1-audit",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: linkPath,
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence"
      );

      // 3. Stage 2 missing summary.stepErrors rejected.
      const s2NoSummary = writeEvidenceFile(runsDir, "s2-nosum", "nightwatch-stage2-sonarqube", {
        schemaVersion: "nightwatch.stage2-sonarqube/v1",
        projectKey: DEFAULT_PIPELINE_SONAR_PROJECT,
        overallStatus: "completed",
        issues: { status: "succeeded", truncated: false, findings: [] },
        qualityGate: { status: "succeeded", alertStatus: "ERROR" }
      });
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage2",
            {
              runId: "s2-nosum",
              workflowId: "nightwatch-stage2-sonarqube",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s2NoSummary,
              evidenceSha256: computeFileSha256(s2NoSummary),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /stepErrors/i.test(err.message)
      );

      // 4. Mismatched projectKey rejected.
      const s2WrongProj = writeEvidenceFile(
        runsDir,
        "s2-wrong",
        "nightwatch-stage2-sonarqube",
        makeStage2Report({ projectKey: "other_org_other_repo" })
      );
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage2",
            {
              runId: "s2-wrong",
              workflowId: "nightwatch-stage2-sonarqube",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s2WrongProj,
              evidenceSha256: computeFileSha256(s2WrongProj),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /projectKey/i.test(err.message)
      );

      // 5. Stage 3 non-zero failedCount rejected.
      const s3Partial = makeStage3Report("completed");
      (s3Partial.summary as Record<string, unknown>).failedCount = 1;
      const s3Path = writeEvidenceFile(runsDir, "s3-partial", "nightwatch-stage3-risk-analyst", s3Partial);
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage3",
            {
              runId: "s3-partial",
              workflowId: "nightwatch-stage3-risk-analyst",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s3Path,
              evidenceSha256: computeFileSha256(s3Path),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /failedCount/i.test(err.message)
      );

      // 6. Post-completion tampering caught by SHA-256 mismatch.
      const s1Path = writeEvidenceFile(runsDir, "s1-tamper", "nightwatch-stage1-audit", makeStage1Report());
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage1",
            {
              runId: "s1-tamper",
              workflowId: "nightwatch-stage1-audit",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s1Path,
              evidenceSha256: "0".repeat(64),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence"
      );
    });
  });

  it("Medium #5 & Low #8 & Low #10: handles first/second signals cleanly and never marks unstarted stage as failedStage", async () => {
    await withTempDir("nw-pipe-sig-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      const ctrl = createInterruptionController();
      let stage2Called = false;

      const summary = await runNightWatchPipeline({
        pipelineId: "pipe-sig-mid",
        runsDir,
        storePath,
        interruptionController: ctrl,
        env: {},
        async runStage1() {
          ctrl.request("SIGTERM");
          return makeStage1Result(runsDir, { runId: "s1-valid" });
        },
        async runStage2() {
          stage2Called = true;
          return makeStage2Result(runsDir);
        }
      });

      assert.equal(summary.overallStatus, "interrupted");
      assert.equal(summary.exitCode, 143);
      // Low #8: stage2 never started, so failedStage must be null.
      assert.equal(summary.failedStage, null);
      assert.equal(stage2Called, false);
      const { manifest } = loadPipelineManifest(runsDir, "pipe-sig-mid");
      assert.equal(manifest.status, "interrupted");
      assert.equal(manifest.stages.stage1.status, "completed");
      assert.equal(manifest.stages.stage2.status, "not_run");
      assert.match(manifest.interruption?.note ?? "", /not guaranteed/i);

      // Second signal releases lock and writes force-exit note without leaving lock behind.
      const ctrl2 = createInterruptionController();
      let secondSignalObserved = false;
      ctrl2.onForceExit(() => {
        secondSignalObserved = true;
      });
      await runNightWatchPipeline({
        pipelineId: "pipe-sig-twice",
        runsDir,
        storePath,
        interruptionController: ctrl2,
        env: {},
        async runStage1(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s1-twice", "nightwatch-stage1-audit"));
          ctrl2.request("SIGINT");
          ctrl2.request("SIGINT");
          throw new Error("aborted");
        }
      });
      assert.equal(secondSignalObserved, true);
      const m2 = loadPipelineManifest(runsDir, "pipe-sig-twice").manifest;
      assert.match(m2.interruption?.note ?? "", /Second interruption signal/i);
      assert.equal(existsSync(`${getPipelineManifestPath(runsDir, "pipe-sig-twice")}.lock`), false);

      // Low #10: signal during ensureCanResumeStage records interrupted rather than failed.
      const ctrl3 = createInterruptionController();
      const s3 = await runNightWatchPipeline({
        resumePipelineId: "pipe-sig-twice",
        runsDir,
        storePath,
        interruptionController: ctrl3,
        env: {},
        async checkResumableCheckpoint() {
          ctrl3.request("SIGTERM");
          throw new Error("checkpoint lookup interrupted");
        }
      });
      assert.equal(s3.overallStatus, "interrupted");
      assert.equal(s3.stages.stage1.failureKind, "interrupted");
    });
  });

  it("Medium #6: redacts opaque runtime secret environment variables in manifests and text", async () => {
    await withTempDir("nw-pipe-secret-", async (runsDir) => {
      const opaqueToken = "opaque9f8e7d6c5b4a3210customvalue";
      const env = { SONARQUBE_TOKEN: opaqueToken };

      const scrubbed = redactTextWithEnv(`Request failed with ${opaqueToken}`, env);
      assert.ok(!scrubbed.includes(opaqueToken));
      assert.match(scrubbed, /\[redacted\]/);

      const manifestPath = getPipelineManifestPath(runsDir, "secret-test");
      writePipelineManifestAtomic(
        manifestPath,
        {
          schemaVersion: PIPELINE_MANIFEST_SCHEMA_VERSION,
          pipelineId: "secret-test",
          status: "failed",
          config: {
            targetRepoPath: DEFAULT_PIPELINE_TARGET_REPO,
            sonarProjectKey: DEFAULT_PIPELINE_SONAR_PROJECT,
            sonarBranch: DEFAULT_PIPELINE_SONAR_BRANCH,
            ollamaModel: "llama3.2:3b",
            storePath: path.join(runsDir, "workflow-runs.json"),
            runsDir
          },
          currentStage: "stage2",
          failedStage: "stage2",
          error: `Sonar token leaked: ${opaqueToken}`,
          startedAt: "2026-12-22T10:00:00.000Z",
          updatedAt: "2026-12-22T10:00:01.000Z",
          endedAt: "2026-12-22T10:00:01.000Z",
          interruption: null,
          remediation: { enabled: false, tirionInvoked: false, reason: "disabled" },
          stages: {
            stage1: {
              runId: null,
              workflowId: null,
              status: "not_run",
              recordStatus: null,
              overallStatus: null,
              evidenceFilePath: null,
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            stage2: {
              runId: null,
              workflowId: null,
              status: "failed",
              recordStatus: null,
              overallStatus: null,
              evidenceFilePath: null,
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0,
              error: `encoded=${encodeURIComponent(opaqueToken)}`
            },
            stage3: {
              runId: null,
              workflowId: null,
              status: "not_run",
              recordStatus: null,
              overallStatus: null,
              evidenceFilePath: null,
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            }
          }
        },
        env
      );

      const raw = readFileSync(manifestPath, "utf8");
      assert.ok(!raw.includes(opaqueToken));
      assert.deepEqual(readdirSync(path.dirname(manifestPath)), ["secret-test.json"]);
    });
  });

  it("Medium #7: replays real FileWorkflowRunStore checkpoint via resumeStage1Audit, handles running recovery, and preserves prior manifest on write failure", async () => {
    await withTempDir("nw-pipe-realstore-", async (tmpDir) => {
      const repoDir = path.join(tmpDir, "sample-repo");
      const runsDir = path.join(tmpDir, "runs");
      const storePath = path.join(tmpDir, "workflow-runs.json");
      mkdirSync(repoDir, { recursive: true });
      mkdirSync(runsDir, { recursive: true });
      initTempGitRepo(repoDir);

      // 1. Run real Stage 1 workflow paused at a real Omega checkpoint after git_audit.
      const paused = await runStage1Audit({
        repoPath: repoDir,
        storePath,
        runsDir,
        breakpoints: { after: ["git_audit"] }
      });
      assert.equal(paused.record.status, "waiting");
      assert.ok(paused.run.checkpoints.length >= 1);

      const store = new NightWatchRunStore(storePath);
      const cp = await store.getResumableCheckpoint(paused.record.id, "latest");
      assert.ok(cp.checkpoint.id);

      // Seed manifest left in status="running" (simulating abrupt SIGKILL/power loss) with real paused runId.
      const manifestPath = getPipelineManifestPath(runsDir, "real-store-resume");
      writePipelineManifestAtomic(manifestPath, {
        schemaVersion: PIPELINE_MANIFEST_SCHEMA_VERSION,
        pipelineId: "real-store-resume",
        status: "running",
        config: {
          targetRepoPath: repoDir,
          sonarProjectKey: DEFAULT_PIPELINE_SONAR_PROJECT,
          sonarBranch: DEFAULT_PIPELINE_SONAR_BRANCH,
          ollamaModel: "llama3.2:3b",
          storePath,
          runsDir
        },
        currentStage: "stage1",
        failedStage: null,
        error: null,
        startedAt: paused.record.startedAt,
        updatedAt: paused.record.updatedAt,
        endedAt: null,
        interruption: null,
        remediation: { enabled: false, tirionInvoked: false, reason: "disabled" },
        stages: {
          stage1: {
            runId: paused.record.id,
            workflowId: "nightwatch-stage1-audit",
            status: "running",
            recordStatus: "waiting",
            overallStatus: null,
            evidenceFilePath: null,
            startedAt: paused.record.startedAt,
            endedAt: null,
            resumeCount: 0,
            retryCount: 0
          },
          stage2: {
            runId: null,
            workflowId: null,
            status: "not_run",
            recordStatus: null,
            overallStatus: null,
            evidenceFilePath: null,
            startedAt: null,
            endedAt: null,
            resumeCount: 0,
            retryCount: 0
          },
          stage3: {
            runId: null,
            workflowId: null,
            status: "not_run",
            recordStatus: null,
            overallStatus: null,
            evidenceFilePath: null,
            startedAt: null,
            endedAt: null,
            resumeCount: 0,
            retryCount: 0
          }
        }
      });

      // Omit resumeStage1 so the REAL resumeStage1Audit replays the real FileWorkflowRunStore checkpoint!
      const resumed = await runNightWatchPipeline({
        resumePipelineId: "real-store-resume",
        targetRepoPath: repoDir,
        runsDir,
        storePath,
        env: {},
        async runStage1() {
          throw new Error("must resume real checkpoint, not start fresh");
        },
        async runStage2() {
          return makeStage2Result(runsDir, { runId: "s2-after-real-s1" });
        },
        async runStage3() {
          return makeStage3Result(runsDir, { runId: "s3-after-real-s1" });
        }
      });

      assert.equal(resumed.overallStatus, "completed", `error=${resumed.error ?? "none"} failedStage=${resumed.failedStage ?? "none"}`);
      assert.equal(resumed.stages.stage1.resumed, true);
      const resumedManifest = loadPipelineManifest(runsDir, "real-store-resume").manifest;
      assert.equal(resumedManifest.stages.stage1.resumedFromRunId, paused.record.id);
      assert.ok(resumed.stages.stage1.runId);

      // 2. Low #9: Re-resuming an already-completed pipeline preserves original endedAt timestamp.
      const originalEndedAt = loadPipelineManifest(runsDir, "real-store-resume").manifest.endedAt;
      await new Promise((r) => setTimeout(r, 15));
      const reResumed = await runNightWatchPipeline({
        resumePipelineId: "real-store-resume",
        runsDir,
        storePath,
        env: {},
        async runStage1() {
          throw new Error("must skip completed stage1");
        },
        async runStage2() {
          throw new Error("must skip completed stage2");
        },
        async runStage3() {
          throw new Error("must skip completed stage3");
        }
      });
      assert.equal(reResumed.overallStatus, "completed");
      assert.equal(reResumed.endedAt, originalEndedAt);
      assert.equal(loadPipelineManifest(runsDir, "real-store-resume").manifest.endedAt, originalEndedAt);

      // 3. Atomic-write failure leaves previous valid manifest untouched and cleans up .tmp.
      const roDir = path.join(tmpDir, "ro-manifests");
      mkdirSync(roDir, { recursive: true, mode: 0o700 });
      const roManifestPath = path.join(roDir, "preserve.json");
      writePipelineManifestAtomic(roManifestPath, loadPipelineManifest(runsDir, "real-store-resume").manifest);
      const beforeText = readFileSync(roManifestPath, "utf8");
      const targetAsDir = path.join(roDir, "target-dir");
      mkdirSync(targetAsDir);
      assert.throws(
        () =>
          writePipelineManifestAtomic(
            targetAsDir,
            loadPipelineManifest(runsDir, "real-store-resume").manifest
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "manifest_write_failed"
      );
      assert.equal(readFileSync(roManifestPath, "utf8"), beforeText);
      const leftoverTmps = readdirSync(roDir).filter((f) => f.endsWith(".tmp"));
      assert.deepEqual(leftoverTmps, []);
      chmodSync(roDir, 0o700);
    });
  });

  it("Low #12: rejects unexpected resume lineage or workflowId drift during resume", async () => {
    await withTempDir("nw-pipe-runid-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      const ctrl = createInterruptionController();

      await runNightWatchPipeline({
        pipelineId: "pipe-drift",
        runsDir,
        storePath,
        interruptionController: ctrl,
        env: {},
        async runStage1(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s1-expected", "nightwatch-stage1-audit"));
          ctrl.request("SIGINT");
          throw new Error("interrupted");
        }
      });

      // 1. Unexpected workflowId emitted during resume fails closed.
      const wrongWf = await runNightWatchPipeline({
        resumePipelineId: "pipe-drift",
        runsDir,
        storePath,
        env: {},
        async resumeStage1(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s1-new-id", "wrong-workflow-id"));
          return makeStage1Result(runsDir, { runId: "s1-new-id" });
        }
      });
      assert.equal(wrongWf.overallStatus, "failed");
      assert.equal(wrongWf.failedStage, "stage1");
      assert.equal(wrongWf.stages.stage1.failureKind, "run_id_mismatch");
      assert.equal(loadPipelineManifest(runsDir, "pipe-drift").manifest.stages.stage1.runId, "s1-expected");

      // 2. Resumed result returning an unrelated runId with no matching resumedFromRunId fails closed.
      const drifted = await runNightWatchPipeline({
        resumePipelineId: "pipe-drift",
        runsDir,
        storePath,
        env: {},
        async resumeStage1() {
          return makeStage1Result(runsDir, { runId: "s1-unrelated-id" });
        }
      });
      assert.equal(drifted.overallStatus, "failed");
      assert.equal(drifted.failedStage, "stage1");
      assert.equal(drifted.stages.stage1.failureKind, "run_id_mismatch");
    });
  });

  it("resumes after Stage 1, Stage 2, and Stage 3 runtime interruptions and skips completed stages", async () => {
    await withTempDir("nw-pipe-resume-all-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");

      // Stage 1 interruption -> resume Stage 1 -> run Stage 2 -> run Stage 3
      const ctrl1 = createInterruptionController();
      await runNightWatchPipeline({
        pipelineId: "pipe-r1",
        runsDir,
        storePath,
        interruptionController: ctrl1,
        env: {},
        async runStage1(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s1-int-run", "nightwatch-stage1-audit"));
          ctrl1.request("SIGINT");
          throw new Error("Stage 1 interrupted");
        },
        async runStage2() {
          throw new Error("stage2 must not run before resume");
        }
      });

      const calls1: string[] = [];
      const res1 = await runNightWatchPipeline({
        resumePipelineId: "pipe-r1",
        runsDir,
        storePath,
        env: {},
        async runStage1() {
          throw new Error("stage1 must resume, not start fresh");
        },
        async resumeStage1(opts) {
          calls1.push(`resumeStage1:${opts.runId}`);
          return makeStage1Result(runsDir, { runId: opts.runId });
        },
        async runStage2() {
          calls1.push("runStage2");
          return makeStage2Result(runsDir, { runId: "s2-after-s1" });
        },
        async runStage3() {
          calls1.push("runStage3");
          return makeStage3Result(runsDir, { runId: "s3-after-s1" });
        }
      });
      assert.deepEqual(calls1, ["resumeStage1:s1-int-run", "runStage2", "runStage3"]);
      assert.equal(res1.overallStatus, "completed");
      assert.equal(res1.stages.stage1.resumed, true);

      // Stage 2 interruption -> resume Stage 2 -> run Stage 3
      const ctrl2 = createInterruptionController();
      await runNightWatchPipeline({
        pipelineId: "pipe-r2",
        runsDir,
        storePath,
        interruptionController: ctrl2,
        env: {},
        async runStage1() {
          return makeStage1Result(runsDir, { runId: "s1-done" });
        },
        async runStage2(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s2-int-run", "nightwatch-stage2-sonarqube"));
          ctrl2.request("SIGTERM");
          throw new Error("Stage 2 interrupted");
        }
      });

      const calls2: string[] = [];
      const res2 = await runNightWatchPipeline({
        resumePipelineId: "pipe-r2",
        runsDir,
        storePath,
        env: {},
        async runStage1() {
          throw new Error("stage1 must be skipped");
        },
        async resumeStage2(opts) {
          calls2.push(`resumeStage2:${opts.runId}`);
          return makeStage2Result(runsDir, { runId: opts.runId });
        },
        async runStage3(opts) {
          calls2.push(`runStage3:${path.basename(opts.reportPath)}`);
          return makeStage3Result(runsDir, { runId: "s3-after-s2" });
        }
      });
      assert.deepEqual(calls2, ["resumeStage2:s2-int-run", "runStage3:s2-int-run.json"]);
      assert.equal(res2.overallStatus, "completed");
      assert.equal(res2.stages.stage1.skipped, true);

      // Stage 3 interruption -> resume Stage 3 (skipping completed Stages 1 and 2)
      const ctrl3 = createInterruptionController();
      await runNightWatchPipeline({
        pipelineId: "pipe-r3",
        runsDir,
        storePath,
        interruptionController: ctrl3,
        env: {},
        async runStage1() {
          return makeStage1Result(runsDir, { runId: "s1-ok-3" });
        },
        async runStage2() {
          return makeStage2Result(runsDir, { runId: "s2-ok-3" });
        },
        async runStage3(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s3-int-run", "nightwatch-stage3-risk-analyst"));
          ctrl3.request("SIGINT");
          return makeStage3Result(runsDir, {
            runId: "s3-int-run",
            recordStatus: "failed",
            runStatus: "failed",
            overallStatus: "completed_with_errors"
          });
        }
      });

      const calls3: string[] = [];
      const res3 = await runNightWatchPipeline({
        resumePipelineId: "pipe-r3",
        runsDir,
        storePath,
        env: {},
        async runStage1() {
          throw new Error("stage1 must be skipped");
        },
        async runStage2() {
          throw new Error("stage2 must be skipped");
        },
        async resumeStage3(opts) {
          calls3.push(`resumeStage3:${opts.runId}`);
          return makeStage3Result(runsDir, { runId: opts.runId });
        }
      });
      assert.deepEqual(calls3, ["resumeStage3:s3-int-run"]);
      assert.equal(res3.overallStatus, "completed");
      assert.equal(res3.stages.stage1.skipped, true);
      assert.equal(res3.stages.stage2.skipped, true);
    });
  });

  it("rejects missing, invalid, wrong-schema, path-traversal manifests, config mismatch, and missing checkpoint", async () => {
    await withTempDir("nw-pipe-bad-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      assert.throws(
        () => loadPipelineManifest(runsDir, "does-not-exist"),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "manifest_not_found"
      );
      assert.throws(
        () => loadPipelineManifest(runsDir, "../escape"),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_pipeline_id"
      );

      // Invalid JSON manifest rejected.
      const corruptPath = getPipelineManifestPath(runsDir, "corrupt-json");
      mkdirSync(path.dirname(corruptPath), { recursive: true, mode: 0o700 });
      writeFileSync(corruptPath, "{ not valid json", "utf8");
      assert.throws(
        () => loadPipelineManifest(runsDir, "corrupt-json"),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_manifest"
      );

      // Wrong schemaVersion manifest rejected.
      const wrongSchemaPath = getPipelineManifestPath(runsDir, "wrong-schema");
      writeFileSync(
        wrongSchemaPath,
        JSON.stringify({ schemaVersion: "wrong/v99", pipelineId: "wrong-schema" }),
        "utf8"
      );
      assert.throws(
        () => loadPipelineManifest(runsDir, "wrong-schema"),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_manifest"
      );

      await runNightWatchPipeline({
        pipelineId: "pipe-no-cp",
        runsDir,
        storePath,
        env: {},
        async runStage1() {
          return makeStage1Result(runsDir, { runId: "s1-ok" });
        },
        async runStage2() {
          throw new Error("boom before runId");
        }
      });

      await assert.rejects(
        () =>
          runNightWatchPipeline({
            resumePipelineId: "pipe-no-cp",
            runsDir,
            storePath,
            sonarProjectKey: "different_project",
            env: {}
          }),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "config_mismatch"
      );

      let freshCalled = false;
      const noCp = await runNightWatchPipeline({
        resumePipelineId: "pipe-no-cp",
        runsDir,
        storePath,
        env: {},
        async runStage2() {
          freshCalled = true;
          return makeStage2Result(runsDir);
        }
      });
      assert.equal(noCp.overallStatus, "failed");
      assert.equal(freshCalled, false);
      assert.match(noCp.error ?? "", /no_resumable_checkpoint/);

      rmSync(path.join(runsDir, "s1-ok.json"));
      const missingEv = await runNightWatchPipeline({
        resumePipelineId: "pipe-no-cp",
        runsDir,
        storePath,
        env: {}
      });
      assert.equal(missingEv.overallStatus, "failed");
      assert.match(missingEv.error ?? "", /missing_evidence/);
    });
  });

  it("parses CLI defaults, overrides, --resume, --retry-failed, and defines native --env-file npm script", () => {
    const defaults = parsePipelineArgs([]);
    assert.equal(defaults.targetRepoPath, "/home/sharan/nightwatch-sample-app");
    assert.equal(defaults.sonarProjectKey, "sharan31on_nightwatch-sample-app");
    assert.equal(defaults.sonarBranch, "main");
    assert.equal(defaults.retryFailed, false);
    assert.equal(defaults.help, false);

    const overrides = parsePipelineArgs([
      "--target",
      "/tmp/other-repo",
      "--project",
      "other_project",
      "--branch",
      "develop",
      "--model",
      "llama3.2:1b",
      "--resume",
      "pipe-123",
      "--retry-failed"
    ]);
    assert.equal(overrides.targetRepoPath, "/tmp/other-repo");
    assert.equal(overrides.sonarProjectKey, "other_project");
    assert.equal(overrides.sonarBranch, "develop");
    assert.equal(overrides.model, "llama3.2:1b");
    assert.equal(overrides.resumePipelineId, "pipe-123");
    assert.equal(overrides.retryFailed, true);

    assert.throws(() => parsePipelineArgs(["--unknown"]), /Unknown argument/);
    assert.throws(() => parsePipelineArgs(["--resume"]), /Missing value for --resume/);

    const pkg = JSON.parse(readFileSync(path.join(NIGHTWATCH_ROOT, "package.json"), "utf8")) as {
      scripts?: Record<string, string>;
    };
    assert.equal(pkg.scripts?.pipeline, "node --env-file=.env --import tsx scripts/run-pipeline.ts");
  });

  it("High #1: rejects non-interrupted missing-checkpoint failure when runId is stored", async () => {
    await withTempDir("nw-pipe-nocp-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      await runNightWatchPipeline({
        pipelineId: "pipe-stored-no-cp",
        runsDir,
        storePath,
        env: {},
        async runStage1(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s1-ghost", "nightwatch-stage1-audit"));
          throw new Error("crashed mid-step");
        }
      });

      let freshCalled = false;
      const summary = await runNightWatchPipeline({
        resumePipelineId: "pipe-stored-no-cp",
        runsDir,
        storePath,
        env: {},
        async checkResumableCheckpoint() {
          throw new Error("Workflow run not found in store");
        },
        async runStage1() {
          freshCalled = true;
          return makeStage1Result(runsDir);
        },
        async resumeStage1() {
          throw new Error("must not invoke resumer when checkpoint missing");
        }
      });

      assert.equal(summary.overallStatus, "failed");
      assert.equal(summary.failedStage, "stage1");
      assert.equal(summary.stages.stage1.failureKind, "no_checkpoint");
      assert.equal(freshCalled, false);
      assert.match(summary.error ?? "", /no_resumable_checkpoint/);
    });
  });

  it("High #1: exits interrupted when signal arrives during a valid Stage 3", async () => {
    await withTempDir("nw-pipe-sig3-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      const ctrl = createInterruptionController();

      const summary = await runNightWatchPipeline({
        pipelineId: "pipe-sig-s3",
        runsDir,
        storePath,
        interruptionController: ctrl,
        env: {},
        async runStage1() {
          return makeStage1Result(runsDir, { runId: "s1-ok" });
        },
        async runStage2() {
          return makeStage2Result(runsDir, { runId: "s2-ok" });
        },
        async runStage3() {
          ctrl.request("SIGINT");
          return makeStage3Result(runsDir, { runId: "s3-ok" });
        }
      });

      assert.equal(summary.overallStatus, "interrupted");
      assert.equal(summary.interrupted, true);
      assert.equal(summary.interruptionSignal, "SIGINT");
      assert.equal(summary.exitCode, 130);
      assert.equal(summary.failedStage, null);
      const { manifest } = loadPipelineManifest(runsDir, "pipe-sig-s3");
      assert.equal(manifest.status, "interrupted");
      assert.equal(manifest.stages.stage3.status, "completed");
    });
  });

  it("High #1: enforces full Stage 1, Stage 2, and Stage 3 fail-closed matrix", async () => {
    await withTempDir("nw-pipe-matrix-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");

      for (const runStage1 of [
        async () => {
          throw new Error("Stage 1 exploded");
        },
        async () => makeStage1Result(runsDir, { recordStatus: "failed", runStatus: "failed" }),
        async () => makeStage1Result(runsDir, { overallStatus: "completed_with_errors" }),
        async () => makeStage1Result(runsDir, { evidenceFilePath: undefined })
      ]) {
        let s2 = false;
        let s3 = false;
        const sum = await runNightWatchPipeline({
          runsDir,
          storePath,
          env: {},
          runStage1,
          async runStage2() {
            s2 = true;
            return makeStage2Result(runsDir);
          },
          async runStage3() {
            s3 = true;
            return makeStage3Result(runsDir);
          }
        });
        assert.equal(sum.overallStatus, "failed");
        assert.equal(sum.failedStage, "stage1");
        assert.equal(s2, false);
        assert.equal(s3, false);
      }

      for (const runStage2 of [
        async () => {
          throw new Error("Sonar network error");
        },
        async () =>
          makeStage2Result(runsDir, {
            overallStatus: "not_connected",
            issuesStatus: "not_connected",
            qualityGateStatus: "not_connected"
          }),
        async () =>
          makeStage2Result(runsDir, {
            overallStatus: "completed_with_errors",
            qualityGateStatus: "failed",
            stepErrors: ["qualityGate failed"]
          }),
        async () => makeStage2Result(runsDir, { overallStatus: "completed", truncated: true }),
        async () => makeStage2Result(runsDir, { overallStatus: "completed", alertStatus: "BOGUS" }),
        async () => makeStage2Result(runsDir, { overallStatus: "completed", openIssueCount: 99 }),
        async () => makeStage2Result(runsDir, { evidenceFilePath: undefined })
      ]) {
        let s3 = false;
        const sum = await runNightWatchPipeline({
          runsDir,
          storePath,
          env: {},
          async runStage1() {
            return makeStage1Result(runsDir);
          },
          runStage2,
          async runStage3() {
            s3 = true;
            return makeStage3Result(runsDir);
          }
        });
        assert.equal(sum.overallStatus, "failed");
        assert.equal(sum.failedStage, "stage2");
        assert.equal(s3, false);
      }

      for (const runStage3 of [
        async () => {
          throw new Error("Ollama crashed");
        },
        async () => makeStage3Result(runsDir, { overallStatus: "ollama_unavailable" }),
        async () => makeStage3Result(runsDir, { overallStatus: "completed_with_errors" }),
        async () => makeStage3Result(runsDir, { recordStatus: "failed", runStatus: "failed" }),
        async () => makeStage3Result(runsDir, { evidenceFilePath: undefined })
      ]) {
        const sum = await runNightWatchPipeline({
          runsDir,
          storePath,
          env: {},
          async runStage1() {
            return makeStage1Result(runsDir);
          },
          async runStage2() {
            return makeStage2Result(runsDir);
          },
          runStage3
        });
        assert.equal(sum.overallStatus, "failed");
        assert.equal(sum.failedStage, "stage3");
      }
    });
  });

  it("Medium #2 & #7: rejects missing legacy evidenceSha256, targetRepoPath mismatch, stepErrors, truncated Stage 2, invalid alertStatus, and openIssueCount mismatch", async () => {
    await withTempDir("nw-pipe-evstrict-", async (runsDir) => {
      const config = {
        targetRepoPath: DEFAULT_PIPELINE_TARGET_REPO,
        sonarProjectKey: DEFAULT_PIPELINE_SONAR_PROJECT,
        sonarBranch: DEFAULT_PIPELINE_SONAR_BRANCH,
        ollamaModel: "llama3.2:3b",
        storePath: path.join(runsDir, "workflow-runs.json"),
        runsDir
      };

      // Missing evidenceSha256 (legacy manifest) must fail closed explicitly.
      const s1OkPath = writeEvidenceFile(runsDir, "s1-legacy", "nightwatch-stage1-audit", makeStage1Report());
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage1",
            {
              runId: "s1-legacy",
              workflowId: "nightwatch-stage1-audit",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s1OkPath,
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /evidenceSha256/i.test(err.message)
      );

      // Stage 1 targetRepoPath mismatch.
      const s1WrongRepo = writeEvidenceFile(
        runsDir,
        "s1-wrong-repo",
        "nightwatch-stage1-audit",
        makeStage1Report("completed", "/tmp/some-other-repo")
      );
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage1",
            {
              runId: "s1-wrong-repo",
              workflowId: "nightwatch-stage1-audit",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s1WrongRepo,
              evidenceSha256: computeFileSha256(s1WrongRepo),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /targetRepoPath/i.test(err.message)
      );

      // Stage 1 stepErrors non-empty even if overallStatus === "completed".
      const s1StepErr = makeStage1Report("completed");
      (s1StepErr.summary as Record<string, unknown>).stepErrors = ["npm_audit: timeout"];
      const s1ErrPath = writeEvidenceFile(runsDir, "s1-steperr", "nightwatch-stage1-audit", s1StepErr);
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage1",
            {
              runId: "s1-steperr",
              workflowId: "nightwatch-stage1-audit",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s1ErrPath,
              evidenceSha256: computeFileSha256(s1ErrPath),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /step errors/i.test(err.message)
      );

      // Stage 3 stepErrors non-empty even if overallStatus === "completed".
      const s3StepErr = makeStage3Report("completed");
      (s3StepErr.summary as Record<string, unknown>).stepErrors = ["risk_summarize_project: failed"];
      const s3ErrPath = writeEvidenceFile(runsDir, "s3-steperr", "nightwatch-stage3-risk-analyst", s3StepErr);
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage3",
            {
              runId: "s3-steperr",
              workflowId: "nightwatch-stage3-risk-analyst",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s3ErrPath,
              evidenceSha256: computeFileSha256(s3ErrPath),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /step errors/i.test(err.message)
      );

      // Stage 2 truncated: true rejected.
      const s2Trunc = writeEvidenceFile(
        runsDir,
        "s2-trunc",
        "nightwatch-stage2-sonarqube",
        makeStage2Report({ truncated: true })
      );
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage2",
            {
              runId: "s2-trunc",
              workflowId: "nightwatch-stage2-sonarqube",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s2Trunc,
              evidenceSha256: computeFileSha256(s2Trunc),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /truncated/i.test(err.message)
      );

      // Stage 2 invalid alertStatus rejected.
      const s2BadAlert = writeEvidenceFile(
        runsDir,
        "s2-badalert",
        "nightwatch-stage2-sonarqube",
        makeStage2Report({ alertStatus: "INVALID" })
      );
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage2",
            {
              runId: "s2-badalert",
              workflowId: "nightwatch-stage2-sonarqube",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s2BadAlert,
              evidenceSha256: computeFileSha256(s2BadAlert),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /alertStatus/i.test(err.message)
      );

      // Stage 2 openIssueCount mismatch rejected.
      const s2BadCount = writeEvidenceFile(
        runsDir,
        "s2-badcount",
        "nightwatch-stage2-sonarqube",
        makeStage2Report({ openIssueCount: 7 })
      );
      assert.throws(
        () =>
          verifyCompletedStageEvidence(
            "stage2",
            {
              runId: "s2-badcount",
              workflowId: "nightwatch-stage2-sonarqube",
              status: "completed",
              recordStatus: "succeeded",
              overallStatus: "completed",
              evidenceFilePath: s2BadCount,
              evidenceSha256: computeFileSha256(s2BadCount),
              startedAt: null,
              endedAt: null,
              resumeCount: 0,
              retryCount: 0
            },
            config
          ),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "invalid_evidence" && /openIssueCount/i.test(err.message)
      );
    });
  });

  it("Medium #3: does not overwrite manifest runId with an unverified resumed workflowRunId on lineage failure", async () => {
    await withTempDir("nw-pipe-unverified-id-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      const ctrl = createInterruptionController();

      await runNightWatchPipeline({
        pipelineId: "pipe-keep-id",
        runsDir,
        storePath,
        interruptionController: ctrl,
        env: {},
        async runStage1(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s1-anchor", "nightwatch-stage1-audit"));
          ctrl.request("SIGINT");
          throw new Error("interrupted");
        }
      });

      const failed = await runNightWatchPipeline({
        resumePipelineId: "pipe-keep-id",
        runsDir,
        storePath,
        env: {},
        async resumeStage1(opts) {
          // Emit a different runId via onEvent, then return without matching resumedFromRunId.
          opts.onEvent?.(fakeCheckpointEvent("s1-unverified", "nightwatch-stage1-audit"));
          return makeStage1Result(runsDir, { runId: "s1-unverified" });
        }
      });

      assert.equal(failed.overallStatus, "failed");
      assert.equal(failed.stages.stage1.failureKind, "run_id_mismatch");
      // Anchor runId MUST remain preserved in the manifest.
      assert.equal(loadPipelineManifest(runsDir, "pipe-keep-id").manifest.stages.stage1.runId, "s1-anchor");
    });
  });

  it("Medium #5/#6 & Low #8/#9: cleans up failed lock init, redacts ACCESS_KEY/CREDENTIAL, and avoids dir creation for nonexistent resume ID", async () => {
    await withTempDir("nw-pipe-lockcred-", async (runsDir) => {
      // Low #9: Nonexistent resume ID must NOT create `<runsDir>/pipelines/` directory.
      await assert.rejects(
        () =>
          runNightWatchPipeline({
            resumePipelineId: "does-not-exist-99",
            runsDir,
            env: {}
          }),
        (err: unknown) => err instanceof PipelineManifestError && err.code === "manifest_not_found"
      );
      assert.equal(existsSync(getPipelineManifestDir(runsDir)), false);

      // Medium #5 & #6 & Low #8: Lock write failure removes newly created lock and redacts ACCESS_KEY/CREDENTIAL values.
      const accessKey = "AKIA9988776655443322EXAMPLE";
      const credential = "customcredval9876543210";
      const env = { AWS_ACCESS_KEY: accessKey, SERVICE_CREDENTIAL: credential };
      const manifestPath = getPipelineManifestPath(runsDir, "lock-init-fail");
      assert.throws(
        () =>
          acquirePipelineLock(manifestPath, "lock-init-fail", env, {
            writePayload() {
              throw new Error(`disk write failed near ${accessKey} and ${credential}`);
            }
          }),
        (err: unknown) =>
          err instanceof PipelineManifestError &&
          err.code === "manifest_write_failed" &&
          !err.message.includes(accessKey) &&
          !err.message.includes(credential) &&
          err.message.includes("[redacted]")
      );
      assert.equal(existsSync(`${manifestPath}.lock`), false);

      const scrubbed = redactTextWithEnv(`k=${accessKey} c=${credential}`, env);
      assert.ok(!scrubbed.includes(accessKey));
      assert.ok(!scrubbed.includes(credential));
    });
  });

  it("Low #10: keeps multiple extra signals idempotent and releases pipeline lock", async () => {
    await withTempDir("nw-pipe-multisig-", async (runsDir) => {
      const storePath = path.join(runsDir, "workflow-runs.json");
      const ctrl = createInterruptionController();
      let forceEvents = 0;
      ctrl.onForceExit(() => {
        forceEvents += 1;
      });

      const summary = await runNightWatchPipeline({
        pipelineId: "pipe-multisig",
        runsDir,
        storePath,
        interruptionController: ctrl,
        env: {},
        async runStage1(opts) {
          opts.onEvent?.(fakeCheckpointEvent("s1-msig", "nightwatch-stage1-audit"));
          ctrl.request("SIGINT");
          ctrl.request("SIGINT");
          ctrl.request("SIGTERM");
          throw new Error("multi-signal abort");
        }
      });

      assert.equal(forceEvents, 2);
      assert.equal(summary.overallStatus, "interrupted");
      assert.equal(existsSync(`${getPipelineManifestPath(runsDir, "pipe-multisig")}.lock`), false);
      const { manifest } = loadPipelineManifest(runsDir, "pipe-multisig");
      assert.match(manifest.interruption?.note ?? "", /Second interruption signal/i);
    });
  });
});
