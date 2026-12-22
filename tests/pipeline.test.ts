import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import type { Stage1AuditExecutionResult } from "../omega/audit-workflow.js";
import type { RiskAnalysisExecutionResult } from "../omega/risk-workflow.js";
import { NIGHTWATCH_ROOT } from "../omega/security.js";
import type { SonarQubeAuditExecutionResult } from "../omega/sonarqube-workflow.js";
import {
  DEFAULT_PIPELINE_SONAR_BRANCH,
  DEFAULT_PIPELINE_SONAR_PROJECT,
  DEFAULT_PIPELINE_TARGET_REPO,
  parsePipelineArgs,
  runNightWatchPipeline
} from "../scripts/run-pipeline.js";

function makeStage1Result(
  overrides: {
    recordStatus?: "succeeded" | "failed" | "refused";
    runStatus?: "succeeded" | "failed";
    overallStatus?: "completed" | "completed_with_errors";
    evidenceFilePath?: string | undefined;
    omitReport?: boolean;
  } = {}
): Stage1AuditExecutionResult {
  const recordStatus = overrides.recordStatus ?? "succeeded";
  const runStatus = overrides.runStatus ?? "succeeded";
  const overallStatus = overrides.overallStatus ?? "completed";
  const evidenceFilePath =
    "evidenceFilePath" in overrides ? overrides.evidenceFilePath : "/tmp/runs/stage1-run-001.json";

  return {
    run: { status: runStatus } as Stage1AuditExecutionResult["run"],
    record: {
      id: "stage1-run-001",
      workflowId: "nightwatch-stage1-audit",
      status: recordStatus,
      startedAt: "2026-12-22T10:00:00.000Z",
      endedAt: "2026-12-22T10:00:02.000Z"
    } as Stage1AuditExecutionResult["record"],
    ...(overrides.omitReport
      ? {}
      : {
          report: {
            schemaVersion: "nightwatch.stage1-audit/v1",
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
          } as unknown as Stage1AuditExecutionResult["report"]
        }),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: "/tmp/state/workflow-runs.json"
  };
}

function makeStage2Result(
  overrides: {
    recordStatus?: "succeeded" | "failed" | "refused";
    runStatus?: "succeeded" | "failed";
    overallStatus?: "completed" | "not_connected" | "completed_with_errors";
    issuesStatus?: "succeeded" | "not_connected" | "failed";
    qualityGateStatus?: "succeeded" | "not_connected" | "failed";
    truncated?: boolean;
    stepErrors?: readonly string[];
    evidenceFilePath?: string | undefined;
    omitReport?: boolean;
  } = {}
): SonarQubeAuditExecutionResult {
  const recordStatus = overrides.recordStatus ?? "succeeded";
  const runStatus = overrides.runStatus ?? "succeeded";
  const overallStatus = overrides.overallStatus ?? "completed";
  const issuesStatus = overrides.issuesStatus ?? "succeeded";
  const qualityGateStatus = overrides.qualityGateStatus ?? "succeeded";
  const truncated = overrides.truncated ?? false;
  const stepErrors = overrides.stepErrors ?? [];
  const evidenceFilePath =
    "evidenceFilePath" in overrides ? overrides.evidenceFilePath : "/tmp/runs/stage2-run-002.json";

  return {
    run: { status: runStatus } as SonarQubeAuditExecutionResult["run"],
    record: {
      id: "stage2-run-002",
      workflowId: "nightwatch-stage2-sonarqube",
      status: recordStatus,
      startedAt: "2026-12-22T10:00:03.000Z",
      endedAt: "2026-12-22T10:00:06.000Z"
    } as SonarQubeAuditExecutionResult["record"],
    ...(overrides.omitReport
      ? {}
      : {
          report: {
            schemaVersion: "nightwatch.stage2-sonarqube/v1",
            overallStatus,
            issues: {
              status: issuesStatus,
              truncated,
              findings: []
            },
            qualityGate: {
              status: qualityGateStatus,
              alertStatus: qualityGateStatus === "succeeded" ? "ERROR" : null
            },
            summary: {
              openIssueCount: issuesStatus === "not_connected" ? null : 3,
              totalReported: issuesStatus === "not_connected" ? null : 3,
              truncated,
              alertStatus: qualityGateStatus === "succeeded" ? "ERROR" : null,
              failingConditionCount: qualityGateStatus === "succeeded" ? 1 : null,
              impactCounts: { "SECURITY:HIGH": 1, "SECURITY:MEDIUM": 1, "RELIABILITY:MEDIUM": 1 },
              legacySeverityCounts: { CRITICAL: 1, MAJOR: 2 },
              stepErrors
            }
          } as unknown as SonarQubeAuditExecutionResult["report"]
        }),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: "/tmp/state/workflow-runs.json"
  };
}

function makeStage3Result(
  overrides: {
    recordStatus?: "succeeded" | "failed" | "refused";
    runStatus?: "succeeded" | "failed";
    overallStatus?: "completed" | "ollama_unavailable" | "completed_with_errors";
    evidenceFilePath?: string | undefined;
    omitReport?: boolean;
  } = {}
): RiskAnalysisExecutionResult {
  const recordStatus = overrides.recordStatus ?? "succeeded";
  const runStatus = overrides.runStatus ?? "succeeded";
  const overallStatus = overrides.overallStatus ?? "completed";
  const evidenceFilePath =
    "evidenceFilePath" in overrides ? overrides.evidenceFilePath : "/tmp/runs/stage3-run-003.json";

  return {
    run: { status: runStatus } as RiskAnalysisExecutionResult["run"],
    record: {
      id: "stage3-run-003",
      workflowId: "nightwatch-stage3-risk-analyst",
      status: recordStatus,
      startedAt: "2026-12-22T10:00:07.000Z",
      endedAt: "2026-12-22T10:00:19.000Z"
    } as RiskAnalysisExecutionResult["record"],
    ...(overrides.omitReport
      ? {}
      : {
          report: {
            schemaVersion: "nightwatch.stage3-risk-analysis/v1",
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
          } as unknown as RiskAnalysisExecutionResult["report"]
        }),
    ...(evidenceFilePath !== undefined ? { evidenceFilePath } : {}),
    storePath: "/tmp/state/workflow-runs.json"
  };
}

describe("Integrated Stage 1-3 NightWatch pipeline", () => {
  it("runs Stage 1 -> Stage 2 -> Stage 3 sequentially with defaults and passes Stage 2 evidence path to Stage 3", async () => {
    const callOrder: string[] = [];
    let capturedRepoPath: string | undefined;
    let capturedProjectKey: string | undefined;
    let capturedBranch: string | undefined;
    let capturedReportPath: string | undefined;

    const summary = await runNightWatchPipeline({
      env: {},
      async runStage1(opts) {
        callOrder.push("stage1");
        capturedRepoPath = opts.repoPath;
        return makeStage1Result();
      },
      async runStage2(opts) {
        callOrder.push("stage2");
        capturedProjectKey = opts.projectKey;
        capturedBranch = opts.branch;
        return makeStage2Result({ evidenceFilePath: "/tmp/custom-runs/stage2-actual.json" });
      },
      async runStage3(opts) {
        callOrder.push("stage3");
        capturedReportPath = opts.reportPath;
        return makeStage3Result();
      }
    });

    assert.deepEqual(callOrder, ["stage1", "stage2", "stage3"]);
    assert.equal(capturedRepoPath, DEFAULT_PIPELINE_TARGET_REPO);
    assert.equal(capturedRepoPath, "/home/sharan/nightwatch-sample-app");
    assert.equal(capturedProjectKey, DEFAULT_PIPELINE_SONAR_PROJECT);
    assert.equal(capturedProjectKey, "sharan31on_nightwatch-sample-app");
    assert.equal(capturedBranch, DEFAULT_PIPELINE_SONAR_BRANCH);
    assert.equal(capturedBranch, "main");
    assert.equal(capturedReportPath, "/tmp/custom-runs/stage2-actual.json");

    assert.equal(summary.schemaVersion, "nightwatch.pipeline-summary/v1");
    assert.equal(summary.overallStatus, "completed");
    assert.equal(summary.failedStage, null);
    assert.equal(summary.error, null);
    assert.equal(summary.ollamaModel, "llama3.2:3b");
    assert.equal(summary.remediation.enabled, false);
    assert.equal(summary.remediation.tirionInvoked, false);

    assert.equal(summary.stages.stage1.runId, "stage1-run-001");
    assert.equal(summary.stages.stage1.status, "succeeded");
    assert.equal(summary.stages.stage1.overallStatus, "completed");
    assert.equal(summary.stages.stage1.evidenceFilePath, "/tmp/runs/stage1-run-001.json");
    assert.equal(summary.stages.stage1.startedAt, "2026-12-22T10:00:00.000Z");
    assert.equal(summary.stages.stage1.endedAt, "2026-12-22T10:00:02.000Z");

    assert.equal(summary.stages.stage2.runId, "stage2-run-002");
    assert.equal(summary.stages.stage2.status, "succeeded");
    assert.equal(summary.stages.stage2.overallStatus, "completed");
    assert.equal(summary.stages.stage2.evidenceFilePath, "/tmp/custom-runs/stage2-actual.json");
    assert.equal(summary.stages.stage2.startedAt, "2026-12-22T10:00:03.000Z");
    assert.equal(summary.stages.stage2.endedAt, "2026-12-22T10:00:06.000Z");

    assert.equal(summary.stages.stage3.runId, "stage3-run-003");
    assert.equal(summary.stages.stage3.status, "succeeded");
    assert.equal(summary.stages.stage3.overallStatus, "completed");
    assert.equal(summary.stages.stage3.evidenceFilePath, "/tmp/runs/stage3-run-003.json");
    assert.equal(summary.stages.stage3.startedAt, "2026-12-22T10:00:07.000Z");
    assert.equal(summary.stages.stage3.endedAt, "2026-12-22T10:00:19.000Z");

    assert.equal(summary.findingCounts.stage1FileCount, 12);
    assert.equal(summary.findingCounts.stage1NpmVulnerabilityTotal, 0);
    assert.equal(summary.findingCounts.stage2OpenIssues, 3);
    assert.equal(summary.findingCounts.stage2FailingQualityGateConditions, 1);
    assert.equal(summary.findingCounts.stage2AlertStatus, "ERROR");
    assert.equal(summary.findingCounts.stage3TotalOriginalFindings, 3);
    assert.equal(summary.findingCounts.stage3AssessedCount, 3);
    assert.equal(summary.findingCounts.stage3FailedCount, 0);
    assert.deepEqual(summary.findingCounts.stage3PriorityCounts, { critical: 1, medium: 2 });
  });

  it("fails closed when Stage 1 throws or returns an incomplete result", async () => {
    const cases: Array<() => Promise<Stage1AuditExecutionResult>> = [
      async () => {
        throw new Error("Stage 1 exploded");
      },
      async () => makeStage1Result({ recordStatus: "failed", runStatus: "failed" }),
      async () => makeStage1Result({ overallStatus: "completed_with_errors" }),
      async () => makeStage1Result({ evidenceFilePath: undefined })
    ];

    for (const runStage1 of cases) {
      let stage2Called = false;
      let stage3Called = false;

      const summary = await runNightWatchPipeline({
        env: {},
        runStage1,
        async runStage2() {
          stage2Called = true;
          return makeStage2Result();
        },
        async runStage3() {
          stage3Called = true;
          return makeStage3Result();
        }
      });

      assert.equal(summary.overallStatus, "failed");
      assert.equal(summary.failedStage, "stage1");
      assert.equal(stage2Called, false);
      assert.equal(stage3Called, false);
      assert.equal(summary.stages.stage2.status, "not_run");
      assert.equal(summary.stages.stage3.status, "not_run");
      assert.ok(summary.error);
    }
  });

  it("fails closed when Stage 2 is not connected, incomplete, truncated, or throws", async () => {
    const cases: Array<() => Promise<SonarQubeAuditExecutionResult>> = [
      async () => {
        throw new Error("Sonar network error");
      },
      async () =>
        makeStage2Result({
          overallStatus: "not_connected",
          issuesStatus: "not_connected",
          qualityGateStatus: "not_connected"
        }),
      async () =>
        makeStage2Result({
          overallStatus: "completed_with_errors",
          qualityGateStatus: "failed",
          stepErrors: ["qualityGate failed"]
        }),
      async () =>
        makeStage2Result({
          overallStatus: "completed",
          truncated: true
        }),
      async () =>
        makeStage2Result({
          evidenceFilePath: undefined
        })
    ];

    for (const runStage2 of cases) {
      let stage3Called = false;

      const summary = await runNightWatchPipeline({
        env: {},
        async runStage1() {
          return makeStage1Result();
        },
        runStage2,
        async runStage3() {
          stage3Called = true;
          return makeStage3Result();
        }
      });

      assert.equal(summary.overallStatus, "failed");
      assert.equal(summary.failedStage, "stage2");
      assert.equal(summary.stages.stage1.status, "succeeded");
      assert.equal(stage3Called, false);
      assert.equal(summary.stages.stage3.status, "not_run");
      assert.ok(summary.error);
    }
  });

  it("fails closed when Stage 3 throws, Ollama is unavailable, or report has errors", async () => {
    const cases: Array<() => Promise<RiskAnalysisExecutionResult>> = [
      async () => {
        throw new Error("Ollama crashed");
      },
      async () => makeStage3Result({ overallStatus: "ollama_unavailable" }),
      async () => makeStage3Result({ overallStatus: "completed_with_errors" }),
      async () => makeStage3Result({ recordStatus: "failed", runStatus: "failed" }),
      async () => makeStage3Result({ evidenceFilePath: undefined })
    ];

    for (const runStage3 of cases) {
      const summary = await runNightWatchPipeline({
        env: {},
        async runStage1() {
          return makeStage1Result();
        },
        async runStage2() {
          return makeStage2Result();
        },
        runStage3
      });

      assert.equal(summary.overallStatus, "failed");
      assert.equal(summary.failedStage, "stage3");
      assert.equal(summary.stages.stage1.runId, "stage1-run-001");
      assert.equal(summary.stages.stage2.runId, "stage2-run-002");
      assert.ok(summary.error);
    }
  });

  it("parses CLI defaults, overrides, rejects invalid flags, and defines native --env-file npm script", () => {
    const defaults = parsePipelineArgs([]);
    assert.equal(defaults.targetRepoPath, "/home/sharan/nightwatch-sample-app");
    assert.equal(defaults.sonarProjectKey, "sharan31on_nightwatch-sample-app");
    assert.equal(defaults.sonarBranch, "main");
    assert.equal(defaults.help, false);

    const overrides = parsePipelineArgs([
      "--target",
      "/tmp/other-repo",
      "--project",
      "other_project",
      "--branch",
      "develop",
      "--model",
      "llama3.2:1b"
    ]);
    assert.equal(overrides.targetRepoPath, "/tmp/other-repo");
    assert.equal(overrides.sonarProjectKey, "other_project");
    assert.equal(overrides.sonarBranch, "develop");
    assert.equal(overrides.model, "llama3.2:1b");

    assert.throws(() => parsePipelineArgs(["--unknown"]), /Unknown argument/);
    assert.throws(() => parsePipelineArgs(["--target"]), /Missing value for --target/);

    const pkg = JSON.parse(readFileSync(path.join(NIGHTWATCH_ROOT, "package.json"), "utf8")) as {
      scripts?: Record<string, string>;
    };
    assert.equal(pkg.scripts?.pipeline, "node --env-file=.env --import tsx scripts/run-pipeline.ts");
  });
});
