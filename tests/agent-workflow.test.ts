import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { validateRemediationProposalOutput } from "../omega/agent-types.js";
import {
  getAgentTaskStatePath,
  loadAgentTaskState,
  resumeNightWatchAgent,
  runNightWatchAgent
} from "../omega/agent-workflow.js";
import { OllamaClient } from "../omega/ollama-client.js";
import { acquirePipelineLock, PipelineManifestError } from "../omega/pipeline-manifest.js";
import { RemediationGuardError } from "../omega/remediation-guards.js";
import type { SandboxCheckResult, TelemetryCheckResult } from "../omega/remediation-types.js";
import { SonarQubeClient } from "../omega/sonarqube-client.js";
import type { SonarQubeFinding } from "../omega/sonarqube-types.js";
import { TirionClient } from "../omega/tirion-client.js";

const FAKE_SONAR_TOKEN = "opaqueagenttoken99887766554433";
const PROJECT_KEY = "sharan31on_nightwatch-sample-app";

function withTempDir(prefix: string, fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  return fn(dir).finally(() => {
    rmSync(dir, { recursive: true, force: true });
  });
}

function initTempGitRepo(repoDir: string): string {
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

  mkdirSync(path.join(repoDir, "src"), { recursive: true });
  git(["init", "-b", "main"]);
  writeFileSync(path.join(repoDir, "package.json"), JSON.stringify({ name: "sample", scripts: { test: "node -e 'process.exit(0)'" } }), "utf8");
  writeFileSync(path.join(repoDir, "index.js"), "console.log('sample');\n", "utf8");
  writeFileSync(path.join(repoDir, "src", "user-service.js"), "const algo = 'md5';\nmodule.exports = { algo };\n", "utf8");
  git(["add", "."]);
  git(["commit", "-m", "initial commit"]);
  return git(["rev-parse", "HEAD"]).toString("utf8").trim();
}

function makeMockTirionClient(options: {
  readonly sandbox?: SandboxCheckResult;
  readonly telemetry?: TelemetryCheckResult;
  readonly onRun?: (clonePath: string) => void;
}): TirionClient {
  const client = new TirionClient({
    config: { binaryPath: "/nonexistent/mock-tirion", model: "llama3.2:3b", timeoutSeconds: 60, maxModelRequests: 4 },
    env: {},
    sandboxChecker: async () =>
      options.sandbox ?? {
        available: true,
        backend: "mock",
        mode: "required",
        reason: "Mock verified bubblewrap sandbox.",
        checkedAt: new Date().toISOString()
      },
    telemetryChecker: async () =>
      options.telemetry ?? {
        disabled: true,
        telemetryEnabled: "off",
        traceUploadsEnabled: "off",
        telemetrySource: "env ($TIRION_DISABLE_TELEMETRY)",
        traceUploadsSource: "default",
        checkedAt: new Date().toISOString()
      }
  });

  client.runRemediationPrompt = async (params) => {
    const makeBlockedReceipt = (
      status: "sandbox_unavailable" | "telemetry_not_disabled",
      error: string
    ) => ({
      status,
      binaryPath: client.config.binaryPath,
      model: client.config.model,
      args: [],
      cwd: params.clonePath,
      sandboxMode: "required" as const,
      permissionMode: "fail-on-ask" as const,
      allowTools: [],
      denyTools: [],
      startedAt: new Date().toISOString(),
      endedAt: new Date().toISOString(),
      durationMs: 0,
      exitCode: null,
      timedOut: false,
      stdoutPreview: "",
      stderrPreview: "",
      errorCode: status,
      error
    });

    if (!params.sandboxCheck.available || params.sandboxCheck.mode !== "required") {
      return makeBlockedReceipt("sandbox_unavailable", params.sandboxCheck.reason);
    }
    if (!params.telemetryCheck.disabled) {
      return makeBlockedReceipt(
        "telemetry_not_disabled",
        params.telemetryCheck.reason ?? "Telemetry not disabled."
      );
    }

    options.onRun?.(params.clonePath);
    const now = new Date().toISOString();
    return {
      status: "succeeded",
      binaryPath: client.config.binaryPath,
      model: client.config.model,
      args: [],
      cwd: params.clonePath,
      sandboxMode: "required",
      permissionMode: "fail-on-ask",
      allowTools: ["read_slice", "apply_patch"],
      denyTools: ["Bash", "shell"],
      startedAt: now,
      endedAt: now,
      durationMs: 25,
      exitCode: 0,
      timedOut: false,
      stdoutPreview: "Mock Tirion updated src/user-service.js inside isolated clone.",
      stderrPreview: ""
    };
  };

  return client;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" }
  });
}

function makeMockSonarClient(token = FAKE_SONAR_TOKEN): SonarQubeClient {
  return new SonarQubeClient({
    token,
    projectKey: PROJECT_KEY,
    apiBaseUrl: "https://sonarcloud.io/api",
    maxRetries: 0,
    fetchImpl: async (input) => {
      const url = String(input);
      if (url.includes("/issues/search")) {
        return jsonResponse({
          paging: { pageIndex: 1, pageSize: 100, total: 1 },
          issues: [
            {
              key: "F_S4790",
              rule: "javascript:S4790",
              severity: "CRITICAL",
              type: "VULNERABILITY",
              component: `${PROJECT_KEY}:src/user-service.js`,
              project: PROJECT_KEY,
              line: 26,
              message: "Make sure this weak hash algorithm is not used in a sensitive context here.",
              issueStatus: "OPEN",
              impacts: [{ softwareQuality: "SECURITY", severity: "HIGH" }]
            }
          ]
        });
      }
      if (url.includes("/measures/component")) {
        return jsonResponse({
          component: {
            key: PROJECT_KEY,
            name: PROJECT_KEY,
            qualifier: "TRK",
            measures: [
              { metric: "alert_status", value: "ERROR" },
              {
                metric: "quality_gate_details",
                value: JSON.stringify({
                  level: "ERROR",
                  conditions: [
                    { metric: "new_security_rating", op: "GT", error: "1", actual: "4", level: "ERROR" }
                  ]
                })
              }
            ]
          }
        });
      }
      throw new Error(`Unexpected Sonar URL: ${url}`);
    }
  });
}

function makeMockOllamaClient(mode: "valid" | "unavailable" = "valid"): OllamaClient {
  return new OllamaClient({
    baseUrl: "http://127.0.0.1:11434",
    model: "llama3.2:3b",
    fetchImpl: async (_input, init) => {
      if (mode === "unavailable") {
        const err = new Error("fetch failed") as Error & { cause?: { code?: string } };
        err.cause = { code: "ECONNREFUSED" };
        throw err;
      }

      const body = JSON.parse(String(init?.body ?? "{}")) as {
        messages?: Array<{ role: string; content: string }>;
      };
      const sysPrompt = body.messages?.[0]?.content ?? "";

      if (sysPrompt.includes("Remediation Proposal Assistant")) {
        return jsonResponse({
          message: {
            content: JSON.stringify({
              title: "Review weak hash usage in user service",
              rootCause: "SonarQube rule javascript:S4790 flagged a weak hash algorithm for manual review.",
              proposedFixSummary: "Verify whether the hash protects sensitive data and replace with a modern KDF or SHA-256 as appropriate.",
              verificationSteps: ["Inspect src/user-service.js line 26", "Run unit tests after approved change"],
              risks: "Changing password hashing format requires handling existing stored hashes safely.",
              requiresHumanApproval: true,
              confidence: 0.7
            })
          },
          prompt_eval_count: 100,
          eval_count: 80
        });
      }

      if (sysPrompt.includes("project-level risk summary")) {
        return jsonResponse({
          message: {
            content: JSON.stringify({
              overallRiskLevel: "high",
              qualityGateAssessment: "Quality Gate FAILED with alertStatus ERROR due to new_security_rating being 4 (threshold 1).",
              summary: "There is 1 VULNERABILITY (1 HIGH-impact) reported in this snapshot, and the Quality Gate is ERROR.",
              topPriorityFindingKeys: ["F_S4790"],
              recommendedFocus: "Review F_S4790 to address the failed Quality Gate condition new_security_rating."
            })
          },
          prompt_eval_count: 120,
          eval_count: 70
        });
      }

      return jsonResponse({
        message: {
          content: JSON.stringify({
            priority: "high",
            reasoning: "Authoritative legacySeverity is CRITICAL and modern impact is SECURITY:HIGH. Because source-code context is unavailable, verify whether it is used in a sensitive context.",
            confidence: 0.75,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Manual review is needed to verify whether this weak hash is used in a sensitive context."
          })
        },
        prompt_eval_count: 100,
        eval_count: 60
      });
    }
  });
}

describe("NightWatch autonomous task-driven Omega agent", () => {
  it("runs inspection, SonarQube + Ollama risk, tests, and proposals, pauses for human approval, preserves Quality Gate, and completes on approve/reject without modifying code", async () => {
    await withTempDir("nw-agent-full-", async (baseDir) => {
      const repoDir = path.join(baseDir, "target");
      const runsDir = path.join(baseDir, "runs");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      mkdirSync(repoDir, { recursive: true });
      initTempGitRepo(repoDir);

      const statusBefore = execFileSync("git", ["status", "--porcelain"], { cwd: repoDir, encoding: "utf8" });
      let testsRan = false;

      const paused = await runNightWatchAgent({
        taskId: "task-full-01",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        allowHostTests: true,
        storePath,
        runsDir,
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN },
          async testRunner() {
            testsRan = true;
            return { status: "passed", passed: true, reason: "Mocked unit tests passed." };
          }
        }
      });

      assert.equal(testsRan, true);
      assert.equal(paused.taskState.status, "waiting_approval");
      assert.equal(paused.taskState.approvalRequired, true);
      assert.ok(paused.taskState.proposalDigestSha256);
      assert.ok(paused.taskState.completedSteps.includes("repo_inspect"));
      assert.ok(paused.taskState.completedSteps.includes("sonar_and_risk"));
      assert.ok(paused.taskState.completedSteps.includes("run_target_tests"));
      assert.ok(paused.taskState.completedSteps.includes("propose_remediations"));
      assert.ok(paused.taskState.logs.length >= 4);

      // Secret redaction check.
      const stateRaw = readFileSync(paused.statePath, "utf8");
      const evRaw = readFileSync(paused.evidenceFilePath, "utf8");
      assert.ok(!stateRaw.includes(FAKE_SONAR_TOKEN));
      assert.ok(!evRaw.includes(FAKE_SONAR_TOKEN));

      // Approve flow: preserves Quality Gate ERROR and never mutates code or merges.
      const approved = await resumeNightWatchAgent({
        taskId: "task-full-01",
        storePath,
        runsDir,
        approvalDecision: { decision: "approve", reviewer: "operator", reason: "Looks safe for Stage 4" },
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN }
        }
      });

      assert.equal(approved.taskState.status, "completed");
      assert.equal(approved.taskState.approvalDecision, "approve");
      assert.equal(approved.taskState.resumedFromRunId, paused.record.id);
      assert.ok(approved.report);
      assert.equal(approved.report.qualityGatePreservedVerbatim, true);
      assert.equal(approved.report.sonarAndRisk.qualityGateAlertStatus, "ERROR");
      assert.equal(approved.report.sideEffects.codeModified, false);
      assert.equal(approved.report.sideEffects.committed, false);
      assert.equal(approved.report.sideEffects.merged, false);
      assert.equal(approved.report.sideEffects.pushed, false);

      const statusAfter = execFileSync("git", ["status", "--porcelain"], { cwd: repoDir, encoding: "utf8" });
      assert.equal(statusAfter, statusBefore);

      // Reject flow also completes safely with codeModified: false.
      const pausedReject = await runNightWatchAgent({
        taskId: "task-reject-01",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        allowHostTests: false,
        storePath,
        runsDir,
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN }
        }
      });
      assert.equal(pausedReject.taskState.status, "waiting_approval");

      const rejected = await resumeNightWatchAgent({
        taskId: "task-reject-01",
        storePath,
        runsDir,
        approvalDecision: { decision: "reject", reviewer: "operator", reason: "Needs manual review" },
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN }
        }
      });
      assert.equal(rejected.taskState.status, "completed");
      assert.equal(rejected.taskState.approvalDecision, "reject");
      assert.equal(rejected.report?.tests.status, "skipped_opt_in_required");
      assert.equal(rejected.report?.sideEffects.codeModified, false);
      assert.equal(rejected.report?.sideEffects.merged, false);
    });
  });

  it("interrupts at a real Omega checkpoint and resumes without repeating completed steps", async () => {
    await withTempDir("nw-agent-resume-", async (baseDir) => {
      const repoDir = path.join(baseDir, "target");
      const runsDir = path.join(baseDir, "runs");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      mkdirSync(repoDir, { recursive: true });
      initTempGitRepo(repoDir);

      const firstFinished: string[] = [];
      const paused = await runNightWatchAgent({
        taskId: "task-ckpt-01",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        allowHostTests: false,
        storePath,
        runsDir,
        breakpoints: { after: ["sonar_and_risk"] },
        onEvent(event) {
          if (event.kind === "workflow.step.finished" && event.nodeId) {
            firstFinished.push(event.nodeId);
          }
        },
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN }
        }
      });

      assert.equal(paused.taskState.status, "interrupted");
      assert.ok(firstFinished.includes("repo_inspect"));
      assert.ok(firstFinished.includes("sonar_and_risk"));
      assert.ok(!firstFinished.includes("run_target_tests"));
      assert.ok(!firstFinished.includes("propose_remediations"));

      const resumedFinished: string[] = [];
      const resumed = await resumeNightWatchAgent({
        taskId: "task-ckpt-01",
        storePath,
        runsDir,
        onEvent(event) {
          if (event.kind === "workflow.step.finished" && event.nodeId) {
            resumedFinished.push(event.nodeId);
          }
        },
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN }
        }
      });

      assert.equal(resumed.taskState.status, "waiting_approval");
      assert.equal(resumed.taskState.resumedFromRunId, paused.record.id);
      // Completed steps MUST NOT be re-executed on restart.
      assert.ok(!resumedFinished.includes("repo_inspect"));
      assert.ok(!resumedFinished.includes("sonar_and_risk"));
      assert.ok(resumedFinished.includes("run_target_tests"));
      assert.ok(resumedFinished.includes("propose_remediations"));

      const loaded = loadAgentTaskState(runsDir, "task-ckpt-01").state;
      assert.equal(loaded.status, "waiting_approval");
      assert.ok(loaded.completedSteps.includes("repo_inspect"));
      assert.ok(loaded.completedSteps.includes("propose_remediations"));
    });
  });

  it("reports ollama_unavailable honestly without fabricating proposals and enforces exclusive task locking", async () => {
    await withTempDir("nw-agent-ollama-", async (baseDir) => {
      const repoDir = path.join(baseDir, "target");
      const runsDir = path.join(baseDir, "runs");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      mkdirSync(repoDir, { recursive: true });
      initTempGitRepo(repoDir);

      const paused = await runNightWatchAgent({
        taskId: "task-no-ollama",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        allowHostTests: false,
        storePath,
        runsDir,
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("unavailable"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN }
        }
      });

      assert.equal(paused.taskState.status, "waiting_approval");
      const completed = await resumeNightWatchAgent({
        taskId: "task-no-ollama",
        storePath,
        runsDir,
        approvalDecision: { decision: "reject", reviewer: "operator", reason: "Ollama offline" },
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("unavailable"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN }
        }
      });

      assert.equal(completed.report?.sonarAndRisk.status, "ollama_unavailable");
      assert.equal(completed.report?.proposals.status, "ollama_unavailable");
      assert.equal(completed.report?.proposals.proposals.length, 0);

      // Exclusive lock check.
      const statePath = getAgentTaskStatePath(runsDir, "task-locked");
      const lock = acquirePipelineLock(statePath, "task-locked");
      try {
        await assert.rejects(
          () =>
            runNightWatchAgent({
              taskId: "task-locked",
              targetRepoPath: repoDir,
              sonarProjectKey: PROJECT_KEY,
              storePath,
              runsDir,
              deps: { ollamaClient: makeMockOllamaClient("valid") }
            }),
          (err: unknown) => err instanceof PipelineManifestError && err.code === "pipeline_locked"
        );
      } finally {
        lock.release();
      }
      assert.equal(existsSync(lock.lockPath), false);
    });
  });

  it("rejects malformed, invented-field, confidence=1, and requiresHumanApproval=false proposals", () => {
    const finding: SonarQubeFinding = {
      key: "F_1",
      rule: "javascript:S4790",
      message: "Weak hash",
      component: "proj:src/a.js",
      filePath: "src/a.js",
      line: 10,
      textRange: null,
      type: "VULNERABILITY",
      legacySeverity: "CRITICAL",
      issueStatus: "OPEN",
      impacts: [{ softwareQuality: "SECURITY", severity: "HIGH" }],
      effort: null,
      tags: [],
      creationDate: null,
      updateDate: null
    };

    const validObj = {
      title: "Replace weak hash after review",
      rootCause: "Weak hashing algorithm flagged by SonarQube rule S4790.",
      proposedFixSummary: "Confirm sensitivity and migrate to a strong cryptographic algorithm.",
      verificationSteps: ["Review call sites", "Run test suite"],
      risks: "Existing stored hashes may need compatibility handling.",
      requiresHumanApproval: true,
      confidence: 0.7
    };

    assert.throws(() => validateRemediationProposalOutput("{bad", finding), /not valid JSON/);
    assert.throws(
      () => validateRemediationProposalOutput(JSON.stringify({ ...validObj, findingKey: "F_INVENTED" }), finding),
      /Unexpected field/
    );
    assert.throws(
      () => validateRemediationProposalOutput(JSON.stringify({ ...validObj, confidence: 1 }), finding),
      /\[0, 1\)/
    );
    assert.throws(
      () => validateRemediationProposalOutput(JSON.stringify({ ...validObj, requiresHumanApproval: false }), finding),
      /strictly true/
    );

    const valid = validateRemediationProposalOutput(JSON.stringify(validObj), finding);
    assert.equal(valid.findingKey, "F_1");
    assert.equal(valid.filePath, "src/a.js");
    assert.equal(valid.line, 10);
    assert.equal(valid.codeModified, false);
    assert.equal(valid.requiresHumanApproval, true);
  });

  it("integrates Stage 4 Tirion via isolated clone, persists redacted Stage 2 report, enforces SHA-bound approval, applies unstaged patch without commit/push, and never re-runs Tirion on resume", async () => {
    await withTempDir("nw-agent-tirion-ok-", async (baseDir) => {
      const repoDir = path.join(baseDir, "target");
      const runsDir = path.join(baseDir, "runs");
      const cloneRoot = path.join(baseDir, "clones");
      const patchesDir = path.join(baseDir, "patches");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      mkdirSync(repoDir, { recursive: true });
      const baseSha = initTempGitRepo(repoDir);

      let tirionCalls = 0;
      const tirionClient = makeMockTirionClient({
        onRun(clonePath) {
          tirionCalls += 1;
          assert.notEqual(path.resolve(clonePath), path.resolve(repoDir));
          writeFileSync(
            path.join(clonePath, "src", "user-service.js"),
            "const algo = 'sha256';\nmodule.exports = { algo };\n",
            "utf8"
          );
        }
      });

      const paused = await runNightWatchAgent({
        taskId: "task-tirion-apply",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        enableTirion: true,
        remediateFindingKeys: ["F_S4790"],
        cloneRoot,
        allowedPathPrefixes: ["src/"],
        storePath,
        runsDir,
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN },
          remediationDeps: {
            tirionClient,
            patchesDir,
            isolatedTestRunner: async ({ clonePath }) => ({
              passed: true,
              isolatedBackend: "mock-bwrap",
              command: {
                command: "npm",
                args: ["test"],
                cwd: clonePath,
                startedAt: new Date().toISOString(),
                endedAt: new Date().toISOString(),
                durationMs: 10,
                exitCode: 0,
                signal: null,
                timedOut: false
              }
            })
          }
        }
      });

      assert.equal(tirionCalls, 1);
      assert.equal(paused.taskState.status, "waiting_approval");
      assert.equal(paused.taskState.stage4ApprovalRequired, true);
      assert.equal(paused.taskState.stage4Status, "waiting_approval");
      assert.equal(paused.taskState.stage4BaseSha, baseSha);
      assert.match(paused.taskState.stage4PatchSha256 ?? "", /^[a-f0-9]{64}$/);
      assert.ok(paused.taskState.stage4RunId);
      assert.ok(paused.taskState.completedSteps.includes("tirion_remediation"));

      // Redacted Stage 2 file written automatically inside <runsDir>/agent/.
      const autoStage2Path = path.join(runsDir, "agent", "task-tirion-apply.stage2.json");
      assert.equal(existsSync(autoStage2Path), true);
      assert.ok(!readFileSync(autoStage2Path, "utf8").includes(FAKE_SONAR_TOKEN));

      // Original repo MUST remain untouched while paused for human approval.
      assert.equal(
        readFileSync(path.join(repoDir, "src", "user-service.js"), "utf8"),
        "const algo = 'md5';\nmodule.exports = { algo };\n"
      );

      // Approving without SHA binding MUST fail closed.
      await assert.rejects(
        () =>
          resumeNightWatchAgent({
            taskId: "task-tirion-apply",
            storePath,
            runsDir,
            approvalDecision: { decision: "approve", reviewer: "operator" },
            deps: {
              ollamaClient: makeMockOllamaClient("valid"),
              remediationDeps: { tirionClient, patchesDir }
            }
          }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "approval_binding_mismatch"
      );

      // Approving with wrong patchSha256 MUST fail closed.
      await assert.rejects(
        () =>
          resumeNightWatchAgent({
            taskId: "task-tirion-apply",
            storePath,
            runsDir,
            approvalDecision: {
              decision: "approve",
              approvedBaseSha: baseSha,
              approvedPatchSha256: "0".repeat(64),
              reviewer: "operator"
            },
            deps: {
              ollamaClient: makeMockOllamaClient("valid"),
              remediationDeps: { tirionClient, patchesDir }
            }
          }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "approval_binding_mismatch"
      );

      // Re-approving with exact baseSha + patchSha256 applies patch via Stage 4 without re-running Tirion.
      const resumed = await resumeNightWatchAgent({
        taskId: "task-tirion-apply",
        storePath,
        runsDir,
        approvalDecision: {
          decision: "approve",
          approvedBaseSha: baseSha,
          approvedPatchSha256: paused.taskState.stage4PatchSha256!,
          reviewer: "operator",
          reason: "Verified diff and isolated tests"
        },
        deps: {
          ollamaClient: makeMockOllamaClient("valid"),
          remediationDeps: { tirionClient, patchesDir }
        }
      });

      assert.equal(tirionCalls, 1, "Tirion must not re-run when resuming from human_approval");
      assert.equal(resumed.taskState.status, "completed");
      assert.equal(resumed.report?.tirionRemediation.status, "applied_pending_commit");
      assert.equal(resumed.report?.tirionRemediation.applied, true);
      assert.equal(resumed.report?.tirionRemediation.usesGitWorktree, false);
      assert.equal(resumed.report?.tirionRemediation.isolationMode, "independent_git_clone");
      assert.equal(resumed.report?.sideEffects.codeModified, true);
      assert.equal(resumed.report?.sideEffects.committed, false);
      assert.equal(resumed.report?.sideEffects.merged, false);
      assert.equal(resumed.report?.sideEffects.pushed, false);

      // Target file updated unstaged; HEAD commit unchanged (no auto-commit/merge/push).
      assert.equal(
        readFileSync(path.join(repoDir, "src", "user-service.js"), "utf8"),
        "const algo = 'sha256';\nmodule.exports = { algo };\n"
      );
      assert.equal(execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoDir, encoding: "utf8" }).trim(), baseSha);
      assert.match(execFileSync("git", ["status", "--porcelain"], { cwd: repoDir, encoding: "utf8" }), /src\/user-service\.js/);
    });
  });

  it("cleanly rejects Stage 4 patch on human reject and fails closed on sandbox_unavailable, telemetry_not_disabled, missing findings, and moved HEAD", async () => {
    await withTempDir("nw-agent-tirion-guards-", async (baseDir) => {
      const repoDir = path.join(baseDir, "target");
      const runsDir = path.join(baseDir, "runs");
      const cloneRoot = path.join(baseDir, "clones");
      const patchesDir = path.join(baseDir, "patches");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      mkdirSync(repoDir, { recursive: true });
      const baseSha = initTempGitRepo(repoDir);

      // 1. Missing explicit finding keys fails closed immediately.
      await assert.rejects(
        () =>
          runNightWatchAgent({
            taskId: "task-no-findings",
            targetRepoPath: repoDir,
            sonarProjectKey: PROJECT_KEY,
            enableTirion: true,
            remediateFindingKeys: [],
            storePath,
            runsDir,
            deps: { sonarClient: makeMockSonarClient(), ollamaClient: makeMockOllamaClient("valid") }
          }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "invalid_finding_selection"
      );

      // 2. Human rejection closes Stage 4 without touching target repo.
      const tirionOk = makeMockTirionClient({
        onRun(clonePath) {
          writeFileSync(
            path.join(clonePath, "src", "user-service.js"),
            "const algo = 'sha256';\nmodule.exports = { algo };\n",
            "utf8"
          );
        }
      });
      const testRunnerOk = async ({ clonePath }: { clonePath: string }) => ({
        passed: true,
        isolatedBackend: "mock-bwrap",
        command: {
          command: "npm",
          args: ["test"],
          cwd: clonePath,
          startedAt: new Date().toISOString(),
          endedAt: new Date().toISOString(),
          durationMs: 5,
          exitCode: 0,
          signal: null,
          timedOut: false
        }
      });

      const pausedRej = await runNightWatchAgent({
        taskId: "task-tirion-reject",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        enableTirion: true,
        remediateFindingKeys: ["F_S4790"],
        cloneRoot,
        allowedPathPrefixes: ["src/"],
        storePath,
        runsDir,
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN },
          remediationDeps: { tirionClient: tirionOk, patchesDir, isolatedTestRunner: testRunnerOk }
        }
      });
      assert.equal(pausedRej.taskState.stage4ApprovalRequired, true);

      const rejected = await resumeNightWatchAgent({
        taskId: "task-tirion-reject",
        storePath,
        runsDir,
        approvalDecision: { decision: "reject", reviewer: "operator", reason: "Hold patch" },
        deps: {
          ollamaClient: makeMockOllamaClient("valid"),
          remediationDeps: { tirionClient: tirionOk, patchesDir, isolatedTestRunner: testRunnerOk }
        }
      });
      assert.equal(rejected.taskState.status, "completed");
      assert.equal(rejected.report?.tirionRemediation.status, "rejected_by_human");
      assert.equal(rejected.report?.sideEffects.codeModified, false);
      assert.equal(
        readFileSync(path.join(repoDir, "src", "user-service.js"), "utf8"),
        "const algo = 'md5';\nmodule.exports = { algo };\n"
      );

      // 3. sandbox_unavailable fails closed without invoking Tirion or permitting apply.
      let blockedCalls = 0;
      const tirionNoSandbox = makeMockTirionClient({
        sandbox: {
          available: false,
          backend: "linux-direct-syscalls",
          mode: "required",
          reason: "bubblewrap missing",
          checkedAt: new Date().toISOString(),
          errorCode: "sandbox_unavailable"
        },
        onRun() {
          blockedCalls += 1;
        }
      });

      const pausedNoSandbox = await runNightWatchAgent({
        taskId: "task-no-sandbox",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        enableTirion: true,
        remediateFindingKeys: ["F_S4790"],
        cloneRoot,
        allowedPathPrefixes: ["src/"],
        storePath,
        runsDir,
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN },
          remediationDeps: { tirionClient: tirionNoSandbox, patchesDir }
        }
      });
      assert.equal(blockedCalls, 0);
      assert.equal(pausedNoSandbox.taskState.stage4Status, "sandbox_unavailable");
      assert.equal(pausedNoSandbox.taskState.stage4ApprovalRequired, false);

      const approvedNoSandbox = await resumeNightWatchAgent({
        taskId: "task-no-sandbox",
        storePath,
        runsDir,
        approvalDecision: { decision: "approve", reviewer: "operator" },
        deps: {
          ollamaClient: makeMockOllamaClient("valid"),
          remediationDeps: { tirionClient: tirionNoSandbox, patchesDir }
        }
      });
      assert.equal(approvedNoSandbox.report?.tirionRemediation.status, "sandbox_unavailable");
      assert.equal(approvedNoSandbox.report?.tirionRemediation.applied, false);
      assert.equal(approvedNoSandbox.report?.sideEffects.codeModified, false);

      // 4. telemetry_not_disabled fails closed without invoking Tirion.
      const tirionTelemetryOn = makeMockTirionClient({
        telemetry: {
          disabled: false,
          telemetryEnabled: "on",
          traceUploadsEnabled: "off",
          checkedAt: new Date().toISOString(),
          errorCode: "telemetry_not_disabled",
          reason: "telemetry.enabled=on"
        },
        onRun() {
          blockedCalls += 1;
        }
      });
      const pausedTel = await runNightWatchAgent({
        taskId: "task-tel-on",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        enableTirion: true,
        remediateFindingKeys: ["F_S4790"],
        cloneRoot,
        allowedPathPrefixes: ["src/"],
        storePath,
        runsDir,
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN },
          remediationDeps: { tirionClient: tirionTelemetryOn, patchesDir }
        }
      });
      assert.equal(blockedCalls, 0);
      assert.equal(pausedTel.taskState.stage4Status, "telemetry_not_disabled");
      assert.equal(pausedTel.taskState.stage4ApprovalRequired, false);

      // 5. Moved target HEAD before approval produces apply_failed and task status="failed".
      const pausedMoved = await runNightWatchAgent({
        taskId: "task-head-moved",
        targetRepoPath: repoDir,
        sonarProjectKey: PROJECT_KEY,
        enableTirion: true,
        remediateFindingKeys: ["F_S4790"],
        cloneRoot,
        allowedPathPrefixes: ["src/"],
        storePath,
        runsDir,
        deps: {
          sonarClient: makeMockSonarClient(),
          ollamaClient: makeMockOllamaClient("valid"),
          env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN },
          remediationDeps: { tirionClient: tirionOk, patchesDir, isolatedTestRunner: testRunnerOk }
        }
      });
      assert.equal(pausedMoved.taskState.stage4BaseSha, baseSha);

      writeFileSync(path.join(repoDir, "README.md"), "moved head\n", "utf8");
      execFileSync("git", ["add", "README.md"], { cwd: repoDir, stdio: "pipe" });
      execFileSync("git", ["commit", "-m", "advance head"], {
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

      const failedMoved = await resumeNightWatchAgent({
        taskId: "task-head-moved",
        storePath,
        runsDir,
        approvalDecision: {
          decision: "approve",
          approvedBaseSha: baseSha,
          approvedPatchSha256: pausedMoved.taskState.stage4PatchSha256!,
          reviewer: "operator"
        },
        deps: {
          ollamaClient: makeMockOllamaClient("valid"),
          remediationDeps: { tirionClient: tirionOk, patchesDir, isolatedTestRunner: testRunnerOk }
        }
      });
      assert.equal(failedMoved.taskState.status, "failed");
      assert.equal(failedMoved.report?.tirionRemediation.status, "apply_failed");
      assert.equal(failedMoved.report?.tirionRemediation.errorCode, "target_head_moved");
      assert.equal(failedMoved.report?.sideEffects.codeModified, false);

      // 6. CLI rejects sandbox bypass flags.
      const bypassExit = (() => {
        try {
          execFileSync(process.execPath, ["--import", "tsx", "scripts/run-agent.ts", "--skip-sandbox"], {
            cwd: path.resolve(process.cwd()),
            stdio: "pipe",
            encoding: "utf8"
          });
          return { code: 0, stderr: "" };
        } catch (err) {
          const e = err as { status?: number; stderr?: string };
          return { code: e.status ?? 1, stderr: e.stderr ?? "" };
        }
      })();
      assert.notEqual(bypassExit.code, 0);
      assert.match(bypassExit.stderr, /forbidden/i);
    });
  });

  it("persists finalized omegaRunId and finish log if evidence writing fails after saveRun", async (t) => {
    if (process.getuid?.() === 0) {
      t.skip("chmod 0o500 does not block writes for root");
      return;
    }

    await withTempDir("nw-agent-ev-fail-", async (baseDir) => {
      const repoDir = path.join(baseDir, "target");
      const runsDir = path.join(baseDir, "runs");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      mkdirSync(repoDir, { recursive: true });
      mkdirSync(path.join(runsDir, "agent"), { recursive: true });
      initTempGitRepo(repoDir);

      let lockedRunsDir = false;
      try {
        await assert.rejects(
          () =>
            runNightWatchAgent({
              taskId: "task-ev-fail",
              targetRepoPath: repoDir,
              sonarProjectKey: PROJECT_KEY,
              allowHostTests: false,
              storePath,
              runsDir,
              onEvent(event) {
                if (event.kind === "workflow.step.waiting" && !lockedRunsDir) {
                  lockedRunsDir = true;
                  chmodSync(runsDir, 0o500);
                }
              },
              deps: {
                sonarClient: makeMockSonarClient(),
                ollamaClient: makeMockOllamaClient("valid"),
                env: { SONARQUBE_TOKEN: FAKE_SONAR_TOKEN }
              }
            }),
          /EACCES|permission denied/i
        );
      } finally {
        if (lockedRunsDir) {
          chmodSync(runsDir, 0o700);
        }
      }

      const saved = loadAgentTaskState(runsDir, "task-ev-fail").state;
      assert.equal(saved.status, "failed");
      assert.ok(saved.omegaRunId, "omegaRunId must be preserved when evidence write fails");
      assert.ok(saved.checkpointIds.length > 0, "checkpointIds must be preserved when evidence write fails");
      assert.ok(
        saved.logs.some((entry) => entry.message.includes("finished with task status=waiting_approval.")),
        "prepared finish log entry must be preserved when evidence write fails"
      );
      assert.match(saved.error ?? "", /EACCES|permission denied/i);
    });
  });
});
