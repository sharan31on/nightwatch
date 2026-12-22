import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  captureCloneDiff,
  checkPatchStorageIgnored,
  createIsolatedClone,
  removeIsolatedClone,
  snapshotOriginalRepo
} from "../omega/clone-manager.js";
import {
  assertApprovalBindingMatches,
  assertSafeClonePathForCleanup,
  computeSha256,
  RemediationGuardError,
  validateCloneRootPath,
  validateDiffScope,
  validateExplicitFindingSelection
} from "../omega/remediation-guards.js";
import type {
  SandboxCheckResult,
  TelemetryCheckResult
} from "../omega/remediation-types.js";
import {
  resumeRemediation,
  runRemediationPreparation
} from "../omega/remediation-workflow.js";
import { NIGHTWATCH_ROOT } from "../omega/security.js";
import type { SonarQubeAuditReport } from "../omega/sonarqube-types.js";
import {
  buildTirionArgs,
  buildTirionEnv,
  TIRION_ALLOW_TOOLS,
  TIRION_DENY_TOOLS,
  TirionClient
} from "../omega/tirion-client.js";

function withTempDir(prefix: string, fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  return fn(dir).finally(() => {
    rmSync(dir, { recursive: true, force: true });
  });
}

function initTempTargetRepo(repoDir: string): string {
  mkdirSync(path.join(repoDir, "src"), { recursive: true });
  mkdirSync(path.join(repoDir, "tests"), { recursive: true });
  writeFileSync(path.join(repoDir, "src", "validation.js"), "module.exports = { ok: true };\n", "utf8");
  writeFileSync(path.join(repoDir, "tests", "validation.test.js"), "// test placeholder\n", "utf8");
  writeFileSync(path.join(repoDir, "README.md"), "# temp target\n", "utf8");

  execFileSync("git", ["init", "-b", "main"], { cwd: repoDir, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: repoDir, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "NightWatch Test"], { cwd: repoDir, stdio: "ignore" });
  execFileSync("git", ["add", "."], { cwd: repoDir, stdio: "ignore" });
  execFileSync("git", ["commit", "-m", "Initial temp commit"], { cwd: repoDir, stdio: "ignore" });
  return execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoDir, encoding: "utf8" }).trim();
}

function makeStage2Report(): SonarQubeAuditReport {
  return {
    schemaVersion: "nightwatch.stage2-sonarqube/v1",
    generatedAt: "2026-12-22T03:38:52.189Z",
    source: "sonarcloud-api-v1",
    projectKey: "temp_sample-app",
    apiBaseUrl: "https://sonarcloud.io/api",
    readOnly: true,
    issuesModified: false,
    remediation: { enabled: false, reason: "Read-only Stage 2." },
    overallStatus: "completed",
    issues: {
      status: "succeeded",
      projectKey: "temp_sample-app",
      apiBaseUrl: "https://sonarcloud.io/api",
      startedAt: "2026-12-22T03:38:50.608Z",
      endedAt: "2026-12-22T03:38:51.613Z",
      durationMs: 1005,
      issueStatuses: ["OPEN", "CONFIRMED"],
      totalReported: 2,
      fetchedCount: 2,
      pagesFetched: 1,
      truncated: false,
      findings: [
        {
          key: "FINDING_ONE_KEY",
          rule: "javascript:S8786",
          message: "Simplify this regular expression.",
          component: "temp_sample-app:src/validation.js",
          filePath: "src/validation.js",
          line: 1,
          textRange: { startLine: 1, endLine: 1, startOffset: 0, endOffset: 10 },
          type: "CODE_SMELL",
          legacySeverity: "MAJOR",
          issueStatus: "OPEN",
          impacts: [{ softwareQuality: "RELIABILITY", severity: "MEDIUM" }],
          effort: "20min",
          tags: ["regex"],
          creationDate: "2026-12-21T16:56:56+0000",
          updateDate: "2026-12-21T17:52:01+0000"
        },
        {
          key: "FINDING_TWO_KEY",
          rule: "javascript:S2245",
          message: "Make sure that using this pseudorandom number generator is safe here.",
          component: "temp_sample-app:src/validation.js",
          filePath: "src/validation.js",
          line: 1,
          textRange: { startLine: 1, endLine: 1, startOffset: 0, endOffset: 10 },
          type: "VULNERABILITY",
          legacySeverity: "MAJOR",
          issueStatus: "OPEN",
          impacts: [{ softwareQuality: "SECURITY", severity: "MEDIUM" }],
          effort: "10min",
          tags: ["cryptography"],
          creationDate: "2026-12-21T16:56:56+0000",
          updateDate: "2026-12-21T17:52:01+0000"
        }
      ],
      receipts: []
    },
    qualityGate: {
      status: "succeeded",
      projectKey: "temp_sample-app",
      apiBaseUrl: "https://sonarcloud.io/api",
      componentName: "temp-sample-app",
      startedAt: "2026-12-22T03:38:51.661Z",
      endedAt: "2026-12-22T03:38:52.136Z",
      durationMs: 475,
      alertStatus: "ERROR",
      qualityGateDetails: {
        level: "ERROR",
        ignoredConditions: false,
        conditions: [
          {
            metric: "new_security_rating",
            op: "GT",
            period: 1,
            error: "1",
            actual: "4",
            level: "ERROR"
          }
        ]
      }
    },
    summary: {
      openIssueCount: 2,
      totalReported: 2,
      truncated: false,
      alertStatus: "ERROR",
      failingConditionCount: 1,
      impactCounts: {},
      legacySeverityCounts: {},
      stepErrors: []
    }
  };
}

function makeMockSandboxOk(): SandboxCheckResult {
  return {
    available: true,
    backend: "mock",
    mode: "required",
    reason: "Mock verified OS-level sandbox for unit tests.",
    checkedAt: new Date().toISOString()
  };
}

function makeMockSandboxUnavailable(): SandboxCheckResult {
  return {
    available: false,
    backend: "linux-direct-syscalls",
    mode: "required",
    reason: "bubblewrap absent and Linux user namespaces hold no capabilities.",
    checkedAt: new Date().toISOString(),
    errorCode: "sandbox_unavailable"
  };
}

function makeMockTelemetryOff(): TelemetryCheckResult {
  return {
    disabled: true,
    telemetryEnabled: "off",
    traceUploadsEnabled: "off",
    telemetrySource: "env ($TIRION_DISABLE_TELEMETRY)",
    traceUploadsSource: "default",
    checkedAt: new Date().toISOString()
  };
}

function writeMockTirionScript(scriptPath: string, bodyJs: string): string {
  writeFileSync(scriptPath, `#!/usr/bin/env node\n${bodyJs}\n`, "utf8");
  chmodSync(scriptPath, 0o755);
  return scriptPath;
}

describe("Stage 4 guards, sandbox fail-closed, telemetry, and secret isolation", () => {
  it("enforces explicit Stage 2 finding selection and blocks invalid clone roots", async () => {
    const findings = makeStage2Report().issues.findings;
    assert.equal(validateExplicitFindingSelection(findings, ["FINDING_ONE_KEY"]).length, 1);

    assert.throws(
      () => validateExplicitFindingSelection(findings, []),
      (err: unknown) => err instanceof RemediationGuardError && err.code === "invalid_finding_selection"
    );
    assert.throws(
      () => validateExplicitFindingSelection(findings, ["FINDING_ONE_KEY", "FINDING_ONE_KEY"]),
      (err: unknown) => err instanceof RemediationGuardError && err.code === "invalid_finding_selection"
    );
    assert.throws(
      () => validateExplicitFindingSelection(findings, ["UNKNOWN_KEY"]),
      (err: unknown) => err instanceof RemediationGuardError && err.code === "invalid_finding_selection"
    );

    await withTempDir("nw-s4-root-", async (baseDir) => {
      const targetDir = path.join(baseDir, "target");
      mkdirSync(targetDir, { recursive: true });
      await assert.rejects(
        () => validateCloneRootPath(path.join(NIGHTWATCH_ROOT, "tmp-clones"), targetDir),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "clone_root_invalid"
      );
      await assert.rejects(
        () => validateCloneRootPath(path.join(targetDir, "nested-clones"), targetDir),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "clone_root_invalid"
      );
    });
  });

  it("builds strict Tirion args/env, denies shell/network/MCP/agent/memory tools, and strips secrets", async () => {
    const args = buildTirionArgs({
      clonePath: "/tmp/nw-clone-test-1234",
      model: "llama3.2:3b",
      timeoutSeconds: 120,
      maxModelRequests: 6,
      prompt: "Fix finding."
    });

    assert.ok(args.includes("--shell-sandbox") && args[args.indexOf("--shell-sandbox") + 1] === "required");
    assert.ok(args.includes("--prompt-permission-mode") && args[args.indexOf("--prompt-permission-mode") + 1] === "fail-on-ask");
    assert.ok(!args.includes("best-effort"));
    assert.ok(!args.includes("allow-and-record"));
    assert.ok(!args.includes("--allow-network"));
    assert.ok(TIRION_ALLOW_TOOLS.includes("apply_patch"));
    assert.ok(!TIRION_ALLOW_TOOLS.includes("shell"));
    assert.ok(TIRION_DENY_TOOLS.includes("Bash"));
    assert.ok(TIRION_DENY_TOOLS.includes("NetCommand"));
    assert.ok(TIRION_DENY_TOOLS.includes("shell"));
    assert.ok(TIRION_DENY_TOOLS.includes("WebFetch"));
    assert.ok(TIRION_DENY_TOOLS.includes("MCP"));
    assert.ok(TIRION_DENY_TOOLS.includes("Browser"));
    assert.ok(TIRION_DENY_TOOLS.includes("Publish"));
    assert.ok(TIRION_DENY_TOOLS.includes("Agent"));
    assert.ok(TIRION_DENY_TOOLS.includes("Memory"));

    const childEnv = buildTirionEnv({
      PATH: "/usr/bin:/bin",
      HOME: "/home/test",
      SONARQUBE_TOKEN: "squ_super_secret_token",
      OMEGA_MODEL_API_KEY: "sk-super-secret-key",
      GITHUB_TOKEN: "ghp_secret"
    });
    assert.equal(childEnv.TIRION_DISABLE_TELEMETRY, "1");
    assert.equal(childEnv.TIRION_DISABLE_TRACE_UPLOADS, "1");
    assert.equal(childEnv.GIT_TERMINAL_PROMPT, "0");
    assert.equal(childEnv.SONARQUBE_TOKEN, undefined);
    assert.equal(childEnv.OMEGA_MODEL_API_KEY, undefined);
    assert.equal(childEnv.GITHUB_TOKEN, undefined);

    // Fail-closed: TirionClient refuses execution when sandbox unavailable OR telemetry not disabled.
    await withTempDir("nw-s4-gate-", async (baseDir) => {
      const mockBin = writeMockTirionScript(
        path.join(baseDir, "mock-tirion.mjs"),
        `
        if (process.env.SONARQUBE_TOKEN || process.env.OMEGA_MODEL_API_KEY) {
          console.error("SECRET_LEAKED");
          process.exit(99);
        }
        console.log(JSON.stringify({ status: "ok", final_message: "Done" }));
        `
      );

      const unavailClient = new TirionClient({
        config: { binaryPath: mockBin },
        sandboxChecker: async () => makeMockSandboxUnavailable(),
        telemetryChecker: async () => makeMockTelemetryOff()
      });
      const unavailRes = await unavailClient.runRemediationPrompt({
        clonePath: baseDir,
        prompt: "Fix finding.",
        sandboxCheck: makeMockSandboxUnavailable(),
        telemetryCheck: makeMockTelemetryOff()
      });
      assert.equal(unavailRes.status, "sandbox_unavailable");
      assert.equal(unavailRes.errorCode, "sandbox_unavailable");

      const telemetryOn: TelemetryCheckResult = {
        disabled: false,
        telemetryEnabled: "on",
        traceUploadsEnabled: "off",
        checkedAt: new Date().toISOString(),
        errorCode: "telemetry_not_disabled",
        reason: "telemetry.enabled=on"
      };
      const telRes = await unavailClient.runRemediationPrompt({
        clonePath: baseDir,
        prompt: "Fix finding.",
        sandboxCheck: makeMockSandboxOk(),
        telemetryCheck: telemetryOn
      });
      assert.equal(telRes.status, "telemetry_not_disabled");
      assert.equal(telRes.errorCode, "telemetry_not_disabled");

      // Exit code 75 (unavailable) & 143 (timeout) handling + secret isolation verification.
      const envOkClient = new TirionClient({
        config: { binaryPath: mockBin },
        env: {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          SONARQUBE_TOKEN: "squ_must_not_leak",
          OMEGA_MODEL_API_KEY: "sk-must-not-leak"
        },
        sandboxChecker: async () => makeMockSandboxOk(),
        telemetryChecker: async () => makeMockTelemetryOff()
      });
      const okRes = await envOkClient.runRemediationPrompt({
        clonePath: baseDir,
        prompt: "Fix finding.",
        sandboxCheck: makeMockSandboxOk(),
        telemetryCheck: makeMockTelemetryOff()
      });
      assert.equal(okRes.status, "succeeded");
      assert.equal(okRes.exitCode, 0);

      const timeoutBin = writeMockTirionScript(
        path.join(baseDir, "mock-tirion-timeout.mjs"),
        `process.exit(143);`
      );
      const timeoutRes = await new TirionClient({
        config: { binaryPath: timeoutBin },
        sandboxChecker: async () => makeMockSandboxOk(),
        telemetryChecker: async () => makeMockTelemetryOff()
      }).runRemediationPrompt({
        clonePath: baseDir,
        prompt: "Fix finding.",
        sandboxCheck: makeMockSandboxOk(),
        telemetryCheck: makeMockTelemetryOff()
      });
      assert.equal(timeoutRes.status, "timeout");
      assert.equal(timeoutRes.errorCode, "tirion_timeout");
      assert.equal(timeoutRes.timedOut, true);
    });
  });

  it("verifies patch storage is gitignored and safe clone cleanup blocks path escapes", async () => {
    const ignoreCheck = await checkPatchStorageIgnored("state/patches/test-stage4.patch", NIGHTWATCH_ROOT);
    assert.equal(ignoreCheck.ignored, true);

    await withTempDir("nw-s4-cleanup-", async (baseDir) => {
      const cloneRoot = path.join(baseDir, "clones");
      mkdirSync(cloneRoot, { recursive: true });
      const validClone = path.join(cloneRoot, "nw-clone-test-abcd1234");
      mkdirSync(validClone);
      const outsideDir = path.join(baseDir, "outside");
      mkdirSync(outsideDir);
      const badNameDir = path.join(cloneRoot, "not-a-clone");
      mkdirSync(badNameDir);
      const symlinkDir = path.join(cloneRoot, "nw-clone-sym-12345678");
      symlinkSync(outsideDir, symlinkDir);

      await assert.rejects(
        () => assertSafeClonePathForCleanup(cloneRoot, cloneRoot),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "cleanup_path_escape_blocked"
      );
      await assert.rejects(
        () => assertSafeClonePathForCleanup(cloneRoot, outsideDir),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "cleanup_path_escape_blocked"
      );
      await assert.rejects(
        () => assertSafeClonePathForCleanup(cloneRoot, badNameDir),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "cleanup_path_escape_blocked"
      );
      await assert.rejects(
        () => assertSafeClonePathForCleanup(cloneRoot, symlinkDir),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "cleanup_path_escape_blocked"
      );

      await removeIsolatedClone(cloneRoot, validClone);
      assert.throws(() => readFileSync(validClone));
    });
  });
});

describe("Stage 4 independent clone, stronger integrity snapshot, and diff validation", () => {
  it("clones independently without touching original .git, detects same-size/same-mtime edits, and validates diff scope", async () => {
    await withTempDir("nw-s4-clone-", async (baseDir) => {
      const targetDir = path.join(baseDir, "target");
      const cloneRoot = path.join(baseDir, "clones");
      const baseSha = initTempTargetRepo(targetDir);

      const snapBefore = await snapshotOriginalRepo(targetDir);
      assert.equal(snapBefore.hasWorktreesDir, false);

      const created = await createIsolatedClone({ targetRepoPath: targetDir, cloneRoot, baseSha });
      assert.equal(created.cloneHeadSha, baseSha);
      assert.equal(created.remoteCount, 0);

      // Modify clone (including a new allowed file) and capture reproducible patch.
      writeFileSync(path.join(created.clonePath, "src", "validation.js"), "module.exports = { ok: false };\n", "utf8");
      writeFileSync(path.join(created.clonePath, "tests", "extra.test.js"), "// new test\n", "utf8");
      const diff1 = await captureCloneDiff({ clonePath: created.clonePath, baseSha });
      const diff2 = await captureCloneDiff({ clonePath: created.clonePath, baseSha });
      assert.equal(diff1.patchSha256, diff2.patchSha256);
      assert.deepEqual(diff1.changedFiles, ["src/validation.js", "tests/extra.test.js"]);

      // Original repo snapshot must be identical (including .git content hashes and no worktrees dir).
      const snapAfterClone = await snapshotOriginalRepo(targetDir);
      assert.equal(snapAfterClone.combinedHash, snapBefore.combinedHash);
      assert.equal(snapAfterClone.hasWorktreesDir, false);

      // Content-based snapshot detects same-size, same-mtime edit inside target repo.
      const trackedFile = path.join(targetDir, "src", "validation.js");
      const origContent = readFileSync(trackedFile, "utf8");
      const origStatTime = new Date("2025-01-01T00:00:00Z");
      utimesSync(trackedFile, origStatTime, origStatTime);
      const baselineSameTime = await snapshotOriginalRepo(targetDir);
      // Same length: "true " -> "false" has diff length, so flip "ok" -> "no"!
      writeFileSync(trackedFile, origContent.replace("ok", "no"), "utf8");
      utimesSync(trackedFile, origStatTime, origStatTime);
      const afterSameTime = await snapshotOriginalRepo(targetDir);
      assert.notEqual(afterSameTime.trackedFilesHash, baselineSameTime.trackedFilesHash);
      assert.notEqual(afterSameTime.combinedHash, baselineSameTime.combinedHash);

      // Diff scope validation rejects empty, sensitive, out-of-scope, symlink, and binary changes.
      assert.throws(
        () => validateDiffScope({ statusLines: [], diffRawLines: [], diffNumstatLines: [] }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "empty_diff"
      );
      assert.throws(
        () => validateDiffScope({ statusLines: [" M src/.env"], diffRawLines: [], diffNumstatLines: [] }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "sensitive_file_modified"
      );
      assert.throws(
        () => validateDiffScope({ statusLines: [" M .github/workflows/ci.yml"], diffRawLines: [], diffNumstatLines: [] }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "forbidden_path_modified"
      );
      assert.throws(
        () =>
          validateDiffScope({
            statusLines: [" M src/link.js"],
            diffRawLines: [":100644 120000 1111111 2222222 M\tsrc/link.js"],
            diffNumstatLines: []
          }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "binary_or_symlink_change"
      );
      assert.throws(
        () => validateDiffScope({ statusLines: [" M src/blob.bin"], diffRawLines: [], diffNumstatLines: ["-\t-\tsrc/blob.bin"] }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "binary_or_symlink_change"
      );
    });
  });
});

describe("Stage 4 Omega workflow: fail-closed sandbox, approval binding, apply checks, and resume", () => {
  it("fails closed with sandbox_unavailable without invoking Tirion or mutating target", async () => {
    await withTempDir("nw-s4-nosandbox-", async (baseDir) => {
      const targetDir = path.join(baseDir, "target");
      const cloneRoot = path.join(baseDir, "clones");
      const stage2Path = path.join(baseDir, "stage2.json");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      initTempTargetRepo(targetDir);
      writeFileSync(stage2Path, JSON.stringify(makeStage2Report()), "utf8");

      const mockBin = writeMockTirionScript(
        path.join(baseDir, "must-not-run.mjs"),
        `process.exit(42);`
      );
      const res = await runRemediationPreparation({
        request: {
          stage2ReportPath: stage2Path,
          targetRepoPath: targetDir,
          findingKeys: ["FINDING_ONE_KEY"],
          cloneRoot
        },
        deps: {
          tirionClient: new TirionClient({
            config: { binaryPath: mockBin },
            sandboxChecker: async () => makeMockSandboxUnavailable(),
            telemetryChecker: async () => makeMockTelemetryOff()
          })
        },
        storePath,
        writeEvidenceFile: false
      });

      assert.equal(res.record.status, "succeeded");
      assert.equal(res.report?.overallStatus, "sandbox_unavailable");
      assert.equal(res.report?.errorCode, "sandbox_unavailable");
      assert.equal(res.report?.usesGitWorktree, false);
      assert.equal(res.report?.gitSideEffects.committed, false);
    });
  });

  it("supports approval pause, reject, tampered patch, wrong SHA binding, dirty target, moved HEAD, valid apply, and crash/resume", async () => {
    await withTempDir("nw-s4-wf-", async (baseDir) => {
      const targetDir = path.join(baseDir, "target");
      const cloneRoot = path.join(baseDir, "clones");
      const stage2Path = path.join(baseDir, "stage2.json");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      const patchesDir = path.join(baseDir, "patches");
      const baseSha = initTempTargetRepo(targetDir);
      writeFileSync(stage2Path, JSON.stringify(makeStage2Report()), "utf8");

      let mockTirionCalls = 0;
      const counterFile = path.join(baseDir, "tirion-calls.txt");
      const mockBin = writeMockTirionScript(
        path.join(baseDir, "mock-tirion-edit.mjs"),
        `
        import fs from "node:fs";
        import path from "node:path";
        const cdIdx = process.argv.indexOf("--cd");
        const workDir = cdIdx >= 0 ? process.argv[cdIdx + 1] : process.cwd();
        fs.appendFileSync(${JSON.stringify(counterFile)}, "call\\n");
        fs.writeFileSync(path.join(workDir, "src", "validation.js"), "module.exports = { ok: true, fixed: true };\\n");
        console.log(JSON.stringify({ status: "ok", final_message: "Applied minimal fix in clone." }));
        `
      );

      let testRuns = 0;
      let shouldFailTests = false;
      const deps = {
        tirionClient: new TirionClient({
          config: { binaryPath: mockBin },
          sandboxChecker: async () => makeMockSandboxOk(),
          telemetryChecker: async () => makeMockTelemetryOff()
        }),
        patchesDir,
        isolatedTestRunner: async ({ clonePath }: { clonePath: string; timeoutMs: number; sandbox: SandboxCheckResult }) => {
          testRuns += 1;
          const now = new Date().toISOString();
          return {
            passed: !shouldFailTests,
            isolatedBackend: "mock-container",
            command: {
              command: "npm",
              args: ["test"],
              cwd: clonePath,
              startedAt: now,
              endedAt: now,
              durationMs: 12,
              exitCode: shouldFailTests ? 1 : 0,
              timedOut: false
            },
            ...(shouldFailTests ? { error: "Unit tests failed" } : {})
          };
        }
      };

      // A. Verification failure skips human_approval completely.
      shouldFailTests = true;
      const failedVerify = await runRemediationPreparation({
        request: { stage2ReportPath: stage2Path, targetRepoPath: targetDir, findingKeys: ["FINDING_ONE_KEY"], cloneRoot },
        deps,
        storePath,
        writeEvidenceFile: false
      });
      assert.equal(failedVerify.report?.overallStatus, "rejected_by_verification");
      assert.equal(failedVerify.report?.sonarqubeRescan.status, "not_available");
      assert.equal(readFileSync(path.join(targetDir, "src", "validation.js"), "utf8"), "module.exports = { ok: true };\n");

      // B. Valid preparation pauses at human_approval (status="waiting") without touching target repo.
      shouldFailTests = false;
      const paused = await runRemediationPreparation({
        request: { stage2ReportPath: stage2Path, targetRepoPath: targetDir, findingKeys: ["FINDING_ONE_KEY"], cloneRoot },
        deps,
        storePath,
        writeEvidenceFile: false
      });
      assert.equal(paused.record.status, "waiting");
      assert.equal(readFileSync(path.join(targetDir, "src", "validation.js"), "utf8"), "module.exports = { ok: true };\n");

      const diffStep = paused.record.run.steps.find((s) => s.nodeId === "capture_and_inspect_diff");
      const diffContent = (diffStep?.output as { content: { patchPath: string; patchSha256: string } }).content;
      assert.ok(diffContent.patchSha256.length === 64);

      mockTirionCalls = readFileSync(counterFile, "utf8").trim().split(/\r?\n/).length;
      const testsBeforeResume = testRuns;
      const storeFilesSnapshot = (dir: string) => {
        const journalPath = `${storePath}.tool-journal.json`;
        let journalBytes: string | null = null;
        try { journalBytes = readFileSync(journalPath, "utf8"); } catch { journalBytes = null; }
        return { store: readFileSync(storePath, "utf8"), journalPath, journalBytes, dir };
      };
      const restoreStoreSnapshot = (snap: ReturnType<typeof storeFilesSnapshot>) => {
        writeFileSync(storePath, snap.store, "utf8");
        if (snap.journalBytes === null) {
          rmSync(snap.journalPath, { force: true });
        } else {
          writeFileSync(snap.journalPath, snap.journalBytes, "utf8");
        }
      };
      const pausedStoreSnapshot = storeFilesSnapshot(baseDir);

      // C. Resume with reject -> rejected_by_human, target untouched.
      restoreStoreSnapshot(pausedStoreSnapshot);
      const rejected = await resumeRemediation({
        runId: paused.record.id,
        deps,
        storePath,
        writeEvidenceFile: false,
        approvalDecision: { decision: "reject", reviewer: "human-1", reason: "Need more review" }
      });
      assert.equal(rejected.report?.overallStatus, "rejected_by_human");
      assert.equal(readFileSync(path.join(targetDir, "src", "validation.js"), "utf8"), "module.exports = { ok: true };\n");

      // D. Approval binding mismatch (wrong patchSha256) fails closed.
      restoreStoreSnapshot(pausedStoreSnapshot);
      const badSha = await resumeRemediation({
        runId: paused.record.id,
        deps,
        storePath,
        writeEvidenceFile: false,
        approvalDecision: {
          decision: "approve",
          approvedBaseSha: baseSha,
          approvedPatchSha256: "0".repeat(64),
          reviewer: "human-1"
        }
      });
      assert.equal(badSha.report?.overallStatus, "apply_failed");
      assert.equal(badSha.report?.errorCode, "approval_binding_mismatch");

      // E. Direct approval binding unit check (wrong baseSha).
      assert.throws(
        () =>
          assertApprovalBindingMatches({
            approval: {
              decision: "approve",
              approvedBaseSha: "1".repeat(40),
              approvedPatchSha256: diffContent.patchSha256,
              decidedAt: new Date().toISOString()
            },
            expectedBaseSha: baseSha,
            expectedPatchSha256: diffContent.patchSha256
          }),
        (err: unknown) => err instanceof RemediationGuardError && err.code === "approval_binding_mismatch"
      );

      // F. Tampered patch file fails closed (patch_tampered).
      restoreStoreSnapshot(pausedStoreSnapshot);
      const originalPatchBytes = readFileSync(diffContent.patchPath, "utf8");
      writeFileSync(diffContent.patchPath, `${originalPatchBytes}\n# tampered\n`, "utf8");
      const tampered = await resumeRemediation({
        runId: paused.record.id,
        deps,
        storePath,
        writeEvidenceFile: false,
        approvalDecision: {
          decision: "approve",
          approvedBaseSha: baseSha,
          approvedPatchSha256: diffContent.patchSha256,
          reviewer: "human-1"
        }
      });
      assert.equal(tampered.report?.overallStatus, "apply_failed");
      assert.equal(tampered.report?.errorCode, "patch_tampered");
      writeFileSync(diffContent.patchPath, originalPatchBytes, "utf8");

      // G. Dirty target repo fails closed (dirty_target_repo).
      restoreStoreSnapshot(pausedStoreSnapshot);
      writeFileSync(path.join(targetDir, "README.md"), "# dirty\n", "utf8");
      const dirtyApply = await resumeRemediation({
        runId: paused.record.id,
        deps,
        storePath,
        writeEvidenceFile: false,
        approvalDecision: {
          decision: "approve",
          approvedBaseSha: baseSha,
          approvedPatchSha256: diffContent.patchSha256,
          reviewer: "human-1"
        }
      });
      assert.equal(dirtyApply.report?.overallStatus, "apply_failed");
      assert.equal(dirtyApply.report?.errorCode, "dirty_target_repo");
      execFileSync("git", ["checkout", "--", "README.md"], { cwd: targetDir, stdio: "ignore" });

      // H. Moved target HEAD fails closed (target_head_moved).
      restoreStoreSnapshot(pausedStoreSnapshot);
      execFileSync("git", ["commit", "--allow-empty", "-m", "Moved HEAD"], { cwd: targetDir, stdio: "ignore" });
      const movedApply = await resumeRemediation({
        runId: paused.record.id,
        deps,
        storePath,
        writeEvidenceFile: false,
        approvalDecision: {
          decision: "approve",
          approvedBaseSha: baseSha,
          approvedPatchSha256: diffContent.patchSha256,
          reviewer: "human-1"
        }
      });
      assert.equal(movedApply.report?.overallStatus, "apply_failed");
      assert.equal(movedApply.report?.errorCode, "target_head_moved");
      execFileSync("git", ["reset", "--hard", baseSha], { cwd: targetDir, stdio: "ignore" });

      // I. Valid approval applies patch WITHOUT committing, merging, or pushing, and does NOT re-run Tirion/tests.
      restoreStoreSnapshot(pausedStoreSnapshot);
      assert.equal(computeSha256(originalPatchBytes), diffContent.patchSha256);
      const applied = await resumeRemediation({
        runId: paused.record.id,
        deps,
        storePath,
        writeEvidenceFile: false,
        approvalDecision: {
          decision: "approve",
          approvedBaseSha: baseSha,
          approvedPatchSha256: diffContent.patchSha256,
          reviewer: "human-1"
        }
      });
      assert.equal(applied.report?.overallStatus, "applied_pending_commit");
      assert.equal(applied.report?.gitSideEffects.committed, false);
      assert.equal(applied.report?.gitSideEffects.merged, false);
      assert.equal(applied.report?.gitSideEffects.pushed, false);
      assert.equal(applied.report?.applyResult?.targetHeadAfter, baseSha);
      assert.equal(
        readFileSync(path.join(targetDir, "src", "validation.js"), "utf8"),
        "module.exports = { ok: true, fixed: true };\n"
      );
      assert.equal(readFileSync(counterFile, "utf8").trim().split(/\r?\n/).length, mockTirionCalls);
      assert.equal(testRuns, testsBeforeResume);

      // J. Breakpoint crash/resume resumes without re-running Tirion or tests.
      execFileSync("git", ["checkout", "--", "src/validation.js"], { cwd: targetDir, stdio: "ignore" });
      const bpPaused = await runRemediationPreparation({
        request: { stage2ReportPath: stage2Path, targetRepoPath: targetDir, findingKeys: ["FINDING_ONE_KEY"], cloneRoot },
        deps,
        storePath,
        writeEvidenceFile: false,
        breakpoints: { after: ["verify_patch_tests"] }
      });
      assert.equal(bpPaused.record.status, "waiting");
      const callsAfterBp = readFileSync(counterFile, "utf8").trim().split(/\r?\n/).length;
      const testsAfterBp = testRuns;

      const resumedToApproval = await resumeRemediation({
        runId: bpPaused.record.id,
        deps,
        storePath,
        writeEvidenceFile: false
      });
      assert.equal(resumedToApproval.record.status, "waiting");
      assert.equal(readFileSync(counterFile, "utf8").trim().split(/\r?\n/).length, callsAfterBp);
      assert.equal(testRuns, testsAfterBp);
    });
  });
});
