import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  FileWorkflowRunStore,
  workflowRunBreakpointPause,
  workflowRunEvidence
} from "@future-agi/omega-core";
import {
  createStage1AuditTools,
  runGitAudit,
  runNpmAudit,
  scanRepoInventory
} from "../omega/audit-tools.js";
import {
  buildStage1AuditWorkflow,
  resumeStage1Audit,
  runStage1Audit
} from "../omega/audit-workflow.js";
import {
  execReadOnlyCommand,
  NIGHTWATCH_ROOT,
  sanitizeRemoteUrl,
  TargetRepositoryError,
  validateTargetRepoPath
} from "../omega/security.js";
import { NightWatchRunStore } from "../omega/store.js";

function withTempDir(prefix: string, fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  return fn(dir).finally(() => {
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
  writeFileSync(path.join(repoDir, "index.js"), "console.log('hello');\n", "utf8");
  // Deliberately track a fake .env file name (no real secret) to verify sensitive-filename detection.
  writeFileSync(path.join(repoDir, ".env"), "APP_MODE=sample\n", "utf8");
  git(["add", "."]);
  git(["commit", "-m", "initial sample commit"]);
  // Add a credential-bearing remote URL to verify URL sanitization never leaks tokens.
  git(["remote", "add", "origin", "https://ghp_1234567890abcdefghijklmnop@github.com/example/sample.git"]);
  // Leave one untracked file to verify dirty status detection.
  writeFileSync(path.join(repoDir, "notes.txt"), "untracked note\n", "utf8");
}

function snapshotGitState(repoDir: string): string {
  const status = execFileSync("git", ["status", "--porcelain=v1", "--untracked-files=all"], {
    cwd: repoDir,
    encoding: "utf8"
  });
  const head = execFileSync("git", ["rev-parse", "HEAD"], {
    cwd: repoDir,
    encoding: "utf8"
  });
  const readme = readFileSync(path.join(repoDir, "README.md"), "utf8");
  return JSON.stringify({ status, head, readme });
}

describe("Stage 1 security & target validation", () => {
  it("blocks scanning the NightWatch repository itself", async () => {
    await assert.rejects(
      () => validateTargetRepoPath(NIGHTWATCH_ROOT),
      (err: unknown) => err instanceof TargetRepositoryError && err.code === "self_scan_forbidden"
    );
    await assert.rejects(
      () => validateTargetRepoPath(path.join(NIGHTWATCH_ROOT, "omega")),
      (err: unknown) => err instanceof TargetRepositoryError && err.code === "self_scan_forbidden"
    );
  });

  it("rejects missing paths and non-directory targets", async () => {
    await assert.rejects(
      () => validateTargetRepoPath(path.join(os.tmpdir(), "nightwatch-does-not-exist-xyz")),
      (err: unknown) => err instanceof TargetRepositoryError && err.code === "missing_path"
    );
    await assert.rejects(
      () => validateTargetRepoPath(path.join(NIGHTWATCH_ROOT, "package.json")),
      (err: unknown) => err instanceof TargetRepositoryError && err.code === "not_a_directory"
    );
  });

  it("sets GIT_OPTIONAL_LOCKS=0 for read-only commands and avoids refreshing target .git/index", async () => {
    await withTempDir("nw-git-locks-", async (baseDir) => {
      const targetDir = path.join(baseDir, "sample-repo");
      mkdirSync(targetDir, { recursive: true });
      initTempGitRepo(targetDir);

      const envCheck = await execReadOnlyCommand(
        process.execPath,
        ["-e", "process.stdout.write(process.env.GIT_OPTIONAL_LOCKS ?? '')"],
        { cwd: targetDir }
      );
      assert.equal(envCheck.receipt.exitCode, 0);
      assert.equal(envCheck.stdout, "0");

      const indexPath = path.join(targetDir, ".git", "index");
      const indexHashBefore = createHash("sha256").update(readFileSync(indexPath)).digest("hex");

      // Advance a tracked file's mtime without changing content; without GIT_OPTIONAL_LOCKS=0,
      // `git status` refreshes the stat cache in `.git/index`.
      const readmePath = path.join(targetDir, "README.md");
      const futureTime = new Date(Date.now() + 60_000);
      utimesSync(readmePath, futureTime, futureTime);

      const gitAudit = await runGitAudit(targetDir);
      assert.equal(gitAudit.status, "succeeded");
      assert.equal(gitAudit.isDirty, true);
      assert.deepEqual(gitAudit.statusEntries, ["?? notes.txt"]);

      const indexHashAfter = createHash("sha256").update(readFileSync(indexPath)).digest("hex");
      assert.equal(indexHashAfter, indexHashBefore);
    });
  });

  it("redacts credentials from Git remote URLs", () => {
    const sanitized = sanitizeRemoteUrl("https://user:supersecretpass@github.com/org/repo.git?token=abcdef123456");
    assert.ok(!sanitized.includes("supersecretpass"));
    assert.ok(!sanitized.includes("abcdef123456"));
    assert.ok(sanitized.includes("github.com/org/repo.git"));
  });
});

describe("Stage 1 read-only audit tools", () => {
  it("inventories files honestly and detects manifests without mutating target repo", async () => {
    await withTempDir("nw-inv-", async (dir) => {
      initTempGitRepo(dir);
      const before = snapshotGitState(dir);

      const inv = await scanRepoInventory(dir);
      assert.equal(inv.status, "succeeded");
      assert.ok(inv.fileCount >= 4);
      assert.equal(inv.extensionCounts[".js"], 1);
      assert.equal(inv.extensionCounts[".md"], 1);

      const after = snapshotGitState(dir);
      assert.equal(after, before);
    });
  });

  it("runs real read-only Git checks, detects tracked .env, and redacts remote credentials", async () => {
    await withTempDir("nw-git-", async (dir) => {
      initTempGitRepo(dir);
      const before = snapshotGitState(dir);

      const git = await runGitAudit(dir);
      assert.equal(git.status, "succeeded");
      assert.equal(git.isGitRepo, true);
      assert.equal(git.branch, "main");
      assert.equal(git.isDirty, true);
      assert.ok(git.headSha && git.headSha.length === 40);
      assert.ok(git.trackedSensitiveFiles.includes(".env"));
      assert.equal(git.recentCommitCount, 1);
      assert.ok(git.commands.length >= 5);
      assert.ok(git.commands.every((cmd) => cmd.exitCode === 0));

      const origin = git.remotes.find((r) => r.name === "origin");
      assert.ok(origin);
      assert.ok(!JSON.stringify(origin).includes("ghp_1234567890abcdefghijklmnop"));

      const after = snapshotGitState(dir);
      assert.equal(after, before);
    });
  });

  it("skips npm audit honestly when package.json or lockfile is absent", async () => {
    await withTempDir("nw-npm-skip-", async (dir) => {
      writeFileSync(path.join(dir, "README.md"), "# No package.json\n", "utf8");
      const noPkg = await runNpmAudit(dir);
      assert.equal(noPkg.status, "not_applicable");
      assert.equal(noPkg.hasPackageJson, false);
      assert.equal(noPkg.command, undefined);

      writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "sample", version: "1.0.0" }), "utf8");
      const noLock = await runNpmAudit(dir);
      assert.equal(noLock.status, "not_applicable");
      assert.equal(noLock.hasPackageJson, true);
      assert.equal(noLock.lockfile, undefined);
      assert.equal(noLock.command, undefined);
    });
  });

  it("registers only read-only tools and disables Tirion remediation", () => {
    const tools = createStage1AuditTools();
    assert.equal(tools.length, 4);
    for (const t of tools) {
      assert.equal(t.annotations?.readOnly, true);
      assert.equal(t.annotations?.destructive, false);
      assert.ok(!t.name.toLowerCase().includes("tirion"));
      assert.ok(!t.name.toLowerCase().includes("write"));
    }

    const { workflow } = buildStage1AuditWorkflow();
    assert.ok(workflow.nodes.every((n) => n.kind !== "agent"));
  });
});

describe("Stage 1 Omega workflow & FileWorkflowRunStore checkpointing", () => {
  it("runs the full workflow, persists checkpoints to disk, and leaves target untouched", async () => {
    await withTempDir("nw-wf-", async (baseDir) => {
      const targetDir = path.join(baseDir, "sample-repo");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      const runsDir = path.join(baseDir, "runs");
      mkdirSync(targetDir, { recursive: true });
      initTempGitRepo(targetDir);
      const before = snapshotGitState(targetDir);

      const result = await runStage1Audit({
        repoPath: targetDir,
        storePath,
        runsDir
      });

      assert.equal(result.record.status, "succeeded");
      assert.ok(result.report);
      assert.equal(result.report.schemaVersion, "nightwatch.stage1-audit/v1");
      assert.equal(result.report.readOnly, true);
      assert.equal(result.report.targetMutated, false);
      assert.equal(result.report.remediation.enabled, false);
      assert.equal(result.report.remediation.tirionInvoked, false);
      assert.equal(result.report.git.branch, "main");
      assert.equal(result.report.npmAudit.status, "not_applicable");
      assert.ok(result.evidenceFilePath);

      // Reload from a brand-new FileWorkflowRunStore instance to confirm real disk persistence.
      const reloadedRawStore = new FileWorkflowRunStore(storePath);
      const reloadedRecord = await reloadedRawStore.get(result.record.id);
      assert.ok(reloadedRecord);
      assert.equal(reloadedRecord.status, "succeeded");
      assert.ok(reloadedRecord.run.checkpoints.length >= 4);

      const evidence = workflowRunEvidence(reloadedRecord);
      assert.equal(evidence.id, result.record.id);
      assert.ok(evidence.steps.length >= 5);

      const evidenceJson = readFileSync(result.evidenceFilePath!, "utf8");
      assert.ok(!evidenceJson.includes("ghp_1234567890abcdefghijklmnop"));

      const after = snapshotGitState(targetDir);
      assert.equal(after, before);
    });
  });

  it("pauses at a real Omega checkpoint breakpoint and resumes without rerunning completed steps", async () => {
    await withTempDir("nw-resume-", async (baseDir) => {
      const targetDir = path.join(baseDir, "sample-repo");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      const runsDir = path.join(baseDir, "runs");
      mkdirSync(targetDir, { recursive: true });
      initTempGitRepo(targetDir);

      const finishedNodesFirstRun: string[] = [];
      const paused = await runStage1Audit({
        repoPath: targetDir,
        storePath,
        runsDir,
        writeEvidenceFile: false,
        breakpoints: { after: ["git_audit"] },
        onEvent(event) {
          if (event.kind === "workflow.step.finished" && event.nodeId) {
            finishedNodesFirstRun.push(event.nodeId);
          }
        }
      });

      assert.equal(paused.record.status, "waiting");
      const pauseInfo = workflowRunBreakpointPause(paused.run);
      assert.ok(pauseInfo);
      assert.ok(pauseInfo.after.includes("git_audit"));
      assert.ok(finishedNodesFirstRun.includes("repo_inventory"));
      assert.ok(finishedNodesFirstRun.includes("git_audit"));
      assert.ok(!finishedNodesFirstRun.includes("npm_audit"));
      assert.ok(!finishedNodesFirstRun.includes("audit_report_assemble"));

      // Confirm checkpoint is resumable via a fresh NightWatchRunStore instance.
      const storeCheck = new NightWatchRunStore(storePath);
      const { checkpoint } = await storeCheck.getResumableCheckpoint(paused.record.id, "latest");
      assert.ok(checkpoint.completedNodeIds.includes("repo_inventory"));
      assert.ok(checkpoint.completedNodeIds.includes("git_audit"));

      const finishedNodesOnResume: string[] = [];
      const resumed = await resumeStage1Audit({
        runId: paused.record.id,
        storePath,
        runsDir,
        writeEvidenceFile: false,
        onEvent(event) {
          if (event.kind === "workflow.step.finished" && event.nodeId) {
            finishedNodesOnResume.push(event.nodeId);
          }
        }
      });

      assert.equal(resumed.record.status, "succeeded");
      assert.ok(resumed.report);
      assert.equal(resumed.report.remediation.enabled, false);
      // Verify completed nodes were NOT re-executed on resume.
      assert.ok(!finishedNodesOnResume.includes("repo_inventory"));
      assert.ok(!finishedNodesOnResume.includes("git_audit"));
      // Verify remaining nodes DID execute on resume.
      assert.ok(finishedNodesOnResume.includes("npm_audit"));
      assert.ok(finishedNodesOnResume.includes("audit_report_assemble"));
    });
  });
});
