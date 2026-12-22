import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  assertSafeClonePathForCleanup,
  computeSha256,
  RemediationGuardError,
  validateDiffScope
} from "./remediation-guards.js";
import type { OriginalRepoSnapshot } from "./remediation-types.js";
import {
  NIGHTWATCH_ROOT,
  redactText,
  validateTargetRepoPath
} from "./security.js";
import type { CommandReceipt } from "./types.js";

const GIT_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "LANG",
  "LC_ALL",
  "TMPDIR",
  "TMP",
  "TEMP"
] as const;

function buildGitEnv(options?: { readonly optionalLocksZero?: boolean }): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    GIT_TERMINAL_PROMPT: "0",
    NO_COLOR: "1",
    ...(options?.optionalLocksZero ? { GIT_OPTIONAL_LOCKS: "0" } : {})
  };
  for (const key of GIT_ENV_ALLOWLIST) {
    const val = process.env[key];
    if (val !== undefined) {
      env[key] = val;
    }
  }
  return env;
}

interface GitExecResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly receipt: CommandReceipt;
}

async function execGit(
  args: readonly string[],
  options: {
    readonly cwd: string;
    readonly optionalLocksZero?: boolean;
    readonly stdinData?: string;
    readonly timeoutMs?: number;
  }
): Promise<GitExecResult> {
  const timeoutMs = options.timeoutMs ?? 30_000;
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();

  return new Promise<GitExecResult>((resolve) => {
    const child = execFile(
      "git",
      [...args],
      {
        cwd: options.cwd,
        env: buildGitEnv({ optionalLocksZero: options.optionalLocksZero }),
        timeout: timeoutMs,
        maxBuffer: 16 * 1024 * 1024,
        windowsHide: true
      },
      (error, stdout, stderr) => {
        const endedMs = Date.now();
        const rawErr = error as (NodeJS.ErrnoException & { killed?: boolean; signal?: string; code?: number | string }) | null;
        const timedOut = Boolean(rawErr?.killed && rawErr?.signal === "SIGTERM");
        const exitCode = rawErr === null ? 0 : typeof rawErr.code === "number" ? rawErr.code : null;
        const errMessage = rawErr === null
          ? undefined
          : redactText(timedOut ? `git timed out after ${timeoutMs}ms` : rawErr.message);

        resolve({
          stdout: typeof stdout === "string" ? stdout : String(stdout ?? ""),
          stderr: redactText(typeof stderr === "string" ? stderr : String(stderr ?? "")),
          receipt: {
            command: "git",
            args: [...args],
            cwd: options.cwd,
            startedAt,
            endedAt: new Date(endedMs).toISOString(),
            durationMs: endedMs - startedMs,
            exitCode,
            timedOut,
            ...(errMessage !== undefined ? { error: errMessage } : {})
          }
        });
      }
    );

    if (options.stdinData !== undefined && child.stdin) {
      child.stdin.write(options.stdinData, "utf8");
      child.stdin.end();
    }
  });
}

async function hashDirectoryFilesRecursively(dirPath: string, prefix = ""): Promise<string[]> {
  const entries: string[] = [];
  let items;
  try {
    items = await readdir(dirPath, { withFileTypes: true });
  } catch {
    return entries;
  }

  for (const item of items.sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dirPath, item.name);
    const rel = prefix ? `${prefix}/${item.name}` : item.name;
    if (item.isDirectory()) {
      entries.push(`D|${rel}`);
      const nested = await hashDirectoryFilesRecursively(full, rel);
      entries.push(...nested);
    } else if (item.isFile()) {
      const info = await stat(full);
      const data = await readFile(full);
      entries.push(`F|${rel}|${info.size}|${info.mtimeMs}|${computeSha256(data)}`);
    } else if (item.isSymbolicLink()) {
      entries.push(`L|${rel}`);
    }
  }
  return entries;
}

/**
 * Captures a content-based integrity snapshot of the original target repository
 * using `GIT_OPTIONAL_LOCKS=0` so it never refreshes the target index or writes metadata.
 */
export async function snapshotOriginalRepo(rawTargetRepoPath: string): Promise<OriginalRepoSnapshot> {
  const repoPath = await validateTargetRepoPath(rawTargetRepoPath);

  const headRes = await execGit(["rev-parse", "HEAD"], {
    cwd: repoPath,
    optionalLocksZero: true
  });
  if (headRes.receipt.exitCode !== 0) {
    throw new RemediationGuardError(
      "not_a_git_repo",
      `Target directory is not a valid Git repository (${repoPath}): ${headRes.stderr || headRes.receipt.error || "rev-parse failed"}`
    );
  }
  const headSha = headRes.stdout.trim();

  const statusRes = await execGit(["status", "--porcelain", "-uall"], {
    cwd: repoPath,
    optionalLocksZero: true
  });
  if (statusRes.receipt.exitCode !== 0) {
    throw new RemediationGuardError(
      "not_a_git_repo",
      `Failed to read Git status for target repository: ${statusRes.stderr || statusRes.receipt.error}`
    );
  }
  const statusEntries = statusRes.stdout
    .split(/\r?\n/)
    .filter((line) => line.length > 0);

  const showRefRes = await execGit(["show-ref"], {
    cwd: repoPath,
    optionalLocksZero: true
  });
  const showRefHash = computeSha256(showRefRes.stdout);

  // Content SHA-256 of critical .git control files + recursive .git/refs entries.
  const gitDir = path.join(repoPath, ".git");
  const controlLines: string[] = [];
  for (const name of ["HEAD", "index", "config", "packed-refs"]) {
    const full = path.join(gitDir, name);
    try {
      const content = await readFile(full);
      controlLines.push(`${name}|${computeSha256(content)}`);
    } catch {
      controlLines.push(`${name}|absent`);
    }
  }
  const refsLines = await hashDirectoryFilesRecursively(path.join(gitDir, "refs"), "refs");
  const hasWorktreesDir = existsSync(path.join(gitDir, "worktrees"));
  const gitControlFilesHash = computeSha256([...controlLines, ...refsLines, `worktrees:${hasWorktreesDir}`].join("\n"));

  // Recursive .git metadata tree snapshot (type|size|mtimeMs|content-hash).
  const gitTreeLines = await hashDirectoryFilesRecursively(gitDir);
  const gitTreeMetaHash = computeSha256(gitTreeLines.join("\n"));

  // Content SHA-256 of every tracked file in the target working tree.
  const lsRes = await execGit(["ls-files", "-z"], {
    cwd: repoPath,
    optionalLocksZero: true
  });
  const trackedLines: string[] = [];
  const trackedPaths = lsRes.stdout
    .split("\0")
    .filter((p) => p.length > 0)
    .sort();
  for (const rel of trackedPaths) {
    const full = path.join(repoPath, rel);
    try {
      const content = await readFile(full);
      trackedLines.push(`${rel}|${computeSha256(content)}`);
    } catch {
      trackedLines.push(`${rel}|missing`);
    }
  }
  const trackedFilesHash = computeSha256(trackedLines.join("\n"));

  const combinedHash = computeSha256(
    [headSha, showRefHash, statusEntries.join("\n"), gitControlFilesHash, trackedFilesHash, gitTreeMetaHash].join("\n---\n")
  );

  return {
    repoPath,
    headSha,
    showRefHash,
    statusEntries,
    gitControlFilesHash,
    hasWorktreesDir,
    trackedFilesHash,
    gitTreeMetaHash,
    combinedHash,
    capturedAt: new Date().toISOString()
  };
}

export function generateSafeCloneDirName(runId?: string): string {
  const slug = (runId ?? "run")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32) || "run";
  const nonce = randomBytes(4).toString("hex");
  return `nw-clone-${slug}-${nonce}`;
}

export interface CreateIsolatedCloneResult {
  readonly clonePath: string;
  readonly baseSha: string;
  readonly cloneHeadSha: string;
  readonly remoteCount: number;
  readonly commands: readonly CommandReceipt[];
}

/**
 * Creates an independent temporary Git clone using `--no-hardlinks --no-checkout`
 * via `file://` transport (never `git worktree`), removes `origin`, and checks out
 * the exact pinned `baseSha` in detached HEAD mode.
 */
export async function createIsolatedClone(params: {
  readonly targetRepoPath: string;
  readonly cloneRoot: string;
  readonly baseSha: string;
  readonly cloneDirName?: string;
}): Promise<CreateIsolatedCloneResult> {
  const commands: CommandReceipt[] = [];
  const canonicalTarget = await validateTargetRepoPath(params.targetRepoPath);
  await mkdir(params.cloneRoot, { recursive: true });

  const dirName = params.cloneDirName ?? generateSafeCloneDirName();
  const clonePath = path.join(params.cloneRoot, dirName);
  const targetFileUrl = pathToFileURL(canonicalTarget).toString();

  const cloneRes = await execGit(
    ["-c", "core.hooksPath=/dev/null", "clone", "--no-hardlinks", "--no-checkout", targetFileUrl, clonePath],
    { cwd: params.cloneRoot, optionalLocksZero: true, timeoutMs: 60_000 }
  );
  commands.push(cloneRes.receipt);
  if (cloneRes.receipt.exitCode !== 0) {
    throw new RemediationGuardError(
      "clone_failed",
      `Failed to create independent clone: ${cloneRes.stderr || cloneRes.receipt.error}`
    );
  }

  const removeRemoteRes = await execGit(["remote", "remove", "origin"], { cwd: clonePath });
  commands.push(removeRemoteRes.receipt);
  if (removeRemoteRes.receipt.exitCode !== 0) {
    throw new RemediationGuardError(
      "clone_failed",
      `Failed to remove origin remote inside isolated clone: ${removeRemoteRes.stderr || removeRemoteRes.receipt.error}`
    );
  }

  const checkoutRes = await execGit(
    ["-c", "core.hooksPath=/dev/null", "checkout", "--detach", params.baseSha],
    { cwd: clonePath }
  );
  commands.push(checkoutRes.receipt);
  if (checkoutRes.receipt.exitCode !== 0) {
    throw new RemediationGuardError(
      "clone_failed",
      `Failed to check out exact baseSha (${params.baseSha}) in isolated clone: ${checkoutRes.stderr || checkoutRes.receipt.error}`
    );
  }

  const headRes = await execGit(["rev-parse", "HEAD"], { cwd: clonePath });
  commands.push(headRes.receipt);
  const cloneHeadSha = headRes.stdout.trim();
  if (headRes.receipt.exitCode !== 0 || cloneHeadSha !== params.baseSha) {
    throw new RemediationGuardError(
      "clone_failed",
      `Isolated clone HEAD (${cloneHeadSha}) does not match expected baseSha (${params.baseSha}).`
    );
  }

  const remoteRes = await execGit(["remote"], { cwd: clonePath });
  commands.push(remoteRes.receipt);
  const remotes = remoteRes.stdout.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (remotes.length > 0) {
    throw new RemediationGuardError(
      "clone_failed",
      `Expected zero remotes inside isolated clone, found: ${remotes.join(", ")}`
    );
  }

  const statusRes = await execGit(["status", "--porcelain", "-uall"], { cwd: clonePath });
  commands.push(statusRes.receipt);
  if (statusRes.stdout.trim().length > 0) {
    throw new RemediationGuardError(
      "clone_failed",
      `Newly created isolated clone is not clean: ${statusRes.stdout.trim()}`
    );
  }

  return {
    clonePath,
    baseSha: params.baseSha,
    cloneHeadSha,
    remoteCount: 0,
    commands
  };
}

export interface CapturedCloneDiff {
  readonly patchText: string;
  readonly patchSha256: string;
  readonly byteLength: number;
  readonly diffStat: string;
  readonly changedFiles: readonly string[];
  readonly untrackedNewFiles: readonly string[];
  readonly commands: readonly CommandReceipt[];
}

/**
 * Validates scope/sensitivity/symlinks/binaries inside the disposable clone,
 * stages intent on allowed new text files (`git add -N` inside clone only),
 * and produces a reproducible unified patch + SHA-256 against `baseSha`.
 */
export async function captureCloneDiff(params: {
  readonly clonePath: string;
  readonly baseSha: string;
  readonly allowedPathPrefixes?: readonly string[];
}): Promise<CapturedCloneDiff> {
  const commands: CommandReceipt[] = [];

  const statusRes = await execGit(["status", "--porcelain", "-uall"], { cwd: params.clonePath });
  commands.push(statusRes.receipt);
  const statusLines = statusRes.stdout.split(/\r?\n/).filter((line) => line.length > 0);

  const rawRes = await execGit(
    ["-c", "core.hooksPath=/dev/null", "diff", "--raw", "--no-ext-diff", "--no-textconv", params.baseSha],
    { cwd: params.clonePath }
  );
  commands.push(rawRes.receipt);
  const diffRawLines = rawRes.stdout.split(/\r?\n/).filter((line) => line.length > 0);

  const numstatRes = await execGit(
    ["-c", "core.hooksPath=/dev/null", "diff", "--numstat", "--no-ext-diff", "--no-textconv", params.baseSha],
    { cwd: params.clonePath }
  );
  commands.push(numstatRes.receipt);
  const diffNumstatLines = numstatRes.stdout.split(/\r?\n/).filter((line) => line.length > 0);

  const scope = validateDiffScope({
    statusLines,
    diffRawLines,
    diffNumstatLines,
    allowedPathPrefixes: params.allowedPathPrefixes
  });

  // Stage intent on validated new files inside the disposable clone only so they appear in the unified diff.
  if (scope.untrackedNewFiles.length > 0) {
    const addIntentRes = await execGit(
      ["add", "-N", "--", ...scope.untrackedNewFiles],
      { cwd: params.clonePath }
    );
    commands.push(addIntentRes.receipt);
    if (addIntentRes.receipt.exitCode !== 0) {
      throw new RemediationGuardError(
        "clone_failed",
        `Failed to stage intent for new files in clone: ${addIntentRes.stderr || addIntentRes.receipt.error}`
      );
    }

    // Re-check numstat after intent-to-add to reject newly added binary files.
    const postAddNumstat = await execGit(
      ["-c", "core.hooksPath=/dev/null", "diff", "--numstat", "--no-ext-diff", "--no-textconv", params.baseSha],
      { cwd: params.clonePath }
    );
    commands.push(postAddNumstat.receipt);
    for (const line of postAddNumstat.stdout.split(/\r?\n/)) {
      if (line.startsWith("-\t-\t")) {
        throw new RemediationGuardError(
          "binary_or_symlink_change",
          `Binary new file is forbidden in remediation patch: ${line.slice(4).trim()}`
        );
      }
    }
  }

  const diffRes = await execGit(
    ["-c", "core.hooksPath=/dev/null", "diff", "--full-index", "--no-ext-diff", "--no-textconv", params.baseSha],
    { cwd: params.clonePath }
  );
  commands.push(diffRes.receipt);
  if (diffRes.receipt.exitCode !== 0) {
    throw new RemediationGuardError(
      "clone_failed",
      `Failed to generate reproducible diff: ${diffRes.stderr || diffRes.receipt.error}`
    );
  }

  const patchText = diffRes.stdout;
  if (patchText.trim().length === 0) {
    throw new RemediationGuardError("empty_diff", "Generated remediation patch is empty.");
  }

  const statRes = await execGit(
    ["-c", "core.hooksPath=/dev/null", "diff", "--stat", "--no-ext-diff", "--no-textconv", params.baseSha],
    { cwd: params.clonePath }
  );
  commands.push(statRes.receipt);

  const byteLength = Buffer.byteLength(patchText, "utf8");
  const patchSha256 = computeSha256(patchText);

  return {
    patchText,
    patchSha256,
    byteLength,
    diffStat: statRes.stdout.trim(),
    changedFiles: scope.changedFiles,
    untrackedNewFiles: scope.untrackedNewFiles,
    commands
  };
}

/**
 * Verifies that `patchStorageRelPath` (e.g., `state/patches/`) is ignored by Git in NightWatch
 * before writing any patch file to disk.
 */
export async function checkPatchStorageIgnored(
  patchRelPath: string = "state/patches/verify.patch",
  repoRoot: string = NIGHTWATCH_ROOT
): Promise<{ readonly ignored: boolean; readonly detail: string }> {
  const res = await execGit(["check-ignore", "-v", patchRelPath], {
    cwd: repoRoot,
    optionalLocksZero: true
  });
  return {
    ignored: res.receipt.exitCode === 0,
    detail: (res.stdout || res.stderr || res.receipt.error || "not ignored").trim()
  };
}

export async function savePatchFile(patchPath: string, patchText: string): Promise<string> {
  const resolved = path.resolve(patchPath);
  await mkdir(path.dirname(resolved), { recursive: true });
  await writeFile(resolved, patchText, "utf8");
  return resolved;
}

/**
 * Revalidates the original target repository (`validateTargetRepoPath`, exact `baseSha`,
 * clean working tree, and exact `patchSha256`), then applies the patch via `git apply --check`
 * followed by `git apply`. Never commits, merges, or pushes.
 */
export async function applyPatchToTargetRepo(params: {
  readonly targetRepoPath: string;
  readonly patchText: string;
  readonly expectedPatchSha256: string;
  readonly expectedBaseSha: string;
}): Promise<{
  readonly targetRepoPath: string;
  readonly targetHeadAfter: string;
  readonly commands: readonly CommandReceipt[];
}> {
  const commands: CommandReceipt[] = [];
  const canonicalTarget = await validateTargetRepoPath(params.targetRepoPath);

  const actualPatchSha = computeSha256(params.patchText);
  if (actualPatchSha !== params.expectedPatchSha256.trim().toLowerCase()) {
    throw new RemediationGuardError(
      "patch_tampered",
      `Stored patch SHA-256 (${actualPatchSha}) does not match expected (${params.expectedPatchSha256}).`
    );
  }

  const headRes = await execGit(["rev-parse", "HEAD"], {
    cwd: canonicalTarget,
    optionalLocksZero: true
  });
  commands.push(headRes.receipt);
  const currentHead = headRes.stdout.trim();
  if (headRes.receipt.exitCode !== 0 || currentHead !== params.expectedBaseSha) {
    throw new RemediationGuardError(
      "target_head_moved",
      `Target repository HEAD (${currentHead}) no longer matches approved baseSha (${params.expectedBaseSha}).`
    );
  }

  const statusRes = await execGit(["status", "--porcelain", "-uall"], {
    cwd: canonicalTarget,
    optionalLocksZero: true
  });
  commands.push(statusRes.receipt);
  if (statusRes.stdout.trim().length > 0) {
    throw new RemediationGuardError(
      "dirty_target_repo",
      `Target repository working tree is dirty; refusing to apply patch.`
    );
  }

  const checkRes = await execGit(
    ["-c", "core.hooksPath=/dev/null", "apply", "--check", "-"],
    { cwd: canonicalTarget, stdinData: params.patchText }
  );
  commands.push(checkRes.receipt);
  if (checkRes.receipt.exitCode !== 0) {
    throw new RemediationGuardError(
      "apply_check_failed",
      `Patch failed git apply --check: ${checkRes.stderr || checkRes.receipt.error}`
    );
  }

  const applyRes = await execGit(
    ["-c", "core.hooksPath=/dev/null", "apply", "-"],
    { cwd: canonicalTarget, stdinData: params.patchText }
  );
  commands.push(applyRes.receipt);
  if (applyRes.receipt.exitCode !== 0) {
    throw new RemediationGuardError(
      "apply_failed",
      `Patch failed git apply: ${applyRes.stderr || applyRes.receipt.error}`
    );
  }

  const afterHeadRes = await execGit(["rev-parse", "HEAD"], {
    cwd: canonicalTarget,
    optionalLocksZero: true
  });
  commands.push(afterHeadRes.receipt);

  return {
    targetRepoPath: canonicalTarget,
    targetHeadAfter: afterHeadRes.stdout.trim(),
    commands
  };
}

/**
 * Safely deletes an isolated temporary clone after verifying strict containment inside `cloneRoot`.
 * Never touches the original target repository or its `.git/` directory.
 */
export async function removeIsolatedClone(cloneRoot: string, clonePath: string): Promise<void> {
  const safePath = await assertSafeClonePathForCleanup(cloneRoot, clonePath);
  await rm(safePath, { recursive: true, force: true });
}
