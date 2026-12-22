import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import type { JsonObject, JsonValue, ToolDefinition } from "@future-agi/omega-core";
import { jsonObjectSchema, tool } from "@future-agi/omega-core/framework";
import {
  execReadOnlyCommand,
  isPathInsideRoot,
  isSensitiveFilename,
  redactJson,
  redactText,
  sanitizeRemoteUrl,
  validateTargetRepoPath
} from "./security.js";
import {
  STAGE1_REMEDIATION_STATUS,
  type GitAuditResult,
  type GitCommitSummary,
  type GitRemoteInfo,
  type NpmAuditAdvisory,
  type NpmAuditResult,
  type NpmAuditVulnerabilityCounts,
  type RepoInventoryResult,
  type Stage1AuditReport
} from "./types.js";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "__pycache__",
  ".next",
  ".nuxt",
  "dist",
  "build",
  "coverage"
]);

const KNOWN_MANIFESTS = new Set([
  "package.json",
  "pyproject.toml",
  "requirements.txt",
  "Pipfile",
  "Cargo.toml",
  "go.mod",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "Gemfile",
  "composer.json",
  "Dockerfile",
  "docker-compose.yml",
  "docker-compose.yaml",
  "tsconfig.json"
]);

const KNOWN_LOCKFILES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lockb",
  "bun.lock",
  "poetry.lock",
  "Cargo.lock",
  "go.sum"
]);

const MAX_INVENTORY_ENTRIES = 10_000;

function toJsonObject<T extends object>(value: T): JsonObject {
  return redactJson(JSON.parse(JSON.stringify(value)) as JsonObject);
}

/**
 * Real, strictly read-only repository filesystem inventory.
 * Skips symlinks and common build/dependency directories, and enforces a ceiling.
 */
export async function scanRepoInventory(rawRepoPath: string): Promise<RepoInventoryResult> {
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  const repoPath = await validateTargetRepoPath(rawRepoPath);

  let fileCount = 0;
  let directoryCount = 0;
  let totalBytes = 0;
  let truncated = false;
  let skippedDirs = 0;
  let skippedSymlinks = 0;
  const extensionCounts: Record<string, number> = {};
  const manifests: string[] = [];
  const lockfiles: string[] = [];
  const ciWorkflows: string[] = [];

  const queue: string[] = [repoPath];

  while (queue.length > 0 && !truncated) {
    const currentDir = queue.shift()!;
    let entries;
    try {
      entries = await readdir(currentDir, { withFileTypes: true });
    } catch (error) {
      const endedMs = Date.now();
      return {
        status: "failed",
        repoPath,
        startedAt,
        endedAt: new Date(endedMs).toISOString(),
        durationMs: endedMs - startedMs,
        fileCount,
        directoryCount,
        totalBytes,
        truncated,
        skippedDirs,
        skippedSymlinks,
        extensionCounts,
        manifests,
        lockfiles,
        ciWorkflows,
        error: redactText(`Failed to read directory ${currentDir}: ${(error as Error).message}`)
      };
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (fileCount + directoryCount >= MAX_INVENTORY_ENTRIES) {
        truncated = true;
        break;
      }

      const fullPath = path.join(currentDir, entry.name);
      if (!isPathInsideRoot(repoPath, fullPath)) {
        skippedSymlinks += 1;
        continue;
      }

      if (entry.isSymbolicLink()) {
        skippedSymlinks += 1;
        continue;
      }

      const relPosix = path.relative(repoPath, fullPath).replace(/\\/g, "/");

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) {
          skippedDirs += 1;
          continue;
        }
        directoryCount += 1;
        queue.push(fullPath);
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      fileCount += 1;
      try {
        const info = await stat(fullPath);
        totalBytes += info.size;
      } catch {
        // Ignore transient unreadable file metadata while keeping inventory honest.
      }

      const ext = path.extname(entry.name).toLowerCase() || "<no-ext>";
      extensionCounts[ext] = (extensionCounts[ext] ?? 0) + 1;

      if (KNOWN_MANIFESTS.has(entry.name)) {
        manifests.push(relPosix);
      }
      if (KNOWN_LOCKFILES.has(entry.name)) {
        lockfiles.push(relPosix);
      }
      if (/^\.github\/workflows\/.+\.(ya?ml)$/i.test(relPosix)) {
        ciWorkflows.push(relPosix);
      }
    }
  }

  const endedMs = Date.now();
  return {
    status: "succeeded",
    repoPath,
    startedAt,
    endedAt: new Date(endedMs).toISOString(),
    durationMs: endedMs - startedMs,
    fileCount,
    directoryCount,
    totalBytes,
    truncated,
    skippedDirs,
    skippedSymlinks,
    extensionCounts,
    manifests: manifests.sort(),
    lockfiles: lockfiles.sort(),
    ciWorkflows: ciWorkflows.sort()
  };
}

/**
 * Real, strictly read-only Git repository audit via execFile (never mutates target repo).
 */
export async function runGitAudit(rawRepoPath: string): Promise<GitAuditResult> {
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  const repoPath = await validateTargetRepoPath(rawRepoPath);
  const commands = [];

  const inside = await execReadOnlyCommand("git", ["rev-parse", "--is-inside-work-tree"], { cwd: repoPath });
  commands.push(inside.receipt);

  if (inside.receipt.exitCode !== 0 || inside.stdout.trim() !== "true") {
    const endedMs = Date.now();
    return {
      status: inside.receipt.exitCode === 128 ? "not_applicable" : "failed",
      repoPath,
      startedAt,
      endedAt: new Date(endedMs).toISOString(),
      durationMs: endedMs - startedMs,
      isGitRepo: false,
      statusEntries: [],
      recentCommitCount: 0,
      recentCommits: [],
      remotes: [],
      trackedSensitiveFiles: [],
      untrackedSensitiveFiles: [],
      commands,
      error: inside.stderr.trim() || inside.receipt.error || "Directory is not a Git repository."
    };
  }

  const branchRes = await execReadOnlyCommand("git", ["branch", "--show-current"], { cwd: repoPath });
  commands.push(branchRes.receipt);
  const branch = branchRes.receipt.exitCode === 0 ? branchRes.stdout.trim() || "(detached)" : undefined;

  const headRes = await execReadOnlyCommand("git", ["rev-parse", "HEAD"], { cwd: repoPath });
  commands.push(headRes.receipt);
  const headSha = headRes.receipt.exitCode === 0 ? headRes.stdout.trim() : undefined;

  const statusRes = await execReadOnlyCommand("git", ["status", "--porcelain=v1", "--untracked-files=all"], { cwd: repoPath });
  commands.push(statusRes.receipt);
  const statusEntries = statusRes.receipt.exitCode === 0
    ? statusRes.stdout.split(/\r?\n/).map((line) => line.trimEnd()).filter(Boolean)
    : [];
  const isDirty = statusRes.receipt.exitCode === 0 ? statusEntries.length > 0 : undefined;

  const untrackedSensitiveFiles = statusEntries
    .filter((line) => line.startsWith("?? "))
    .map((line) => line.slice(3).trim().replace(/^"(.*)"$/, "$1"))
    .filter((relPath) => isSensitiveFilename(relPath));

  const logRes = await execReadOnlyCommand(
    "git",
    ["log", "-n", "10", "--pretty=format:%H%x1f%h%x1f%an%x1f%aI%x1f%s"],
    { cwd: repoPath }
  );
  commands.push(logRes.receipt);
  const recentCommits: GitCommitSummary[] = [];
  if (logRes.receipt.exitCode === 0 && logRes.stdout.trim()) {
    for (const line of logRes.stdout.split(/\r?\n/)) {
      const [sha, shortSha, author, date, subject] = line.split("\x1f");
      if (sha && shortSha) {
        recentCommits.push({
          sha,
          shortSha,
          author: author ?? "",
          date: date ?? "",
          subject: redactText(subject ?? "")
        });
      }
    }
  }

  const remoteRes = await execReadOnlyCommand("git", ["remote", "-v"], { cwd: repoPath });
  commands.push(remoteRes.receipt);
  const remoteMap = new Map<string, { fetchUrl?: string; pushUrl?: string }>();
  if (remoteRes.receipt.exitCode === 0 && remoteRes.stdout.trim()) {
    for (const line of remoteRes.stdout.split(/\r?\n/)) {
      const match = line.match(/^(\S+)\s+(\S+)\s+\((fetch|push)\)$/);
      if (!match) continue;
      const [, name, rawUrl, kind] = match;
      const sanitized = sanitizeRemoteUrl(rawUrl);
      const current = remoteMap.get(name) ?? {};
      if (kind === "fetch") {
        current.fetchUrl = sanitized;
      } else {
        current.pushUrl = sanitized;
      }
      remoteMap.set(name, current);
    }
  }
  const remotes: GitRemoteInfo[] = [...remoteMap.entries()].map(([name, urls]) => ({
    name,
    ...(urls.fetchUrl !== undefined ? { fetchUrl: urls.fetchUrl } : {}),
    ...(urls.pushUrl !== undefined ? { pushUrl: urls.pushUrl } : {})
  }));

  const lsFilesRes = await execReadOnlyCommand("git", ["ls-files", "-z"], { cwd: repoPath });
  commands.push(lsFilesRes.receipt);
  const trackedSensitiveFiles = lsFilesRes.receipt.exitCode === 0
    ? lsFilesRes.stdout
        .split("\0")
        .filter(Boolean)
        .filter((relPath) => isSensitiveFilename(relPath))
        .sort()
    : [];

  const endedMs = Date.now();
  return {
    status: statusRes.receipt.exitCode === 0 && lsFilesRes.receipt.exitCode === 0 ? "succeeded" : "failed",
    repoPath,
    startedAt,
    endedAt: new Date(endedMs).toISOString(),
    durationMs: endedMs - startedMs,
    isGitRepo: true,
    ...(branch !== undefined ? { branch } : {}),
    ...(headSha !== undefined ? { headSha } : {}),
    ...(isDirty !== undefined ? { isDirty } : {}),
    statusEntries,
    recentCommitCount: recentCommits.length,
    recentCommits,
    remotes,
    trackedSensitiveFiles,
    untrackedSensitiveFiles: untrackedSensitiveFiles.sort(),
    commands
  };
}

async function fileExists(candidate: string): Promise<boolean> {
  try {
    await readFile(candidate, { flag: "r" });
    return true;
  } catch {
    return false;
  }
}

/**
 * Runs real `npm audit --json` strictly read-only when package.json + npm lockfile exist.
 * Never runs `npm install` or `npm audit fix`.
 */
export async function runNpmAudit(rawRepoPath: string): Promise<NpmAuditResult> {
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  const repoPath = await validateTargetRepoPath(rawRepoPath);

  const hasPackageJson = await fileExists(path.join(repoPath, "package.json"));
  if (!hasPackageJson) {
    const endedMs = Date.now();
    return {
      status: "not_applicable",
      repoPath,
      startedAt,
      endedAt: new Date(endedMs).toISOString(),
      durationMs: endedMs - startedMs,
      hasPackageJson: false,
      reason: "No package.json found in target repository root.",
      advisories: []
    };
  }

  let lockfile: string | undefined;
  for (const candidate of ["package-lock.json", "npm-shrinkwrap.json"]) {
    if (await fileExists(path.join(repoPath, candidate))) {
      lockfile = candidate;
      break;
    }
  }

  if (!lockfile) {
    const endedMs = Date.now();
    return {
      status: "not_applicable",
      repoPath,
      startedAt,
      endedAt: new Date(endedMs).toISOString(),
      durationMs: endedMs - startedMs,
      hasPackageJson: true,
      reason: "No package-lock.json or npm-shrinkwrap.json found; skipping npm audit without modifying the target repository.",
      advisories: []
    };
  }

  const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
  const result = await execReadOnlyCommand(npmBin, ["audit", "--json", "--package-lock-only"], {
    cwd: repoPath,
    timeoutMs: 60_000
  });

  let parsed: Record<string, unknown> | undefined;
  const trimmedOut = result.stdout.trim();
  if (trimmedOut) {
    try {
      parsed = JSON.parse(trimmedOut) as Record<string, unknown>;
    } catch {
      parsed = undefined;
    }
  }

  const endedMs = Date.now();

  if (!parsed) {
    return {
      status: "failed",
      repoPath,
      startedAt,
      endedAt: new Date(endedMs).toISOString(),
      durationMs: endedMs - startedMs,
      hasPackageJson: true,
      lockfile,
      command: result.receipt,
      advisories: [],
      error: result.stderr.trim() || result.receipt.error || "npm audit did not return valid JSON output."
    };
  }

  const errObj = parsed.error as { summary?: string; code?: string } | undefined;
  if (errObj && !parsed.vulnerabilities) {
    return {
      status: "failed",
      repoPath,
      startedAt,
      endedAt: new Date(endedMs).toISOString(),
      durationMs: endedMs - startedMs,
      hasPackageJson: true,
      lockfile,
      command: result.receipt,
      advisories: [],
      error: redactText(errObj.summary ?? errObj.code ?? "npm audit returned an error payload.")
    };
  }

  const metadata = parsed.metadata as { vulnerabilities?: Record<string, number> } | undefined;
  const rawCounts = metadata?.vulnerabilities ?? {};
  const counts: NpmAuditVulnerabilityCounts = {
    info: Number(rawCounts.info ?? 0),
    low: Number(rawCounts.low ?? 0),
    moderate: Number(rawCounts.moderate ?? 0),
    high: Number(rawCounts.high ?? 0),
    critical: Number(rawCounts.critical ?? 0),
    total: Number(rawCounts.total ?? 0)
  };

  const advisories: NpmAuditAdvisory[] = [];
  const rawVulns = parsed.vulnerabilities as Record<string, Record<string, unknown>> | undefined;
  if (rawVulns && typeof rawVulns === "object") {
    for (const [pkg, entry] of Object.entries(rawVulns)) {
      const viaList = Array.isArray(entry.via)
        ? entry.via.map((item) => {
            if (typeof item === "string") return item;
            if (item && typeof item === "object" && "title" in item) {
              return String((item as { title: unknown }).title);
            }
            return "advisory";
          })
        : [];
      advisories.push({
        packageName: String(entry.name ?? pkg),
        severity: String(entry.severity ?? "unknown"),
        isDirect: Boolean(entry.isDirect),
        range: String(entry.range ?? ""),
        via: viaList,
        fixAvailable: Boolean(entry.fixAvailable)
      });
    }
  }

  return {
    // Note: npm audit exits with code 1 when vulnerabilities are found, which is a successful scan result.
    status: "succeeded",
    repoPath,
    startedAt,
    endedAt: new Date(endedMs).toISOString(),
    durationMs: endedMs - startedMs,
    hasPackageJson: true,
    lockfile,
    command: result.receipt,
    counts,
    advisories
  };
}

export function assembleStage1Report(
  targetRepoPath: string,
  inventory: RepoInventoryResult,
  git: GitAuditResult,
  npmAudit: NpmAuditResult
): Stage1AuditReport {
  const stepErrors: string[] = [];
  if (inventory.status === "failed" && inventory.error) {
    stepErrors.push(`repo_inventory: ${inventory.error}`);
  }
  if (git.status === "failed" && git.error) {
    stepErrors.push(`git_audit: ${git.error}`);
  }
  if (npmAudit.status === "failed" && npmAudit.error) {
    stepErrors.push(`npm_audit: ${npmAudit.error}`);
  }

  return {
    schemaVersion: "nightwatch.stage1-audit/v1",
    generatedAt: new Date().toISOString(),
    targetRepoPath,
    readOnly: true,
    targetMutated: false,
    remediation: STAGE1_REMEDIATION_STATUS,
    overallStatus: stepErrors.length > 0 ? "completed_with_errors" : "completed",
    inventory,
    git,
    npmAudit,
    summary: {
      fileCount: inventory.fileCount,
      isGitRepo: git.isGitRepo,
      isDirty: git.isDirty ?? null,
      trackedSensitiveFileCount: git.trackedSensitiveFiles.length,
      npmAuditStatus: npmAudit.status,
      npmVulnerabilityTotal: npmAudit.counts?.total ?? null,
      stepErrors
    }
  };
}

const repoPathInputSchema = jsonObjectSchema(
  {
    repoPath: "string"
  },
  {
    description: "Absolute path to a separate sample repository (read-only audit)."
  }
);

const assembleInputSchema = jsonObjectSchema(
  {
    repoPath: "string",
    inventory: { type: "object", additionalProperties: true },
    git: { type: "object", additionalProperties: true },
    npmAudit: { type: "object", additionalProperties: true }
  },
  {
    description: "Collected real outputs from Stage 1 read-only audit steps."
  }
);

export function createStage1AuditTools(): ToolDefinition[] {
  const repoInventoryTool = tool({
    name: "repo_inventory",
    description: "Collect a read-only filesystem inventory of the target repository.",
    inputSchema: repoPathInputSchema,
    annotations: {
      title: "Repository Inventory (Read-Only)",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Strictly read-only filesystem inspection outside NightWatch."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "nightwatch-stage1"
      }
    },
    async execute(input) {
      const repoPath = String((input as JsonObject).repoPath ?? "");
      const result = await scanRepoInventory(repoPath);
      return toJsonObject(result);
    }
  });

  const gitAuditTool = tool({
    name: "git_audit",
    description: "Run read-only Git checks on the target repository (branch, HEAD, status, remotes, tracked sensitive filenames).",
    inputSchema: repoPathInputSchema,
    annotations: {
      title: "Git Audit (Read-Only)",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Strictly read-only git commands via execFile."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "nightwatch-stage1"
      }
    },
    async execute(input) {
      const repoPath = String((input as JsonObject).repoPath ?? "");
      const result = await runGitAudit(repoPath);
      return toJsonObject(result);
    }
  });

  const npmAuditTool = tool({
    name: "npm_audit",
    description: "Run read-only npm audit --json --package-lock-only if package.json and lockfile exist.",
    inputSchema: repoPathInputSchema,
    annotations: {
      title: "npm Audit (Read-Only)",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Strictly read-only npm audit with no install or fix mutations."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "nightwatch-stage1"
      }
    },
    async execute(input) {
      const repoPath = String((input as JsonObject).repoPath ?? "");
      const result = await runNpmAudit(repoPath);
      return toJsonObject(result);
    }
  });

  const assembleTool = tool({
    name: "audit_report_assemble",
    description: "Assemble the real Stage 1 audit report with secret redaction and remediation explicitly disabled.",
    inputSchema: assembleInputSchema,
    annotations: {
      title: "Assemble Stage 1 Audit Report",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Pure deterministic report assembly."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "nightwatch-stage1"
      }
    },
    execute(input) {
      const raw = input as {
        repoPath: string;
        inventory: JsonValue;
        git: JsonValue;
        npmAudit: JsonValue;
      };
      const report = assembleStage1Report(
        String(raw.repoPath),
        raw.inventory as unknown as RepoInventoryResult,
        raw.git as unknown as GitAuditResult,
        raw.npmAudit as unknown as NpmAuditResult
      );
      return toJsonObject(report);
    }
  });

  return [
    repoInventoryTool as unknown as ToolDefinition,
    gitAuditTool as unknown as ToolDefinition,
    npmAuditTool as unknown as ToolDefinition,
    assembleTool as unknown as ToolDefinition
  ];
}
