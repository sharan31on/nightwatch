import { createHash, timingSafeEqual } from "node:crypto";
import { lstat, realpath } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { SonarQubeFinding } from "./sonarqube-types.js";
import type {
  ApprovalBinding,
  SandboxCheckResult,
  Stage4ErrorCode
} from "./remediation-types.js";
import {
  DEFAULT_ALLOWED_PATH_PREFIXES
} from "./remediation-types.js";
import {
  getCanonicalNightWatchRoot,
  isPathInsideRoot,
  isSensitiveFilename
} from "./security.js";

export class RemediationGuardError extends Error {
  readonly code: Stage4ErrorCode;

  constructor(code: Stage4ErrorCode, message: string) {
    super(message);
    this.name = "RemediationGuardError";
    this.code = code;
  }
}

export const DEFAULT_CLONE_ROOT = path.join(
  os.homedir(),
  ".local",
  "share",
  "nightwatch",
  "clones"
);

export const SAFE_CLONE_BASENAME_PATTERN = /^nw-clone-[a-z0-9][a-z0-9-]{3,80}$/;

const FORBIDDEN_PATH_PATTERNS: readonly RegExp[] = [
  /(^|\/)\.git(\/|$)/i,
  /(^|\/)\.github(\/|$)/i,
  /(^|\/)\.tirion(\/|$)/i,
  /(^|\/)\.omega(\/|$)/i,
  /(^|\/)node_modules(\/|$)/i
];

export function computeSha256(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function sha256Equal(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(normA) || !/^[a-f0-9]{64}$/.test(normB)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(normA, "hex"), Buffer.from(normB, "hex"));
}

function sha1Or256Equal(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (normA.length !== normB.length) return false;
  if (!/^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(normA)) return false;
  return timingSafeEqual(Buffer.from(normA, "hex"), Buffer.from(normB, "hex"));
}

/**
 * Validates that explicit Stage 2 finding keys are non-empty, unique, and exist verbatim
 * in the authoritative Stage 2 report. Never invents or fuzzy-matches keys.
 */
export function validateExplicitFindingSelection(
  authoritativeFindings: readonly SonarQubeFinding[],
  requestedKeys: readonly string[]
): readonly SonarQubeFinding[] {
  if (!Array.isArray(requestedKeys) || requestedKeys.length === 0) {
    throw new RemediationGuardError(
      "invalid_finding_selection",
      "At least one explicit Stage 2 finding key must be provided."
    );
  }

  const byKey = new Map<string, SonarQubeFinding>();
  for (const f of authoritativeFindings) {
    if (typeof f.key === "string" && f.key.trim().length > 0) {
      byKey.set(f.key.trim(), f);
    }
  }

  const seen = new Set<string>();
  const selected: SonarQubeFinding[] = [];
  for (const rawKey of requestedKeys) {
    const key = typeof rawKey === "string" ? rawKey.trim() : "";
    if (!key) {
      throw new RemediationGuardError(
        "invalid_finding_selection",
        "Finding key selection must not contain empty values."
      );
    }
    if (seen.has(key)) {
      throw new RemediationGuardError(
        "invalid_finding_selection",
        `Duplicate finding key in remediation selection: ${key}`
      );
    }
    const found = byKey.get(key);
    if (!found) {
      throw new RemediationGuardError(
        "invalid_finding_selection",
        `Requested finding key "${key}" does not exist verbatim in the authoritative Stage 2 report.`
      );
    }
    seen.add(key);
    selected.push(JSON.parse(JSON.stringify(found)) as SonarQubeFinding);
  }

  return selected;
}

/**
 * Validates that `cloneRoot` is strictly outside both NightWatch and the target repository.
 * Resolves existing ancestors via realpath to defend against symlink traversal.
 */
export async function validateCloneRootPath(
  rawCloneRoot: string,
  canonicalTargetRepoPath: string
): Promise<string> {
  const trimmed = rawCloneRoot.trim();
  if (!trimmed) {
    throw new RemediationGuardError("clone_root_invalid", "cloneRoot must be a non-empty directory path.");
  }

  const resolved = path.resolve(trimmed);
  let canonicalCandidate = resolved;
  let probe = resolved;
  const missingTail: string[] = [];
  while (true) {
    try {
      const real = await realpath(probe);
      canonicalCandidate = missingTail.length > 0 ? path.join(real, ...missingTail.reverse()) : real;
      break;
    } catch {
      const parent = path.dirname(probe);
      if (parent === probe) break;
      missingTail.push(path.basename(probe));
      probe = parent;
    }
  }

  const nightWatchRoot = await getCanonicalNightWatchRoot();
  if (isPathInsideRoot(nightWatchRoot, canonicalCandidate) || isPathInsideRoot(canonicalCandidate, nightWatchRoot)) {
    throw new RemediationGuardError(
      "clone_root_invalid",
      `Clone root (${canonicalCandidate}) must not be inside or contain NightWatch (${nightWatchRoot}).`
    );
  }

  if (
    isPathInsideRoot(canonicalTargetRepoPath, canonicalCandidate) ||
    isPathInsideRoot(canonicalCandidate, canonicalTargetRepoPath)
  ) {
    throw new RemediationGuardError(
      "clone_root_invalid",
      `Clone root (${canonicalCandidate}) must not be inside or contain the target repository (${canonicalTargetRepoPath}).`
    );
  }

  return canonicalCandidate;
}

/**
 * Verifies a clone directory path is strictly a real child directory inside `canonicalCloneRoot`
 * (never a symlink, never equal to `cloneRoot`, and matches the safe basename pattern).
 */
export async function assertSafeClonePathForCleanup(
  canonicalCloneRoot: string,
  candidateClonePath: string
): Promise<string> {
  const trimmed = candidateClonePath.trim();
  if (!trimmed) {
    throw new RemediationGuardError("cleanup_path_escape_blocked", "Clone path is empty.");
  }

  const resolvedRoot = await realpath(path.resolve(canonicalCloneRoot));
  const resolvedCandidate = path.resolve(trimmed);
  const baseName = path.basename(resolvedCandidate);

  if (!SAFE_CLONE_BASENAME_PATTERN.test(baseName)) {
    throw new RemediationGuardError(
      "cleanup_path_escape_blocked",
      `Refusing to clean up path with unexpected basename "${baseName}".`
    );
  }

  const statInfo = await lstat(resolvedCandidate);
  if (statInfo.isSymbolicLink() || !statInfo.isDirectory()) {
    throw new RemediationGuardError(
      "cleanup_path_escape_blocked",
      `Refusing to clean up non-directory or symlink path: ${resolvedCandidate}`
    );
  }

  const realCandidate = await realpath(resolvedCandidate);
  if (realCandidate === resolvedRoot || !isPathInsideRoot(resolvedRoot, realCandidate)) {
    throw new RemediationGuardError(
      "cleanup_path_escape_blocked",
      `Refusing to clean up path outside clone root (${resolvedRoot}): ${realCandidate}`
    );
  }

  const rel = path.relative(resolvedRoot, realCandidate);
  if (!rel || rel.includes(path.sep)) {
    throw new RemediationGuardError(
      "cleanup_path_escape_blocked",
      `Refusing to clean up nested or non-direct child path: ${realCandidate}`
    );
  }

  return realCandidate;
}

/**
 * Fail-closed sandbox policy check. Best-effort and off modes are never allowed.
 * There is no CLI flag or environment variable override for this gate.
 */
export function assertSandboxAvailable(result: SandboxCheckResult): void {
  if (!result.available || result.mode !== "required") {
    throw new RemediationGuardError(
      "sandbox_unavailable",
      `Verified OS-level isolation is unavailable: ${result.reason}`
    );
  }
}

export interface NormalizedDiffEntry {
  readonly status: string;
  readonly path: string;
}

export interface DiffScopeValidationResult {
  readonly changedFiles: readonly string[];
  readonly untrackedNewFiles: readonly string[];
}

function normalizePosixPath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "");
}

/**
 * Checks whether a relative POSIX path matches any allowed prefix (default: `src/`, `tests/`).
 */
export function isPathAllowed(
  relPosixPath: string,
  allowedPrefixes: readonly string[] = DEFAULT_ALLOWED_PATH_PREFIXES
): boolean {
  const normalized = normalizePosixPath(relPosixPath);
  if (!normalized || normalized.startsWith("/") || normalized.split("/").includes("..")) {
    return false;
  }
  return allowedPrefixes.some((prefix) => {
    const cleanPrefix = normalizePosixPath(prefix).replace(/\/+$/, "") + "/";
    return normalized.startsWith(cleanPrefix);
  });
}

/**
 * Strictly validates clone status entries, diff file modes (rejecting symlinks/submodules),
 * binary markers, sensitive filenames, forbidden directories, and allowed path prefixes.
 */
export function validateDiffScope(params: {
  readonly statusLines: readonly string[];
  readonly diffRawLines: readonly string[];
  readonly diffNumstatLines: readonly string[];
  readonly allowedPathPrefixes?: readonly string[];
}): DiffScopeValidationResult {
  const allowedPrefixes = params.allowedPathPrefixes ?? DEFAULT_ALLOWED_PATH_PREFIXES;
  const changedSet = new Set<string>();
  const untrackedNewFiles: string[] = [];

  for (const rawLine of params.statusLines) {
    if (!rawLine || rawLine.length < 4) continue;
    const xy = rawLine.slice(0, 2);
    let filePart = rawLine.slice(3).trim();
    if (filePart.includes(" -> ")) {
      const parts = filePart.split(" -> ");
      const oldPath = normalizePosixPath(parts[0]);
      filePart = normalizePosixPath(parts[1]);
      checkSinglePath(oldPath, allowedPrefixes);
      changedSet.add(oldPath);
    } else {
      filePart = normalizePosixPath(filePart);
    }

    if (filePart.startsWith("\"") && filePart.endsWith("\"")) {
      filePart = filePart.slice(1, -1);
    }
    checkSinglePath(filePart, allowedPrefixes);
    changedSet.add(filePart);

    if (xy === "??") {
      untrackedNewFiles.push(filePart);
    }
  }

  for (const line of params.diffRawLines) {
    // Format from `git diff --raw`: :<oldmode> <newmode> <oldsha> <newsha> <status>\t<path>
    const match = /^:(\d{6})\s+(\d{6})\s+[0-9a-f]+\s+[0-9a-f]+\s+([A-Z]\d*)\t(.+)$/i.exec(line);
    if (!match) continue;
    const [, oldMode, newMode, , pathSpec] = match;
    if (oldMode === "120000" || newMode === "120000") {
      throw new RemediationGuardError(
        "binary_or_symlink_change",
        `Symlink modification is forbidden in remediation patch: ${pathSpec}`
      );
    }
    if (oldMode === "160000" || newMode === "160000") {
      throw new RemediationGuardError(
        "binary_or_symlink_change",
        `Submodule modification is forbidden in remediation patch: ${pathSpec}`
      );
    }
    for (const p of pathSpec.split("\t")) {
      const norm = normalizePosixPath(p);
      checkSinglePath(norm, allowedPrefixes);
      changedSet.add(norm);
    }
  }

  for (const line of params.diffNumstatLines) {
    // Format: <added>\t<deleted>\t<path> — binary files use "-\t-\t<path>".
    if (line.startsWith("-\t-\t")) {
      const binPath = line.slice(4).trim();
      throw new RemediationGuardError(
        "binary_or_symlink_change",
        `Binary file change is forbidden in remediation patch: ${binPath}`
      );
    }
  }

  if (changedSet.size === 0) {
    throw new RemediationGuardError("empty_diff", "No file changes were produced inside the isolated clone.");
  }

  return {
    changedFiles: [...changedSet].sort(),
    untrackedNewFiles: [...untrackedNewFiles].sort()
  };
}

function checkSinglePath(relPosixPath: string, allowedPrefixes: readonly string[]): void {
  if (!relPosixPath || relPosixPath.startsWith("/") || relPosixPath.split("/").includes("..")) {
    throw new RemediationGuardError(
      "forbidden_path_modified",
      `Path escapes repository root: ${relPosixPath}`
    );
  }
  if (FORBIDDEN_PATH_PATTERNS.some((pattern) => pattern.test(relPosixPath))) {
    throw new RemediationGuardError(
      "forbidden_path_modified",
      `Modification of protected path is forbidden: ${relPosixPath}`
    );
  }
  if (isSensitiveFilename(relPosixPath)) {
    throw new RemediationGuardError(
      "sensitive_file_modified",
      `Modification of sensitive file is forbidden: ${relPosixPath}`
    );
  }
  if (!isPathAllowed(relPosixPath, allowedPrefixes)) {
    throw new RemediationGuardError(
      "forbidden_path_modified",
      `Modified path "${relPosixPath}" is outside allowed prefixes (${allowedPrefixes.join(", ")}).`
    );
  }
}

/**
 * Verifies an approval decision is explicitly bound to both the expected `baseSha`
 * and `patchSha256`. Rejects missing or mismatched bindings fail-closed.
 */
export function assertApprovalBindingMatches(params: {
  readonly approval: ApprovalBinding;
  readonly expectedBaseSha: string;
  readonly expectedPatchSha256: string;
}): void {
  if (params.approval.decision !== "approve") {
    throw new RemediationGuardError(
      "approval_binding_mismatch",
      `Expected approval decision "approve", received "${params.approval.decision}".`
    );
  }
  if (!params.approval.approvedBaseSha || !sha1Or256Equal(params.approval.approvedBaseSha, params.expectedBaseSha)) {
    throw new RemediationGuardError(
      "approval_binding_mismatch",
      `Approval baseSha does not match checkpointed baseSha (${params.expectedBaseSha}).`
    );
  }
  if (
    !params.approval.approvedPatchSha256 ||
    !sha256Equal(params.approval.approvedPatchSha256, params.expectedPatchSha256)
  ) {
    throw new RemediationGuardError(
      "approval_binding_mismatch",
      `Approval patchSha256 does not match checkpointed patchSha256 (${params.expectedPatchSha256}).`
    );
  }
}
