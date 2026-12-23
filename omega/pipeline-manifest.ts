import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync
} from "node:fs";
import path from "node:path";
import type { JsonObject, JsonValue } from "@future-agi/omega-core";
import { redactJson, redactText } from "./security.js";

export const PIPELINE_MANIFEST_SCHEMA_VERSION = "nightwatch.pipeline-manifest/v1";
export const PIPELINE_MANIFESTS_SUBDIR = "pipelines";
export const PIPELINE_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/i;

const KNOWN_SECRET_ENV_KEYS = new Set([
  "SONARQUBE_TOKEN",
  "OMEGA_MODEL_API_KEY"
]);
const SECRET_ENV_KEY_PATTERN = /(?:_TOKEN|_API_KEY|_SECRET|_PASSWORD|_PRIVATE_KEY|_ACCESS_KEY|_CREDENTIAL)$/i;
const MIN_SECRET_ENV_VALUE_LENGTH = 6;
const VALID_ALERT_STATUSES = new Set<string>(["OK", "WARN", "ERROR", "NONE"]);

export type PipelineStageName = "stage1" | "stage2" | "stage3";
export type PipelineManifestStatus = "running" | "interrupted" | "failed" | "completed";
export type PipelineManifestStageStatus =
  | "not_run"
  | "running"
  | "completed"
  | "failed"
  | "interrupted";
export type PipelineStageFailureKind =
  | "terminal_tool_failure"
  | "runtime_error"
  | "interrupted"
  | "missing_evidence"
  | "no_checkpoint"
  | "run_id_mismatch";
export type PipelineSignalName = "SIGINT" | "SIGTERM";

export const STAGE_EXPECTED_WORKFLOW_ID: Readonly<Record<PipelineStageName, string>> = {
  stage1: "nightwatch-stage1-audit",
  stage2: "nightwatch-stage2-sonarqube",
  stage3: "nightwatch-stage3-risk-analyst"
};

export const STAGE_EXPECTED_REPORT_SCHEMA: Readonly<Record<PipelineStageName, string>> = {
  stage1: "nightwatch.stage1-audit/v1",
  stage2: "nightwatch.stage2-sonarqube/v1",
  stage3: "nightwatch.stage3-risk-analysis/v1"
};

export interface PipelineManifestConfig {
  readonly targetRepoPath: string;
  readonly sonarProjectKey: string;
  readonly sonarBranch: string;
  readonly ollamaModel: string;
  readonly storePath: string;
  readonly runsDir: string;
}

export interface PipelineInterruptionInfo {
  readonly requested: boolean;
  readonly signal: PipelineSignalName | null;
  readonly requestedAt: string | null;
  readonly note: string | null;
}

export interface PipelineStageAttempt {
  readonly runId: string | null;
  readonly recordStatus: string | null;
  readonly overallStatus: string | null;
  readonly evidenceFilePath: string | null;
  readonly startedAt: string | null;
  readonly endedAt: string | null;
  readonly failureKind: PipelineStageFailureKind | null;
  readonly error?: string;
}

export interface PipelineManifestStageEntry {
  readonly runId: string | null;
  readonly workflowId: string | null;
  readonly status: PipelineManifestStageStatus;
  readonly recordStatus: string | null;
  readonly overallStatus: string | null;
  readonly evidenceFilePath: string | null;
  readonly evidenceSha256?: string;
  readonly startedAt: string | null;
  readonly endedAt: string | null;
  readonly resumeCount: number;
  readonly retryCount: number;
  readonly resumedFromRunId?: string;
  readonly failureKind?: PipelineStageFailureKind;
  readonly previousAttempts?: readonly PipelineStageAttempt[];
  readonly error?: string;
}

export interface PipelineManifest {
  readonly schemaVersion: typeof PIPELINE_MANIFEST_SCHEMA_VERSION;
  readonly pipelineId: string;
  readonly status: PipelineManifestStatus;
  readonly config: PipelineManifestConfig;
  readonly currentStage: PipelineStageName | null;
  readonly failedStage: PipelineStageName | null;
  readonly error: string | null;
  readonly startedAt: string;
  readonly updatedAt: string;
  readonly endedAt: string | null;
  readonly interruption: PipelineInterruptionInfo | null;
  readonly remediation: {
    readonly enabled: false;
    readonly tirionInvoked: false;
    readonly reason: string;
  };
  readonly stages: {
    readonly stage1: PipelineManifestStageEntry;
    readonly stage2: PipelineManifestStageEntry;
    readonly stage3: PipelineManifestStageEntry;
  };
}

export type PipelineManifestErrorCode =
  | "invalid_pipeline_id"
  | "manifest_not_found"
  | "invalid_manifest"
  | "config_mismatch"
  | "missing_evidence"
  | "invalid_evidence"
  | "no_resumable_checkpoint"
  | "terminal_stage_failure"
  | "pipeline_locked"
  | "run_id_mismatch"
  | "manifest_write_failed";

export class PipelineManifestError extends Error {
  readonly code: PipelineManifestErrorCode;

  constructor(code: PipelineManifestErrorCode, message: string) {
    super(message);
    this.name = "PipelineManifestError";
    this.code = code;
  }
}

export interface PipelineLockHandle {
  readonly lockPath: string;
  readonly token: string;
  release(): void;
}

function collectSecretValues(env: NodeJS.ProcessEnv = process.env): string[] {
  const values = new Set<string>();
  for (const [key, rawValue] of Object.entries(env)) {
    if (!rawValue) continue;
    if (!KNOWN_SECRET_ENV_KEYS.has(key) && !SECRET_ENV_KEY_PATTERN.test(key)) continue;
    const trimmed = rawValue.trim();
    if (trimmed.length < MIN_SECRET_ENV_VALUE_LENGTH) continue;
    values.add(trimmed);
    const encoded = encodeURIComponent(trimmed);
    if (encoded !== trimmed && encoded.length >= MIN_SECRET_ENV_VALUE_LENGTH) {
      values.add(encoded);
    }
  }
  // Replace longest values first so substrings do not leave partial leaks.
  return [...values].sort((a, b) => b.length - a.length);
}

/**
 * Redacts both pattern-matched secrets (via Omega) and exact runtime values
 * of known secret environment variables such as SONARQUBE_TOKEN.
 */
export function redactTextWithEnv(text: string, env: NodeJS.ProcessEnv = process.env): string {
  let result = text;
  for (const secret of collectSecretValues(env)) {
    if (result.includes(secret)) {
      result = result.split(secret).join("[redacted]");
    }
  }
  return redactText(result);
}

function scrubJsonValueWithSecrets(value: JsonValue, secrets: readonly string[]): JsonValue {
  if (typeof value === "string") {
    let out = value;
    for (const secret of secrets) {
      if (out.includes(secret)) {
        out = out.split(secret).join("[redacted]");
      }
    }
    return out;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubJsonValueWithSecrets(item, secrets));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, JsonValue> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = scrubJsonValueWithSecrets(v, secrets);
    }
    return out;
  }
  return value;
}

export function redactJsonWithEnv<T extends JsonValue>(value: T, env: NodeJS.ProcessEnv = process.env): T {
  const secrets = collectSecretValues(env);
  const envScrubbed = secrets.length > 0 ? scrubJsonValueWithSecrets(value, secrets) : value;
  return redactJson(envScrubbed as T);
}

export function generatePipelineId(now: Date = new Date()): string {
  const stamp = now.toISOString().replace(/[:.]/g, "-");
  const suffix = randomBytes(4).toString("hex");
  return `pipeline_${stamp}_${suffix}`;
}

export function validatePipelineId(rawId: string): string {
  const trimmed = rawId.trim();
  if (!PIPELINE_ID_PATTERN.test(trimmed)) {
    throw new PipelineManifestError(
      "invalid_pipeline_id",
      `Invalid pipeline ID "${trimmed}". Use 1-128 alphanumeric, dot, underscore, or hyphen characters starting with an alphanumeric character.`
    );
  }
  return trimmed;
}

export function getPipelineManifestDir(runsDir: string): string {
  return path.join(path.resolve(runsDir), PIPELINE_MANIFESTS_SUBDIR);
}

export function getPipelineManifestPath(runsDir: string, pipelineId: string): string {
  const validId = validatePipelineId(pipelineId);
  const manifestDir = getPipelineManifestDir(runsDir);
  const fullPath = path.resolve(manifestDir, `${validId}.json`);
  const rel = path.relative(manifestDir, fullPath);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new PipelineManifestError(
      "invalid_pipeline_id",
      `Pipeline manifest path escapes manifest directory for ID "${validId}".`
    );
  }
  return fullPath;
}

export function computeFileSha256(filePath: string): string {
  const content = readFileSync(path.resolve(filePath));
  return createHash("sha256").update(content).digest("hex");
}

function ensureSecureDirectory(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
}

function bestEffortFsyncDir(dir: string): void {
  let dirFd: number | undefined;
  try {
    dirFd = openSync(dir, "r");
    fsyncSync(dirFd);
  } catch {
    // Best-effort: some filesystems do not support directory fsync.
  } finally {
    if (dirFd !== undefined) {
      try {
        closeSync(dirFd);
      } catch {
        // Ignore close error.
      }
    }
  }
}

export interface AcquirePipelineLockHooks {
  readonly writePayload?: (fd: number, payload: string) => void;
}

/**
 * Acquires an exclusive single-writer lock for a pipeline manifest.
 * Fails closed with `pipeline_locked` if another process already holds it.
 * Cleans up the lock file if initialization fails after this process created it.
 */
export function acquirePipelineLock(
  manifestPath: string,
  pipelineId: string,
  env: NodeJS.ProcessEnv = process.env,
  hooks?: AcquirePipelineLockHooks
): PipelineLockHandle {
  const resolvedManifest = path.resolve(manifestPath);
  const dir = path.dirname(resolvedManifest);
  const lockPath = `${resolvedManifest}.lock`;
  const token = randomBytes(12).toString("hex");

  ensureSecureDirectory(dir);

  let fd: number | undefined;
  let createdLock = false;
  try {
    fd = openSync(lockPath, "wx", 0o600);
    createdLock = true;
    const payload = JSON.stringify({
      pipelineId,
      pid: process.pid,
      token,
      acquiredAt: new Date().toISOString()
    }) + "\n";
    if (hooks?.writePayload) {
      hooks.writePayload(fd, payload);
    } else {
      writeFileSync(fd, payload, "utf8");
    }
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    bestEffortFsyncDir(dir);
  } catch (error) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore secondary close error.
      }
    }
    if (createdLock) {
      // Safe to remove because openSync(..., "wx") guarantees this process created the lock file.
      try {
        rmSync(lockPath, { force: true });
        bestEffortFsyncDir(dir);
      } catch {
        // Ignore cleanup failure.
      }
    }
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "EEXIST") {
      let holderDetail = "";
      try {
        const raw = readFileSync(lockPath, "utf8");
        const parsed = JSON.parse(raw) as { pid?: unknown; acquiredAt?: unknown };
        if (typeof parsed.pid === "number") {
          holderDetail = ` (pid=${parsed.pid}${typeof parsed.acquiredAt === "string" ? `, acquiredAt=${parsed.acquiredAt}` : ""})`;
        }
      } catch {
        // Ignore unreadable lock payload.
      }
      throw new PipelineManifestError(
        "pipeline_locked",
        `Pipeline "${pipelineId}" is already locked${holderDetail}: ${lockPath}`
      );
    }
    throw new PipelineManifestError(
      "manifest_write_failed",
      `Failed to acquire pipeline lock (${lockPath}): ${redactTextWithEnv(error instanceof Error ? error.message : String(error), env)}`
    );
  }

  let released = false;
  return {
    lockPath,
    token,
    release(): void {
      if (released) return;
      released = true;
      try {
        const raw = readFileSync(lockPath, "utf8");
        const parsed = JSON.parse(raw) as { token?: unknown };
        if (parsed.token !== token) {
          return;
        }
      } catch {
        // If lock disappeared or is unreadable, avoid removing an unknown lock.
        return;
      }
      try {
        rmSync(lockPath, { force: true });
        bestEffortFsyncDir(dir);
      } catch {
        // Best-effort cleanup.
      }
    }
  };
}

export function createEmptyManifestStageEntry(): PipelineManifestStageEntry {
  return {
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
  };
}

let tempCounter = 0;

/**
 * Persists a redacted pipeline manifest atomically via exclusive temp file (`wx`, 0o600),
 * write -> fsync -> close -> rename -> best-effort parent-dir fsync.
 */
export function writePipelineManifestAtomic(
  manifestPath: string,
  manifest: PipelineManifest,
  env: NodeJS.ProcessEnv = process.env
): void {
  const resolvedPath = path.resolve(manifestPath);
  const dir = path.dirname(resolvedPath);
  const updated: PipelineManifest = {
    ...manifest,
    updatedAt: new Date().toISOString(),
    ...(manifest.error !== null ? { error: redactTextWithEnv(manifest.error, env) } : {})
  };
  const redacted = redactJsonWithEnv(updated as unknown as JsonObject, env);
  const serialized = JSON.stringify(redacted, null, 2) + "\n";

  tempCounter += 1;
  const nonce = randomBytes(4).toString("hex");
  const tmpPath = `${resolvedPath}.${process.pid}.${tempCounter}.${nonce}.tmp`;

  let fd: number | undefined;
  try {
    ensureSecureDirectory(dir);
    fd = openSync(tmpPath, "wx", 0o600);
    writeFileSync(fd, serialized, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(tmpPath, resolvedPath);
    bestEffortFsyncDir(dir);
  } catch (error) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore secondary close failure.
      }
    }
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // Ignore cleanup failure.
    }
    throw new PipelineManifestError(
      "manifest_write_failed",
      `Failed to write pipeline manifest (${resolvedPath}): ${redactTextWithEnv(error instanceof Error ? error.message : String(error), env)}`
    );
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isSameOrInside(parentDir: string, candidate: string): boolean {
  const rel = path.relative(parentDir, candidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function safeRealpathOrResolve(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  try {
    return realpathSync(resolved);
  } catch {
    return resolved;
  }
}

const VALID_FAILURE_KINDS = new Set<string>([
  "terminal_tool_failure",
  "runtime_error",
  "interrupted",
  "missing_evidence",
  "no_checkpoint",
  "run_id_mismatch"
]);

function validateStageAttempt(raw: unknown, stageName: PipelineStageName): PipelineStageAttempt {
  if (!isPlainObject(raw)) {
    throw new PipelineManifestError("invalid_manifest", `Manifest stage "${stageName}" has invalid previousAttempts entry.`);
  }
  if (
    !isNullableString(raw.runId) ||
    !isNullableString(raw.recordStatus) ||
    !isNullableString(raw.overallStatus) ||
    !isNullableString(raw.evidenceFilePath) ||
    !isNullableString(raw.startedAt) ||
    !isNullableString(raw.endedAt)
  ) {
    throw new PipelineManifestError("invalid_manifest", `Manifest stage "${stageName}" has invalid previousAttempts field types.`);
  }
  if (raw.failureKind !== null && (typeof raw.failureKind !== "string" || !VALID_FAILURE_KINDS.has(raw.failureKind))) {
    throw new PipelineManifestError("invalid_manifest", `Manifest stage "${stageName}" has invalid previousAttempts failureKind.`);
  }
  if (raw.error !== undefined && typeof raw.error !== "string") {
    throw new PipelineManifestError("invalid_manifest", `Manifest stage "${stageName}" has invalid previousAttempts error.`);
  }
  return {
    runId: raw.runId,
    recordStatus: raw.recordStatus,
    overallStatus: raw.overallStatus,
    evidenceFilePath: raw.evidenceFilePath,
    startedAt: raw.startedAt,
    endedAt: raw.endedAt,
    failureKind: raw.failureKind as PipelineStageFailureKind | null,
    ...(raw.error !== undefined ? { error: raw.error } : {})
  };
}

function validateStageEntry(
  stageName: PipelineStageName,
  raw: unknown
): PipelineManifestStageEntry {
  if (!isPlainObject(raw)) {
    throw new PipelineManifestError("invalid_manifest", `Manifest stage "${stageName}" must be an object.`);
  }
  const validStatuses = new Set<string>(["not_run", "running", "completed", "failed", "interrupted"]);
  if (typeof raw.status !== "string" || !validStatuses.has(raw.status)) {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Manifest stage "${stageName}" has invalid status "${String(raw.status)}".`
    );
  }
  if (
    !isNullableString(raw.runId) ||
    !isNullableString(raw.workflowId) ||
    !isNullableString(raw.recordStatus) ||
    !isNullableString(raw.overallStatus) ||
    !isNullableString(raw.evidenceFilePath) ||
    !isNullableString(raw.startedAt) ||
    !isNullableString(raw.endedAt)
  ) {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Manifest stage "${stageName}" has invalid field types.`
    );
  }
  if (raw.evidenceSha256 !== undefined) {
    if (typeof raw.evidenceSha256 !== "string" || !SHA256_HEX_PATTERN.test(raw.evidenceSha256)) {
      throw new PipelineManifestError(
        "invalid_manifest",
        `Manifest stage "${stageName}" has invalid evidenceSha256.`
      );
    }
  }
  if (typeof raw.resumeCount !== "number" || !Number.isInteger(raw.resumeCount) || raw.resumeCount < 0) {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Manifest stage "${stageName}" has invalid resumeCount.`
    );
  }
  const retryCount = raw.retryCount === undefined ? 0 : raw.retryCount;
  if (typeof retryCount !== "number" || !Number.isInteger(retryCount) || retryCount < 0) {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Manifest stage "${stageName}" has invalid retryCount.`
    );
  }
  if (raw.resumedFromRunId !== undefined && typeof raw.resumedFromRunId !== "string") {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Manifest stage "${stageName}" has invalid resumedFromRunId.`
    );
  }
  if (raw.failureKind !== undefined) {
    if (typeof raw.failureKind !== "string" || !VALID_FAILURE_KINDS.has(raw.failureKind)) {
      throw new PipelineManifestError(
        "invalid_manifest",
        `Manifest stage "${stageName}" has invalid failureKind.`
      );
    }
  }
  let previousAttempts: PipelineStageAttempt[] | undefined;
  if (raw.previousAttempts !== undefined) {
    if (!Array.isArray(raw.previousAttempts)) {
      throw new PipelineManifestError(
        "invalid_manifest",
        `Manifest stage "${stageName}" previousAttempts must be an array.`
      );
    }
    previousAttempts = raw.previousAttempts.map((item) => validateStageAttempt(item, stageName));
  }
  if (raw.error !== undefined && typeof raw.error !== "string") {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Manifest stage "${stageName}" has invalid error field.`
    );
  }
  return {
    runId: raw.runId,
    workflowId: raw.workflowId,
    status: raw.status as PipelineManifestStageStatus,
    recordStatus: raw.recordStatus,
    overallStatus: raw.overallStatus,
    evidenceFilePath: raw.evidenceFilePath,
    ...(raw.evidenceSha256 !== undefined ? { evidenceSha256: raw.evidenceSha256.toLowerCase() } : {}),
    startedAt: raw.startedAt,
    endedAt: raw.endedAt,
    resumeCount: raw.resumeCount,
    retryCount,
    ...(raw.resumedFromRunId !== undefined ? { resumedFromRunId: raw.resumedFromRunId } : {}),
    ...(raw.failureKind !== undefined ? { failureKind: raw.failureKind as PipelineStageFailureKind } : {}),
    ...(previousAttempts !== undefined ? { previousAttempts } : {}),
    ...(raw.error !== undefined ? { error: raw.error } : {})
  };
}

export function loadPipelineManifest(
  runsDir: string,
  pipelineId: string,
  env: NodeJS.ProcessEnv = process.env
): {
  readonly manifestPath: string;
  readonly manifest: PipelineManifest;
} {
  const validId = validatePipelineId(pipelineId);
  const manifestPath = getPipelineManifestPath(runsDir, validId);
  let rawText: string;
  try {
    rawText = readFileSync(manifestPath, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT") {
      throw new PipelineManifestError(
        "manifest_not_found",
        `Pipeline manifest not found for ID "${validId}" at ${manifestPath}.`
      );
    }
    throw new PipelineManifestError(
      "invalid_manifest",
      `Failed to read pipeline manifest (${manifestPath}): ${redactTextWithEnv(error instanceof Error ? error.message : String(error), env)}`
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Pipeline manifest is not valid JSON: ${manifestPath}`
    );
  }

  if (!isPlainObject(parsed)) {
    throw new PipelineManifestError("invalid_manifest", "Pipeline manifest must be a JSON object.");
  }
  if (parsed.schemaVersion !== PIPELINE_MANIFEST_SCHEMA_VERSION) {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Unsupported pipeline manifest schemaVersion "${String(parsed.schemaVersion)}"; expected "${PIPELINE_MANIFEST_SCHEMA_VERSION}".`
    );
  }
  if (parsed.pipelineId !== validId) {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Manifest pipelineId "${String(parsed.pipelineId)}" does not match requested "${validId}".`
    );
  }
  const validManifestStatuses = new Set<string>(["running", "interrupted", "failed", "completed"]);
  if (typeof parsed.status !== "string" || !validManifestStatuses.has(parsed.status)) {
    throw new PipelineManifestError(
      "invalid_manifest",
      `Invalid pipeline manifest status "${String(parsed.status)}".`
    );
  }

  if (!isPlainObject(parsed.config)) {
    throw new PipelineManifestError("invalid_manifest", "Pipeline manifest is missing config object.");
  }
  const cfg = parsed.config;
  if (
    typeof cfg.targetRepoPath !== "string" || !cfg.targetRepoPath.trim() ||
    typeof cfg.sonarProjectKey !== "string" || !cfg.sonarProjectKey.trim() ||
    typeof cfg.sonarBranch !== "string" || !cfg.sonarBranch.trim() ||
    typeof cfg.ollamaModel !== "string" || !cfg.ollamaModel.trim() ||
    typeof cfg.storePath !== "string" || !cfg.storePath.trim() ||
    typeof cfg.runsDir !== "string" || !cfg.runsDir.trim()
  ) {
    throw new PipelineManifestError("invalid_manifest", "Pipeline manifest config is incomplete or invalid.");
  }

  const validStageOrNull = (val: unknown): PipelineStageName | null => {
    if (val === null) return null;
    if (val === "stage1" || val === "stage2" || val === "stage3") return val;
    throw new PipelineManifestError("invalid_manifest", `Invalid stage name "${String(val)}" in manifest.`);
  };

  if (typeof parsed.startedAt !== "string" || typeof parsed.updatedAt !== "string" || !isNullableString(parsed.endedAt)) {
    throw new PipelineManifestError("invalid_manifest", "Pipeline manifest timestamps are invalid.");
  }
  if (!isNullableString(parsed.error)) {
    throw new PipelineManifestError("invalid_manifest", "Pipeline manifest error field must be string or null.");
  }

  let interruption: PipelineInterruptionInfo | null = null;
  if (parsed.interruption !== null && parsed.interruption !== undefined) {
    if (!isPlainObject(parsed.interruption) || typeof parsed.interruption.requested !== "boolean") {
      throw new PipelineManifestError("invalid_manifest", "Pipeline manifest interruption field is invalid.");
    }
    const signal = parsed.interruption.signal;
    if (signal !== null && signal !== "SIGINT" && signal !== "SIGTERM") {
      throw new PipelineManifestError("invalid_manifest", "Pipeline manifest interruption signal is invalid.");
    }
    if (!isNullableString(parsed.interruption.requestedAt) || !isNullableString(parsed.interruption.note)) {
      throw new PipelineManifestError("invalid_manifest", "Pipeline manifest interruption metadata is invalid.");
    }
    interruption = {
      requested: parsed.interruption.requested,
      signal,
      requestedAt: parsed.interruption.requestedAt,
      note: parsed.interruption.note
    };
  }

  if (!isPlainObject(parsed.remediation) || parsed.remediation.enabled !== false || parsed.remediation.tirionInvoked !== false) {
    throw new PipelineManifestError(
      "invalid_manifest",
      "Pipeline manifest remediation policy is missing or invalid (must remain disabled)."
    );
  }
  if (!isPlainObject(parsed.stages)) {
    throw new PipelineManifestError("invalid_manifest", "Pipeline manifest is missing stages object.");
  }

  const manifest: PipelineManifest = {
    schemaVersion: PIPELINE_MANIFEST_SCHEMA_VERSION,
    pipelineId: validId,
    status: parsed.status as PipelineManifestStatus,
    config: {
      targetRepoPath: cfg.targetRepoPath,
      sonarProjectKey: cfg.sonarProjectKey,
      sonarBranch: cfg.sonarBranch,
      ollamaModel: cfg.ollamaModel,
      storePath: cfg.storePath,
      runsDir: cfg.runsDir
    },
    currentStage: validStageOrNull(parsed.currentStage),
    failedStage: validStageOrNull(parsed.failedStage),
    error: parsed.error,
    startedAt: parsed.startedAt,
    updatedAt: parsed.updatedAt,
    endedAt: parsed.endedAt,
    interruption,
    remediation: {
      enabled: false,
      tirionInvoked: false,
      reason:
        typeof parsed.remediation.reason === "string"
          ? parsed.remediation.reason
          : "Tirion remediation, automatic fixes, and source modifications are disabled in the integrated Stage 1-3 pipeline."
    },
    stages: {
      stage1: validateStageEntry("stage1", parsed.stages.stage1),
      stage2: validateStageEntry("stage2", parsed.stages.stage2),
      stage3: validateStageEntry("stage3", parsed.stages.stage3)
    }
  };

  return { manifestPath, manifest };
}

export function verifyManifestConfigMatches(
  manifestConfig: PipelineManifestConfig,
  overrides: Partial<PipelineManifestConfig>
): void {
  const checks: Array<{ key: keyof PipelineManifestConfig; expected: string; actual: string }> = [];

  if (overrides.targetRepoPath !== undefined) {
    checks.push({
      key: "targetRepoPath",
      expected: path.resolve(manifestConfig.targetRepoPath),
      actual: path.resolve(overrides.targetRepoPath)
    });
  }
  if (overrides.sonarProjectKey !== undefined) {
    checks.push({
      key: "sonarProjectKey",
      expected: manifestConfig.sonarProjectKey,
      actual: overrides.sonarProjectKey
    });
  }
  if (overrides.sonarBranch !== undefined) {
    checks.push({
      key: "sonarBranch",
      expected: manifestConfig.sonarBranch,
      actual: overrides.sonarBranch
    });
  }
  if (overrides.ollamaModel !== undefined) {
    checks.push({
      key: "ollamaModel",
      expected: manifestConfig.ollamaModel,
      actual: overrides.ollamaModel
    });
  }
  if (overrides.storePath !== undefined) {
    checks.push({
      key: "storePath",
      expected: path.resolve(manifestConfig.storePath),
      actual: path.resolve(overrides.storePath)
    });
  }
  if (overrides.runsDir !== undefined) {
    checks.push({
      key: "runsDir",
      expected: path.resolve(manifestConfig.runsDir),
      actual: path.resolve(overrides.runsDir)
    });
  }

  for (const check of checks) {
    if (check.expected !== check.actual) {
      throw new PipelineManifestError(
        "config_mismatch",
        `Configuration mismatch on resume for "${check.key}": manifest has "${check.expected}", requested "${check.actual}".`
      );
    }
  }
}

/**
 * Verifies that a stage recorded as `completed` in the manifest still has a readable,
 * schema-valid, complete, unmodified evidence file inside `config.runsDir` matching
 * its recorded run ID, workflow ID, SHA-256 (when recorded), and target identity.
 */
export function verifyCompletedStageEvidence(
  stageName: PipelineStageName,
  entry: PipelineManifestStageEntry,
  config: PipelineManifestConfig
): Record<string, unknown> {
  if (!entry.runId || !entry.evidenceFilePath) {
    throw new PipelineManifestError(
      "missing_evidence",
      `Completed stage "${stageName}" is missing runId or evidenceFilePath in manifest.`
    );
  }

  const canonicalRunsDir = safeRealpathOrResolve(config.runsDir);
  const resolvedEvidencePath = path.resolve(entry.evidenceFilePath);
  if (!isSameOrInside(path.resolve(config.runsDir), resolvedEvidencePath)) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file path for completed stage "${stageName}" escapes runsDir (${config.runsDir}): ${resolvedEvidencePath}`
    );
  }

  let canonicalEvidencePath: string;
  try {
    canonicalEvidencePath = realpathSync(resolvedEvidencePath);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    throw new PipelineManifestError(
      "missing_evidence",
      `Evidence file for completed stage "${stageName}" is missing or unreadable (${code ?? "error"}): ${resolvedEvidencePath}`
    );
  }

  if (!isSameOrInside(canonicalRunsDir, canonicalEvidencePath)) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file symlink for completed stage "${stageName}" escapes runsDir (${canonicalRunsDir}): ${canonicalEvidencePath}`
    );
  }

  let rawBuffer: Buffer;
  try {
    rawBuffer = readFileSync(canonicalEvidencePath);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    throw new PipelineManifestError(
      "missing_evidence",
      `Evidence file for completed stage "${stageName}" is missing or unreadable (${code ?? "error"}): ${canonicalEvidencePath}`
    );
  }

  if (!entry.evidenceSha256 || !SHA256_HEX_PATTERN.test(entry.evidenceSha256)) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Completed stage "${stageName}" manifest entry is missing required evidenceSha256 digest (legacy or tampered manifest). Refusing to skip unverified evidence.`
    );
  }

  const actualSha = createHash("sha256").update(rawBuffer).digest("hex");
  if (actualSha.toLowerCase() !== entry.evidenceSha256.toLowerCase()) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file SHA-256 mismatch for completed stage "${stageName}": manifest has ${entry.evidenceSha256}, file has ${actualSha}.`
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBuffer.toString("utf8"));
  } catch {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file for completed stage "${stageName}" is not valid JSON: ${canonicalEvidencePath}`
    );
  }

  if (!isPlainObject(parsed)) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file for completed stage "${stageName}" must be a JSON object: ${canonicalEvidencePath}`
    );
  }

  if (parsed.schemaVersion !== "nightwatch.run-evidence/v1") {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file for "${stageName}" has unexpected schemaVersion "${String(parsed.schemaVersion)}".`
    );
  }

  if (parsed.runId !== entry.runId) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file runId "${String(parsed.runId)}" does not match manifest runId "${entry.runId}" for "${stageName}".`
    );
  }

  const expectedWorkflowId = STAGE_EXPECTED_WORKFLOW_ID[stageName];
  if (parsed.workflowId !== expectedWorkflowId) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file workflowId "${String(parsed.workflowId)}" does not match "${expectedWorkflowId}" for "${stageName}".`
    );
  }

  if (parsed.status !== "succeeded") {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file status for completed stage "${stageName}" is "${String(parsed.status)}", expected "succeeded".`
    );
  }

  const report = parsed.report;
  const expectedReportSchema = STAGE_EXPECTED_REPORT_SCHEMA[stageName];
  if (!isPlainObject(report) || report.schemaVersion !== expectedReportSchema) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file report for "${stageName}" is missing or does not match "${expectedReportSchema}".`
    );
  }

  if (report.overallStatus !== "completed") {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file report for "${stageName}" has overallStatus "${String(report.overallStatus)}", expected "completed".`
    );
  }

  const summary = report.summary;
  if (!isPlainObject(summary) || !Array.isArray(summary.stepErrors)) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file report for "${stageName}" is missing summary.stepErrors array.`
    );
  }
  if (summary.stepErrors.length > 0) {
    throw new PipelineManifestError(
      "invalid_evidence",
      `Evidence file report for "${stageName}" contains step errors.`
    );
  }

  if (stageName === "stage1") {
    if (typeof report.targetRepoPath !== "string" || !report.targetRepoPath.trim()) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 1 evidence file (${canonicalEvidencePath}) is missing targetRepoPath.`
      );
    }
    const evidenceRepo = safeRealpathOrResolve(report.targetRepoPath);
    const configRepo = safeRealpathOrResolve(config.targetRepoPath);
    if (evidenceRepo !== configRepo) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 1 evidence targetRepoPath "${evidenceRepo}" does not match manifest "${configRepo}".`
      );
    }
  } else if (stageName === "stage2") {
    if (report.projectKey !== config.sonarProjectKey) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 2 evidence projectKey "${String(report.projectKey)}" does not match manifest "${config.sonarProjectKey}".`
      );
    }
    const issues = report.issues;
    const qualityGate = report.qualityGate;
    if (!isPlainObject(issues) || issues.status !== "succeeded" || issues.truncated === true || !Array.isArray(issues.findings)) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 2 evidence file (${canonicalEvidencePath}) has incomplete or truncated issues data.`
      );
    }
    if (!isPlainObject(qualityGate) || qualityGate.status !== "succeeded") {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 2 evidence file (${canonicalEvidencePath}) has incomplete Quality Gate data.`
      );
    }
    if (typeof qualityGate.alertStatus !== "string" || !VALID_ALERT_STATUSES.has(qualityGate.alertStatus)) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 2 evidence file (${canonicalEvidencePath}) has invalid or missing qualityGate.alertStatus "${String(qualityGate.alertStatus)}".`
      );
    }
    if (typeof summary.openIssueCount !== "number" || summary.openIssueCount !== issues.findings.length) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 2 evidence file (${canonicalEvidencePath}) summary.openIssueCount (${String(summary.openIssueCount)}) does not match issues.findings.length (${issues.findings.length}).`
      );
    }
  } else if (stageName === "stage3") {
    if (report.projectKey !== config.sonarProjectKey) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 3 evidence projectKey "${String(report.projectKey)}" does not match manifest "${config.sonarProjectKey}".`
      );
    }
    if (typeof summary.failedCount !== "number" || summary.failedCount !== 0) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 3 evidence file (${canonicalEvidencePath}) has non-zero or missing summary.failedCount.`
      );
    }
    if (typeof summary.missingOrMismatchedCount !== "number" || summary.missingOrMismatchedCount !== 0) {
      throw new PipelineManifestError(
        "invalid_evidence",
        `Stage 3 evidence file (${canonicalEvidencePath}) has non-zero or missing summary.missingOrMismatchedCount.`
      );
    }
  }

  return parsed;
}
