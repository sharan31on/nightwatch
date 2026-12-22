import { execFile } from "node:child_process";
import { realpath, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  redactSecretsInJsonValue,
  redactSecretsInText,
  type JsonValue
} from "@future-agi/omega-core";
import type { CommandReceipt } from "./types.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
export const NIGHTWATCH_ROOT = path.resolve(THIS_DIR, "..");

const ALLOWED_ENV_KEYS = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "LANG",
  "LC_ALL",
  "TMPDIR",
  "TMP",
  "TEMP",
  "SystemRoot",
  "WINDIR",
  "PATHEXT",
  "APPDATA",
  "LOCALAPPDATA",
  "USERPROFILE"
] as const;

export const SENSITIVE_FILENAME_PATTERNS: readonly RegExp[] = [
  /(^|\/)\.env($|\.(?!example$|sample$|template$))/i,
  /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i,
  /\.(pem|key|p12|pfx|jks|keystore)$/i,
  /(^|\/)\.netrc$/i,
  /(^|\/)\.npmrc$/i,
  /(^|\/)\.git-credentials$/i,
  /(^|\/)credentials\.json$/i,
  /(^|\/)service[-_]?account.*\.json$/i
];

export class TargetRepositoryError extends Error {
  readonly code: "missing_path" | "not_a_directory" | "self_scan_forbidden";

  constructor(code: TargetRepositoryError["code"], message: string) {
    super(message);
    this.name = "TargetRepositoryError";
    this.code = code;
  }
}

function isSameOrInside(parentDir: string, candidate: string): boolean {
  const rel = path.relative(parentDir, candidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export async function getCanonicalNightWatchRoot(): Promise<string> {
  return realpath(NIGHTWATCH_ROOT);
}

/**
 * Validates and canonicalizes a target repository path.
 * Explicitly forbids scanning the NightWatch repository itself or any subdirectory within it.
 */
export async function validateTargetRepoPath(rawPath: string): Promise<string> {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new TargetRepositoryError("missing_path", "Target repository path must be a non-empty string.");
  }

  let resolved: string;
  try {
    resolved = await realpath(path.resolve(trimmed));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    throw new TargetRepositoryError(
      "missing_path",
      `Target repository path does not exist or is unreadable (${code ?? "unknown"}): ${trimmed}`
    );
  }

  const info = await stat(resolved);
  if (!info.isDirectory()) {
    throw new TargetRepositoryError("not_a_directory", `Target repository path is not a directory: ${resolved}`);
  }

  const nightWatchRoot = await getCanonicalNightWatchRoot();
  if (isSameOrInside(nightWatchRoot, resolved)) {
    throw new TargetRepositoryError(
      "self_scan_forbidden",
      `Scanning the NightWatch repository itself is forbidden (${resolved}). Pass a separate sample repository path.`
    );
  }

  return resolved;
}

/** Ensures a candidate file path stays inside the canonical target root. */
export function isPathInsideRoot(canonicalRoot: string, candidatePath: string): boolean {
  return isSameOrInside(canonicalRoot, path.resolve(candidatePath));
}

export function isSensitiveFilename(relativePosixPath: string): boolean {
  const normalized = relativePosixPath.replace(/\\/g, "/");
  return SENSITIVE_FILENAME_PATTERNS.some((pattern) => pattern.test(normalized));
}

/** Strips embedded credentials (user:pass@) from HTTP/HTTPS/SSH URLs before logging or storing. */
export function sanitizeRemoteUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return trimmed;

  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? "[redacted]" : "";
      parsed.password = "";
    }
    if (parsed.search) {
      for (const key of [...parsed.searchParams.keys()]) {
        if (/token|key|secret|password|auth/i.test(key)) {
          parsed.searchParams.set(key, "[redacted]");
        }
      }
    }
    return redactSecretsInText(parsed.toString());
  } catch {
    // Handle SCP-style git URLs (e.g. git@github.com:org/repo.git) or non-URL strings.
    const withoutPass = trimmed.replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s@]+)@/g, "$1[redacted]@");
    return redactSecretsInText(withoutPass);
  }
}

export function redactText(text: string): string {
  return redactSecretsInText(text);
}

export function redactJson<T extends JsonValue>(value: T): T {
  return redactSecretsInJsonValue(value) as T;
}

function buildMinimalEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    NO_COLOR: "1"
  };
  for (const key of ALLOWED_ENV_KEYS) {
    const val = process.env[key];
    if (val !== undefined) {
      env[key] = val;
    }
  }
  return env;
}

export interface ExecCommandResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly receipt: CommandReceipt;
}

/**
 * Runs a read-only CLI command safely via execFile (no shell interpolation, minimal env, bounded output).
 */
export async function execReadOnlyCommand(
  command: string,
  args: readonly string[],
  options: {
    readonly cwd: string;
    readonly timeoutMs?: number;
    readonly maxBufferBytes?: number;
  }
): Promise<ExecCommandResult> {
  const timeoutMs = options.timeoutMs ?? 30_000;
  const maxBuffer = options.maxBufferBytes ?? 8 * 1024 * 1024;
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();

  return new Promise<ExecCommandResult>((resolve) => {
    execFile(
      command,
      [...args],
      {
        cwd: options.cwd,
        env: buildMinimalEnv(),
        timeout: timeoutMs,
        maxBuffer,
        windowsHide: true
      },
      (error, stdout, stderr) => {
        const endedMs = Date.now();
        const endedAt = new Date(endedMs).toISOString();
        const rawErr = error as (NodeJS.ErrnoException & { killed?: boolean; signal?: string; code?: number | string }) | null;
        const timedOut = Boolean(rawErr?.killed && rawErr?.signal === "SIGTERM");
        const exitCode = rawErr === null
          ? 0
          : typeof rawErr.code === "number"
            ? rawErr.code
            : null;
        const errMessage = rawErr === null
          ? undefined
          : redactText(
              timedOut
                ? `Command timed out after ${timeoutMs}ms`
                : rawErr.message
            );

        resolve({
          stdout: typeof stdout === "string" ? stdout : String(stdout ?? ""),
          stderr: redactText(typeof stderr === "string" ? stderr : String(stderr ?? "")),
          receipt: {
            command,
            args: [...args],
            cwd: options.cwd,
            startedAt,
            endedAt,
            durationMs: endedMs - startedMs,
            exitCode,
            timedOut,
            ...(errMessage !== undefined ? { error: errMessage } : {})
          }
        });
      }
    );
  });
}
