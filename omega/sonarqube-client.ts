import { redactSecretsInText } from "@future-agi/omega-core";
import {
  DEFAULT_SONARQUBE_ISSUE_STATUSES,
  DEFAULT_SONARQUBE_MAX_RETRIES,
  DEFAULT_SONARQUBE_PAGE_SIZE,
  DEFAULT_SONARQUBE_PROJECT_KEY,
  DEFAULT_SONARQUBE_TIMEOUT_MS,
  DEFAULT_SONARQUBE_URL,
  MAX_SONARQUBE_PAGE_SIZE,
  MAX_SONARQUBE_TOTAL_RESULTS,
  type SonarQubeAlertStatus,
  type SonarQubeErrorCode,
  type SonarQubeFinding,
  type SonarQubeHttpReceipt,
  type SonarQubeIssuesResult,
  type SonarQubeIssuesSearchResponse,
  type SonarQubeIssueStatus,
  type SonarQubeMeasuresComponentResponse,
  type SonarQubeQualityGateDetails,
  type SonarQubeQualityGateResult,
  type SonarQubeRawComponentSummary,
  type SonarQubeRawIssue
} from "./sonarqube-types.js";

const RETRYABLE_STATUS_CODES = new Set([429, 502, 503, 504]);
const MAX_RETRY_DELAY_MS = 30_000;
const BASE_RETRY_DELAY_MS = 250;
const VALID_ALERT_STATUSES = new Set<SonarQubeAlertStatus>(["OK", "WARN", "ERROR", "NONE"]);
const VALID_ISSUE_STATUSES = new Set<SonarQubeIssueStatus>([
  "OPEN",
  "CONFIRMED",
  "FALSE_POSITIVE",
  "ACCEPTED",
  "FIXED",
  "DEFERRED"
]);

export class SonarQubeError extends Error {
  readonly code: SonarQubeErrorCode;
  readonly statusCode: number | null;

  constructor(code: SonarQubeErrorCode, message: string, statusCode: number | null = null) {
    super(message);
    this.name = "SonarQubeError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface SonarQubeEnvConfig {
  readonly token?: string;
  readonly projectKey: string;
  readonly apiBaseUrl: string;
  readonly timeoutMs: number;
  readonly maxRetries: number;
  readonly pageSize: number;
}

export interface SonarQubeClientOptions {
  readonly token?: string;
  readonly projectKey?: string;
  readonly apiBaseUrl?: string;
  readonly timeoutMs?: number;
  readonly maxRetries?: number;
  readonly pageSize?: number;
  readonly maxPages?: number;
  readonly fetchImpl?: typeof fetch;
  readonly sleepImpl?: (ms: number) => Promise<void>;
}

export interface SearchOpenIssuesOptions {
  readonly projectKey?: string;
  readonly issueStatuses?: readonly SonarQubeIssueStatus[];
  readonly branch?: string;
  readonly pullRequest?: string;
  readonly pageSize?: number;
  readonly maxPages?: number;
}

export interface FetchQualityGateOptions {
  readonly projectKey?: string;
  readonly branch?: string;
  readonly pullRequest?: string;
}

function parsePositiveInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new SonarQubeError(
      "invalid_config",
      `Expected an integer between ${min} and ${max}, received invalid configuration value.`
    );
  }
  return parsed;
}

/**
 * Validates and normalizes `SONARQUBE_URL` to an HTTPS `/api` base URL without trailing slash.
 * Refuses insecure `http://` URLs and refuses embedded credentials.
 */
export function normalizeSonarQubeApiBaseUrl(rawUrl: string | undefined): string {
  const candidate = (rawUrl ?? "").trim() || DEFAULT_SONARQUBE_URL;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new SonarQubeError("invalid_config", `Invalid SONARQUBE_URL: ${candidate}`);
  }

  if (parsed.protocol !== "https:") {
    throw new SonarQubeError("invalid_config", `SONARQUBE_URL must use https:// (received ${parsed.protocol}).`);
  }
  if (parsed.username || parsed.password) {
    throw new SonarQubeError("invalid_config", "SONARQUBE_URL must not contain embedded credentials.");
  }

  const trimmedPath = parsed.pathname.replace(/\/+$/, "");
  if (trimmedPath.includes("qualitygates/project_status")) {
    throw new SonarQubeError(
      "invalid_config",
      "Deprecated endpoint qualitygates/project_status is forbidden."
    );
  }

  const apiPath = trimmedPath === ""
    ? "/api"
    : trimmedPath.endsWith("/api")
      ? trimmedPath
      : `${trimmedPath}/api`;

  return `${parsed.origin}${apiPath}`;
}

/**
 * Loads SonarQube Cloud settings exclusively from server-side environment variables.
 */
export function loadSonarQubeConfigFromEnv(env: NodeJS.ProcessEnv = process.env): SonarQubeEnvConfig {
  const rawToken = env.SONARQUBE_TOKEN?.trim();
  const projectKey = env.SONARQUBE_PROJECT_KEY?.trim() || DEFAULT_SONARQUBE_PROJECT_KEY;
  const apiBaseUrl = normalizeSonarQubeApiBaseUrl(env.SONARQUBE_URL);
  const timeoutMs = parsePositiveInt(env.SONARQUBE_TIMEOUT_MS, DEFAULT_SONARQUBE_TIMEOUT_MS, 500, 120_000);
  const maxRetries = parsePositiveInt(env.SONARQUBE_MAX_RETRIES, DEFAULT_SONARQUBE_MAX_RETRIES, 0, 5);
  const pageSize = parsePositiveInt(env.SONARQUBE_PAGE_SIZE, DEFAULT_SONARQUBE_PAGE_SIZE, 1, MAX_SONARQUBE_PAGE_SIZE);

  return {
    ...(rawToken ? { token: rawToken } : {}),
    projectKey,
    apiBaseUrl,
    timeoutMs,
    maxRetries,
    pageSize
  };
}

function scrubToken(text: string, token: string | undefined): string {
  const exactValues = token && token.length >= 4 ? [token] : [];
  let result = redactSecretsInText(text, exactValues.length > 0 ? { values: exactValues } : undefined);
  if (token && token.length > 0) {
    result = result.split(token).join("[redacted]");
  }
  return result;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function parseRetryAfterMs(headerValue: string | null, attempt: number): number {
  if (headerValue) {
    const trimmed = headerValue.trim();
    if (/^\d+$/.test(trimmed)) {
      return Math.min(Number(trimmed) * 1000, MAX_RETRY_DELAY_MS);
    }
    const dateMs = Date.parse(trimmed);
    if (!Number.isNaN(dateMs)) {
      return Math.max(0, Math.min(dateMs - Date.now(), MAX_RETRY_DELAY_MS));
    }
  }
  return Math.min(BASE_RETRY_DELAY_MS * (2 ** attempt), MAX_RETRY_DELAY_MS);
}

function extractSonarErrorMessage(bodyText: string, statusCode: number): string {
  if (bodyText.trim()) {
    try {
      const parsed = JSON.parse(bodyText) as { errors?: Array<{ msg?: unknown }> };
      if (Array.isArray(parsed.errors) && parsed.errors.length > 0) {
        const msgs = parsed.errors
          .map((item) => (typeof item?.msg === "string" ? item.msg.trim() : ""))
          .filter(Boolean);
        if (msgs.length > 0) {
          return msgs.join("; ");
        }
      }
    } catch {
      // Fall through to HTTP status summary without dumping large HTML pages.
    }
  }
  return `SonarQube Cloud returned HTTP ${statusCode}.`;
}

function mapStatusToErrorCode(statusCode: number): SonarQubeErrorCode {
  if (statusCode === 401) return "unauthorized";
  if (statusCode === 403) return "forbidden";
  if (statusCode === 404) return "not_found";
  if (statusCode === 429) return "rate_limited";
  return "http_error";
}

function stripProjectPrefix(component: string, projectKey: string, componentPaths: ReadonlyMap<string, string>): string {
  const mappedPath = componentPaths.get(component);
  if (mappedPath) return mappedPath;
  const prefix = `${projectKey}:`;
  return component.startsWith(prefix) ? component.slice(prefix.length) : component;
}

function normalizeIssue(
  raw: SonarQubeRawIssue,
  projectKey: string,
  componentPaths: ReadonlyMap<string, string>
): SonarQubeFinding {
  return {
    key: raw.key,
    rule: raw.rule,
    message: raw.message,
    component: raw.component,
    filePath: stripProjectPrefix(raw.component, projectKey, componentPaths),
    line: typeof raw.line === "number" ? raw.line : raw.textRange?.startLine ?? null,
    textRange: raw.textRange ?? null,
    type: raw.type ?? null,
    legacySeverity: raw.severity ?? null,
    issueStatus: raw.issueStatus ?? raw.status ?? null,
    impacts: Array.isArray(raw.impacts) ? raw.impacts : [],
    effort: raw.effort ?? raw.debt ?? null,
    tags: Array.isArray(raw.tags) ? raw.tags : [],
    creationDate: raw.creationDate ?? null,
    updateDate: raw.updateDate ?? null
  };
}

function buildComponentPathMap(components: readonly SonarQubeRawComponentSummary[] | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!Array.isArray(components)) return map;
  for (const comp of components) {
    if (comp?.key && comp.path) {
      map.set(comp.key, comp.path);
    }
  }
  return map;
}

/**
 * Strictly read-only SonarQube Cloud Web API V1 client using native Node.js fetch.
 * The token is held in a private closure so it cannot appear in JSON.stringify or util.inspect.
 */
export class SonarQubeClient {
  readonly projectKey: string;
  readonly apiBaseUrl: string;
  readonly timeoutMs: number;
  readonly maxRetries: number;
  readonly pageSize: number;
  readonly maxPages: number;
  private readonly getToken: () => string | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly sleepImpl: (ms: number) => Promise<void>;

  constructor(options: SonarQubeClientOptions = {}) {
    const envCfg = loadSonarQubeConfigFromEnv(
      options.apiBaseUrl !== undefined || options.token !== undefined
        ? {
            ...process.env,
            ...(options.apiBaseUrl !== undefined ? { SONARQUBE_URL: options.apiBaseUrl } : {}),
            ...(options.token !== undefined ? { SONARQUBE_TOKEN: options.token } : {})
          }
        : process.env
    );

    const tokenValue = options.token !== undefined ? options.token.trim() || undefined : envCfg.token;
    this.getToken = () => tokenValue;
    this.projectKey = (options.projectKey ?? envCfg.projectKey).trim();
    if (!this.projectKey) {
      throw new SonarQubeError("invalid_config", "SONARQUBE_PROJECT_KEY must be a non-empty string.");
    }
    this.apiBaseUrl = envCfg.apiBaseUrl;
    this.timeoutMs = options.timeoutMs ?? envCfg.timeoutMs;
    this.maxRetries = options.maxRetries ?? envCfg.maxRetries;
    this.pageSize = Math.max(1, Math.min(options.pageSize ?? envCfg.pageSize, MAX_SONARQUBE_PAGE_SIZE));
    this.maxPages = Math.max(1, options.maxPages ?? 20);
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.sleepImpl = options.sleepImpl ?? defaultSleep;
  }

  hasToken(): boolean {
    return Boolean(this.getToken());
  }

  private async getJson<T>(
    endpoint: string,
    query: Readonly<Record<string, string | undefined>>
  ): Promise<{ readonly data: T; readonly receipt: SonarQubeHttpReceipt }> {
    if (endpoint.includes("qualitygates/project_status")) {
      throw new SonarQubeError(
        "invalid_config",
        "Deprecated endpoint qualitygates/project_status is forbidden."
      );
    }

    const token = this.getToken();
    if (!token) {
      throw new SonarQubeError("missing_token", "SONARQUBE_TOKEN is not configured.");
    }

    const normalizedEndpoint = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
    const url = new URL(`${this.apiBaseUrl}${normalizedEndpoint}`);
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== "") {
        url.searchParams.set(key, value);
      }
    }
    const sanitizedUrl = scrubToken(url.toString(), token);
    const startedMs = Date.now();
    const startedAt = new Date(startedMs).toISOString();

    let attempts = 0;
    let lastStatusCode: number | null = null;
    let lastTimedOut = false;
    let lastRateLimited = false;
    let lastErrorCode: SonarQubeErrorCode | undefined;
    let lastErrorMessage: string | undefined;

    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      attempts = attempt + 1;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      let timedOut = false;

      try {
        const response = await this.fetchImpl(url.toString(), {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: "application/json"
          },
          redirect: "error",
          signal: controller.signal
        });

        clearTimeout(timer);
        lastStatusCode = response.status;

        if (response.status >= 300 && response.status < 400) {
          throw new SonarQubeError(
            "redirect_blocked",
            "Blocked unexpected redirect to protect Bearer token.",
            response.status
          );
        }

        const bodyText = await response.text();

        if (response.ok) {
          let parsed: T;
          try {
            parsed = JSON.parse(bodyText) as T;
          } catch {
            throw new SonarQubeError(
              "invalid_response",
              `SonarQube Cloud returned invalid JSON for ${normalizedEndpoint}.`,
              response.status
            );
          }

          const endedMs = Date.now();
          return {
            data: parsed,
            receipt: {
              method: "GET",
              endpoint: normalizedEndpoint,
              url: sanitizedUrl,
              startedAt,
              endedAt: new Date(endedMs).toISOString(),
              durationMs: endedMs - startedMs,
              statusCode: response.status,
              attempts,
              timedOut: false,
              rateLimited: lastRateLimited
            }
          };
        }

        if (response.status === 429) {
          lastRateLimited = true;
        }
        const errorCode = mapStatusToErrorCode(response.status);
        const errorMessage = scrubToken(extractSonarErrorMessage(bodyText, response.status), token);
        lastErrorCode = errorCode;
        lastErrorMessage = errorMessage;

        if (RETRYABLE_STATUS_CODES.has(response.status) && attempt < this.maxRetries) {
          const delayMs = parseRetryAfterMs(response.headers.get("retry-after"), attempt);
          await this.sleepImpl(delayMs);
          continue;
        }

        throw new SonarQubeError(errorCode, errorMessage, response.status);
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof SonarQubeError) {
          lastErrorCode = err.code;
          lastErrorMessage = scrubToken(err.message, token);
          throw err;
        }

        const rawError = err as { name?: string; message?: string; cause?: { message?: string } };
        if (controller.signal.aborted || rawError?.name === "AbortError") {
          timedOut = true;
          lastTimedOut = true;
          lastErrorCode = "timeout";
          lastErrorMessage = `SonarQube Cloud request timed out after ${this.timeoutMs}ms.`;
        } else if (/redirect/i.test(rawError?.message ?? "")) {
          lastErrorCode = "redirect_blocked";
          lastErrorMessage = "Blocked unexpected redirect to protect Bearer token.";
          throw new SonarQubeError("redirect_blocked", lastErrorMessage, lastStatusCode);
        } else {
          lastErrorCode = "network_error";
          lastErrorMessage = scrubToken(rawError?.message ?? "Network request failed.", token);
        }

        if (!timedOut && attempt < this.maxRetries) {
          await this.sleepImpl(parseRetryAfterMs(null, attempt));
          continue;
        }

        throw new SonarQubeError(lastErrorCode, lastErrorMessage, lastStatusCode);
      }
    }

    throw new SonarQubeError(
      lastErrorCode ?? "http_error",
      lastErrorMessage ?? "SonarQube Cloud request failed.",
      lastStatusCode
    );
  }

  /**
   * Fetches real open issues via SonarQube Cloud Web API V1: GET /api/issues/search.
   * Verified parameters: `componentKeys`, `issueStatuses`, `p`, `ps`, `branch`, `pullRequest`.
   */
  async searchOpenIssues(options: SearchOpenIssuesOptions = {}): Promise<SonarQubeIssuesResult> {
    const startedMs = Date.now();
    const startedAt = new Date(startedMs).toISOString();
    const projectKey = (options.projectKey ?? this.projectKey).trim();
    const issueStatuses = options.issueStatuses ?? DEFAULT_SONARQUBE_ISSUE_STATUSES;
    const pageSize = Math.max(1, Math.min(options.pageSize ?? this.pageSize, MAX_SONARQUBE_PAGE_SIZE));
    const maxPages = Math.max(1, options.maxPages ?? this.maxPages);

    for (const status of issueStatuses) {
      if (!VALID_ISSUE_STATUSES.has(status)) {
        const endedMs = Date.now();
        return {
          status: "failed",
          projectKey,
          apiBaseUrl: this.apiBaseUrl,
          startedAt,
          endedAt: new Date(endedMs).toISOString(),
          durationMs: endedMs - startedMs,
          issueStatuses: [...issueStatuses],
          totalReported: null,
          fetchedCount: 0,
          pagesFetched: 0,
          truncated: false,
          findings: [],
          receipts: [],
          errorCode: "invalid_config",
          error: `Unsupported issueStatus value: ${status}`
        };
      }
    }

    if (!this.hasToken()) {
      const endedMs = Date.now();
      return {
        status: "not_connected",
        projectKey,
        apiBaseUrl: this.apiBaseUrl,
        startedAt,
        endedAt: new Date(endedMs).toISOString(),
        durationMs: endedMs - startedMs,
        issueStatuses: [...issueStatuses],
        totalReported: null,
        fetchedCount: 0,
        pagesFetched: 0,
        truncated: false,
        findings: [],
        receipts: [],
        errorCode: "missing_token",
        error: "SONARQUBE_TOKEN is not set. Live SonarQube Cloud issue search is not connected."
      };
    }

    const findings: SonarQubeFinding[] = [];
    const receipts: SonarQubeHttpReceipt[] = [];
    let totalReported: number | null = null;
    let pagesFetched = 0;
    let truncated = false;
    let truncationReason: string | undefined;

    for (let pageIndex = 1; pageIndex <= maxPages; pageIndex += 1) {
      if ((pageIndex - 1) * pageSize >= MAX_SONARQUBE_TOTAL_RESULTS) {
        truncated = true;
        truncationReason = `Reached SonarQube Cloud paging limit (${MAX_SONARQUBE_TOTAL_RESULTS} issues).`;
        break;
      }

      try {
        const { data, receipt } = await this.getJson<SonarQubeIssuesSearchResponse>("/issues/search", {
          componentKeys: projectKey,
          issueStatuses: issueStatuses.join(","),
          p: String(pageIndex),
          ps: String(pageSize),
          branch: options.branch,
          pullRequest: options.pullRequest
        });
        receipts.push(receipt);

        if (!data || !Array.isArray(data.issues)) {
          throw new SonarQubeError("invalid_response", "issues/search response is missing the issues array.");
        }

        pagesFetched += 1;
        const componentPaths = buildComponentPathMap(data.components);
        const reportedTotal = typeof data.paging?.total === "number"
          ? data.paging.total
          : typeof data.total === "number"
            ? data.total
            : null;
        totalReported = reportedTotal;

        for (const rawIssue of data.issues) {
          findings.push(normalizeIssue(rawIssue, projectKey, componentPaths));
        }

        if (data.issues.length === 0) {
          break;
        }
        if (reportedTotal !== null && pageIndex * pageSize >= reportedTotal) {
          break;
        }
        if (reportedTotal === null && data.issues.length < pageSize) {
          break;
        }
        if (pageIndex === maxPages && reportedTotal !== null && findings.length < reportedTotal) {
          truncated = true;
          truncationReason = `Stopped after maxPages=${maxPages} (fetched ${findings.length} of ${reportedTotal}).`;
        }
      } catch (err) {
        const sqErr = err instanceof SonarQubeError
          ? err
          : new SonarQubeError("http_error", scrubToken((err as Error).message, this.getToken()));
        const endedMs = Date.now();
        receipts.push({
          method: "GET",
          endpoint: "/issues/search",
          url: scrubToken(`${this.apiBaseUrl}/issues/search?componentKeys=${encodeURIComponent(projectKey)}&p=${pageIndex}&ps=${pageSize}`, this.getToken()),
          startedAt,
          endedAt: new Date(endedMs).toISOString(),
          durationMs: endedMs - startedMs,
          statusCode: sqErr.statusCode,
          attempts: sqErr.code === "rate_limited" || sqErr.code === "timeout" || sqErr.code === "network_error"
            ? this.maxRetries + 1
            : 1,
          timedOut: sqErr.code === "timeout",
          rateLimited: sqErr.code === "rate_limited",
          errorCode: sqErr.code,
          error: scrubToken(sqErr.message, this.getToken())
        });

        return {
          status: "failed",
          projectKey,
          apiBaseUrl: this.apiBaseUrl,
          startedAt,
          endedAt: new Date(endedMs).toISOString(),
          durationMs: endedMs - startedMs,
          issueStatuses: [...issueStatuses],
          totalReported,
          fetchedCount: findings.length,
          pagesFetched,
          truncated: findings.length > 0,
          findings,
          receipts,
          errorCode: sqErr.code,
          error: scrubToken(sqErr.message, this.getToken())
        };
      }
    }

    const endedMs = Date.now();
    return {
      status: "succeeded",
      projectKey,
      apiBaseUrl: this.apiBaseUrl,
      startedAt,
      endedAt: new Date(endedMs).toISOString(),
      durationMs: endedMs - startedMs,
      issueStatuses: [...issueStatuses],
      totalReported,
      fetchedCount: findings.length,
      pagesFetched,
      truncated,
      ...(truncationReason !== undefined ? { truncationReason } : {}),
      findings,
      receipts
    };
  }

  /**
   * Fetches quality gate status and condition details via GET /api/measures/component.
   * Explicitly avoids deprecated GET /api/qualitygates/project_status.
   */
  async fetchQualityGateMeasures(options: FetchQualityGateOptions = {}): Promise<SonarQubeQualityGateResult> {
    const startedMs = Date.now();
    const startedAt = new Date(startedMs).toISOString();
    const projectKey = (options.projectKey ?? this.projectKey).trim();

    if (!this.hasToken()) {
      const endedMs = Date.now();
      return {
        status: "not_connected",
        projectKey,
        apiBaseUrl: this.apiBaseUrl,
        startedAt,
        endedAt: new Date(endedMs).toISOString(),
        durationMs: endedMs - startedMs,
        alertStatus: null,
        qualityGateDetails: null,
        errorCode: "missing_token",
        error: "SONARQUBE_TOKEN is not set. Live SonarQube Cloud measures check is not connected."
      };
    }

    try {
      const { data, receipt } = await this.getJson<SonarQubeMeasuresComponentResponse>("/measures/component", {
        component: projectKey,
        metricKeys: "alert_status,quality_gate_details",
        branch: options.branch,
        pullRequest: options.pullRequest
      });

      if (!data?.component || !Array.isArray(data.component.measures)) {
        throw new SonarQubeError("invalid_response", "measures/component response is missing component.measures.");
      }

      const alertMeasure = data.component.measures.find((m) => m.metric === "alert_status");
      const rawAlert = alertMeasure?.value?.trim().toUpperCase();
      const alertStatus: SonarQubeAlertStatus | null = rawAlert && VALID_ALERT_STATUSES.has(rawAlert as SonarQubeAlertStatus)
        ? (rawAlert as SonarQubeAlertStatus)
        : null;

      const detailsMeasure = data.component.measures.find((m) => m.metric === "quality_gate_details");
      let qualityGateDetails: SonarQubeQualityGateDetails | null = null;
      if (detailsMeasure?.value !== undefined) {
        let parsedDetails: unknown;
        try {
          parsedDetails = JSON.parse(detailsMeasure.value);
        } catch {
          const endedMs = Date.now();
          return {
            status: "failed",
            projectKey,
            apiBaseUrl: this.apiBaseUrl,
            componentName: data.component.name,
            startedAt,
            endedAt: new Date(endedMs).toISOString(),
            durationMs: endedMs - startedMs,
            alertStatus,
            qualityGateDetails: null,
            receipt,
            errorCode: "invalid_quality_gate_json",
            error: "quality_gate_details measure value is not valid JSON."
          };
        }

        const candidate = parsedDetails as Partial<SonarQubeQualityGateDetails>;
        if (!candidate || typeof candidate !== "object" || !Array.isArray(candidate.conditions)) {
          const endedMs = Date.now();
          return {
            status: "failed",
            projectKey,
            apiBaseUrl: this.apiBaseUrl,
            componentName: data.component.name,
            startedAt,
            endedAt: new Date(endedMs).toISOString(),
            durationMs: endedMs - startedMs,
            alertStatus,
            qualityGateDetails: null,
            receipt,
            errorCode: "invalid_quality_gate_json",
            error: "quality_gate_details JSON is missing a conditions array."
          };
        }

        qualityGateDetails = {
          level: typeof candidate.level === "string" ? candidate.level : alertStatus ?? "NONE",
          ...(typeof candidate.ignoredConditions === "boolean"
            ? { ignoredConditions: candidate.ignoredConditions }
            : {}),
          conditions: candidate.conditions
        };
      }

      const endedMs = Date.now();
      return {
        status: "succeeded",
        projectKey,
        apiBaseUrl: this.apiBaseUrl,
        componentName: data.component.name,
        startedAt,
        endedAt: new Date(endedMs).toISOString(),
        durationMs: endedMs - startedMs,
        alertStatus,
        qualityGateDetails,
        receipt
      };
    } catch (err) {
      const sqErr = err instanceof SonarQubeError
        ? err
        : new SonarQubeError("http_error", scrubToken((err as Error).message, this.getToken()));
      const endedMs = Date.now();
      return {
        status: "failed",
        projectKey,
        apiBaseUrl: this.apiBaseUrl,
        startedAt,
        endedAt: new Date(endedMs).toISOString(),
        durationMs: endedMs - startedMs,
        alertStatus: null,
        qualityGateDetails: null,
        receipt: {
          method: "GET",
          endpoint: "/measures/component",
          url: scrubToken(`${this.apiBaseUrl}/measures/component?component=${encodeURIComponent(projectKey)}&metricKeys=alert_status%2Cquality_gate_details`, this.getToken()),
          startedAt,
          endedAt: new Date(endedMs).toISOString(),
          durationMs: endedMs - startedMs,
          statusCode: sqErr.statusCode,
          attempts: sqErr.code === "rate_limited" || sqErr.code === "timeout" || sqErr.code === "network_error"
            ? this.maxRetries + 1
            : 1,
          timedOut: sqErr.code === "timeout",
          rateLimited: sqErr.code === "rate_limited",
          errorCode: sqErr.code,
          error: scrubToken(sqErr.message, this.getToken())
        },
        errorCode: sqErr.code,
        error: scrubToken(sqErr.message, this.getToken())
      };
    }
  }
}
