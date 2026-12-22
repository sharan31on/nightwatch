export type SonarQubeStepStatus =
  | "succeeded"
  | "not_connected"
  | "failed";

export type SonarQubeErrorCode =
  | "missing_token"
  | "invalid_config"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "rate_limited"
  | "timeout"
  | "network_error"
  | "redirect_blocked"
  | "http_error"
  | "invalid_response"
  | "invalid_quality_gate_json";

export type SonarQubeAlertStatus = "OK" | "WARN" | "ERROR" | "NONE";

/**
 * Verified against https://sonarcloud.io/api/webservices/list (api/issues/search).
 */
export type SonarQubeIssueStatus =
  | "OPEN"
  | "CONFIRMED"
  | "FALSE_POSITIVE"
  | "ACCEPTED"
  | "FIXED"
  | "DEFERRED";

export const DEFAULT_SONARQUBE_URL = "https://sonarcloud.io/api";
export const DEFAULT_SONARQUBE_PROJECT_KEY = "sharan31on_nightwatch-sample-app";
export const DEFAULT_SONARQUBE_TIMEOUT_MS = 15_000;
export const DEFAULT_SONARQUBE_MAX_RETRIES = 2;
export const DEFAULT_SONARQUBE_PAGE_SIZE = 100;
export const MAX_SONARQUBE_PAGE_SIZE = 500;
export const MAX_SONARQUBE_TOTAL_RESULTS = 10_000;
export const DEFAULT_SONARQUBE_ISSUE_STATUSES: readonly SonarQubeIssueStatus[] = [
  "OPEN",
  "CONFIRMED"
];

export interface SonarQubeHttpReceipt {
  readonly method: "GET";
  readonly endpoint: string;
  readonly url: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly statusCode: number | null;
  readonly attempts: number;
  readonly timedOut: boolean;
  readonly rateLimited: boolean;
  readonly errorCode?: SonarQubeErrorCode;
  readonly error?: string;
}

/** Raw paging object returned by GET /api/issues/search. */
export interface SonarQubePaging {
  readonly pageIndex: number;
  readonly pageSize: number;
  readonly total: number;
}

export interface SonarQubeIssueImpact {
  readonly softwareQuality: string;
  readonly severity: string;
}

export interface SonarQubeTextRange {
  readonly startLine: number;
  readonly endLine: number;
  readonly startOffset?: number;
  readonly endOffset?: number;
}

/**
 * Raw issue shape verified against GET /api/webservices/response_example
 * (controller=api/issues, action=search).
 */
export interface SonarQubeRawIssue {
  readonly key: string;
  readonly rule: string;
  readonly severity?: string;
  readonly type?: string;
  readonly component: string;
  readonly project: string;
  readonly line?: number;
  readonly textRange?: SonarQubeTextRange;
  readonly message: string;
  readonly status?: string;
  readonly issueStatus?: string;
  readonly resolution?: string;
  readonly impacts?: readonly SonarQubeIssueImpact[];
  readonly effort?: string;
  readonly debt?: string;
  readonly tags?: readonly string[];
  readonly author?: string;
  readonly creationDate?: string;
  readonly updateDate?: string;
  readonly cleanCodeAttribute?: string;
  readonly cleanCodeAttributeCategory?: string;
  readonly quickFixAvailable?: boolean;
}

export interface SonarQubeRawComponentSummary {
  readonly key: string;
  readonly enabled?: boolean;
  readonly qualifier?: string;
  readonly name?: string;
  readonly longName?: string;
  readonly path?: string;
}

export interface SonarQubeIssuesSearchResponse {
  readonly paging?: SonarQubePaging;
  readonly total?: number;
  readonly p?: number;
  readonly ps?: number;
  readonly issues: readonly SonarQubeRawIssue[];
  readonly components?: readonly SonarQubeRawComponentSummary[];
}

export interface SonarQubeMeasurePeriod {
  readonly index: number;
  readonly value?: string;
  readonly bestValue?: boolean;
}

/**
 * Raw measure shape verified against GET /api/webservices/response_example
 * (controller=api/measures, action=component).
 */
export interface SonarQubeRawMeasure {
  readonly metric: string;
  readonly value?: string;
  readonly bestValue?: boolean;
  readonly periods?: readonly SonarQubeMeasurePeriod[];
}

export interface SonarQubeMeasuresComponentResponse {
  readonly component: {
    readonly key: string;
    readonly name: string;
    readonly qualifier: string;
    readonly language?: string;
    readonly path?: string;
    readonly measures: readonly SonarQubeRawMeasure[];
  };
}

/** Parsed JSON structure stored inside the `quality_gate_details` measure value string. */
export interface SonarQubeQualityGateCondition {
  readonly metric: string;
  readonly op: string;
  readonly period?: number;
  readonly error?: string;
  readonly actual?: string;
  readonly level: string;
}

export interface SonarQubeQualityGateDetails {
  readonly level: string;
  readonly ignoredConditions?: boolean;
  readonly conditions: readonly SonarQubeQualityGateCondition[];
}

export interface SonarQubeFinding {
  readonly key: string;
  readonly rule: string;
  readonly message: string;
  readonly component: string;
  readonly filePath: string;
  readonly line: number | null;
  readonly textRange: SonarQubeTextRange | null;
  readonly type: string | null;
  readonly legacySeverity: string | null;
  readonly issueStatus: string | null;
  readonly impacts: readonly SonarQubeIssueImpact[];
  readonly effort: string | null;
  readonly tags: readonly string[];
  readonly creationDate: string | null;
  readonly updateDate: string | null;
}

export interface SonarQubeIssuesResult {
  readonly status: SonarQubeStepStatus;
  readonly projectKey: string;
  readonly apiBaseUrl: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly issueStatuses: readonly string[];
  readonly totalReported: number | null;
  readonly fetchedCount: number;
  readonly pagesFetched: number;
  readonly truncated: boolean;
  readonly truncationReason?: string;
  readonly findings: readonly SonarQubeFinding[];
  readonly receipts: readonly SonarQubeHttpReceipt[];
  readonly errorCode?: SonarQubeErrorCode;
  readonly error?: string;
}

export interface SonarQubeQualityGateResult {
  readonly status: SonarQubeStepStatus;
  readonly projectKey: string;
  readonly apiBaseUrl: string;
  readonly componentName?: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly alertStatus: SonarQubeAlertStatus | null;
  readonly qualityGateDetails: SonarQubeQualityGateDetails | null;
  readonly receipt?: SonarQubeHttpReceipt;
  readonly errorCode?: SonarQubeErrorCode;
  readonly error?: string;
}

export interface SonarQubeAuditReport {
  readonly schemaVersion: "nightwatch.stage2-sonarqube/v1";
  readonly generatedAt: string;
  readonly source: "sonarcloud-api-v1";
  readonly projectKey: string;
  readonly apiBaseUrl: string;
  readonly readOnly: true;
  readonly issuesModified: false;
  readonly remediation: {
    readonly enabled: false;
    readonly reason: string;
  };
  readonly overallStatus: "completed" | "not_connected" | "completed_with_errors";
  readonly issues: SonarQubeIssuesResult;
  readonly qualityGate: SonarQubeQualityGateResult;
  readonly summary: {
    readonly openIssueCount: number | null;
    readonly totalReported: number | null;
    readonly truncated: boolean;
    readonly alertStatus: SonarQubeAlertStatus | null;
    readonly failingConditionCount: number | null;
    readonly impactCounts: Readonly<Record<string, number>>;
    readonly legacySeverityCounts: Readonly<Record<string, number>>;
    readonly stepErrors: readonly string[];
  };
}

export const STAGE2_SONAR_REMEDIATION_STATUS = {
  enabled: false as const,
  reason: "Automatic fixes and Tirion invocation are disabled during read-only SonarQube Cloud integration."
};
