export type Stage1AuditStepStatus = "succeeded" | "not_applicable" | "failed";

export interface CommandReceipt {
  readonly command: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly error?: string;
}

export interface RepoInventoryResult {
  readonly status: Stage1AuditStepStatus;
  readonly repoPath: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly fileCount: number;
  readonly directoryCount: number;
  readonly totalBytes: number;
  readonly truncated: boolean;
  readonly skippedDirs: number;
  readonly skippedSymlinks: number;
  readonly extensionCounts: Readonly<Record<string, number>>;
  readonly manifests: readonly string[];
  readonly lockfiles: readonly string[];
  readonly ciWorkflows: readonly string[];
  readonly error?: string;
}

export interface GitRemoteInfo {
  readonly name: string;
  readonly fetchUrl?: string;
  readonly pushUrl?: string;
}

export interface GitCommitSummary {
  readonly sha: string;
  readonly shortSha: string;
  readonly author: string;
  readonly date: string;
  readonly subject: string;
}

export interface GitAuditResult {
  readonly status: Stage1AuditStepStatus;
  readonly repoPath: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly isGitRepo: boolean;
  readonly branch?: string;
  readonly headSha?: string;
  readonly isDirty?: boolean;
  readonly statusEntries: readonly string[];
  readonly recentCommitCount: number;
  readonly recentCommits: readonly GitCommitSummary[];
  readonly remotes: readonly GitRemoteInfo[];
  readonly trackedSensitiveFiles: readonly string[];
  readonly untrackedSensitiveFiles: readonly string[];
  readonly commands: readonly CommandReceipt[];
  readonly error?: string;
}

export interface NpmAuditVulnerabilityCounts {
  readonly info: number;
  readonly low: number;
  readonly moderate: number;
  readonly high: number;
  readonly critical: number;
  readonly total: number;
}

export interface NpmAuditAdvisory {
  readonly packageName: string;
  readonly severity: string;
  readonly isDirect: boolean;
  readonly range: string;
  readonly via: readonly string[];
  readonly fixAvailable: boolean;
}

export interface NpmAuditResult {
  readonly status: Stage1AuditStepStatus;
  readonly repoPath: string;
  readonly startedAt: string;
  readonly endedAt: string;
  readonly durationMs: number;
  readonly hasPackageJson: boolean;
  readonly lockfile?: string;
  readonly reason?: string;
  readonly command?: CommandReceipt;
  readonly counts?: NpmAuditVulnerabilityCounts;
  readonly advisories: readonly NpmAuditAdvisory[];
  readonly error?: string;
}

export interface RemediationPolicyStatus {
  readonly enabled: false;
  readonly tirionInvoked: false;
  readonly reason: string;
}

export interface Stage1AuditReport {
  readonly schemaVersion: "nightwatch.stage1-audit/v1";
  readonly generatedAt: string;
  readonly targetRepoPath: string;
  readonly readOnly: true;
  readonly targetMutated: false;
  readonly remediation: RemediationPolicyStatus;
  readonly overallStatus: "completed" | "completed_with_errors";
  readonly inventory: RepoInventoryResult;
  readonly git: GitAuditResult;
  readonly npmAudit: NpmAuditResult;
  readonly summary: {
    readonly fileCount: number;
    readonly isGitRepo: boolean;
    readonly isDirty: boolean | null;
    readonly trackedSensitiveFileCount: number;
    readonly npmAuditStatus: Stage1AuditStepStatus;
    readonly npmVulnerabilityTotal: number | null;
    readonly stepErrors: readonly string[];
  };
}

export const STAGE1_REMEDIATION_STATUS: RemediationPolicyStatus = {
  enabled: false,
  tirionInvoked: false,
  reason: "Tirion remediation is intentionally disabled in Stage 1 until isolated git worktree execution and human approval are implemented."
};
