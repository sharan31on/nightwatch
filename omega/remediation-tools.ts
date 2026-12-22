import { readFile } from "node:fs/promises";
import path from "node:path";
import type { JsonObject, JsonValue, ToolDefinition } from "@future-agi/omega-core";
import { jsonObjectSchema, tool } from "@future-agi/omega-core/framework";
import {
  applyPatchToTargetRepo,
  captureCloneDiff,
  checkPatchStorageIgnored,
  createIsolatedClone,
  savePatchFile,
  snapshotOriginalRepo
} from "./clone-manager.js";
import {
  DEFAULT_CLONE_ROOT,
  RemediationGuardError,
  assertApprovalBindingMatches,
  validateCloneRootPath,
  validateExplicitFindingSelection
} from "./remediation-guards.js";
import {
  DEFAULT_ALLOWED_PATH_PREFIXES,
  DEFAULT_STAGE4_TEST_TIMEOUT_MS,
  STAGE4_CHECKPOINT_NOTE,
  type ApplyPatchResult,
  type ApprovalBinding,
  type DiffInspectionResult,
  type IsolatedCloneInfo,
  type RemediationEnvironmentCheck,
  type RemediationRequestInput,
  type SandboxCheckResult,
  type SonarRescanResult,
  type Stage4ErrorCode,
  type Stage4OverallStatus,
  type Stage4RemediationReport,
  type TestVerificationResult,
  type TirionExecutionReceipt,
  type ValidatedRemediationRequest,
  type VerificationGateDecision
} from "./remediation-types.js";
import { validateStage2ReportInput } from "./risk-schema.js";
import type { RiskAnalystReport, RiskFindingAssessment } from "./risk-types.js";
import {
  NIGHTWATCH_ROOT,
  TargetRepositoryError,
  isPathInsideRoot,
  redactJson,
  redactText,
  validateTargetRepoPath
} from "./security.js";
import { TirionClient, buildRemediationPrompt } from "./tirion-client.js";
import type { CommandReceipt } from "./types.js";

function toJsonObject<T extends object>(value: T): JsonObject {
  return redactJson(JSON.parse(JSON.stringify(value)) as JsonObject);
}

export interface TestRunnerResult {
  readonly passed: boolean;
  readonly isolatedBackend: string;
  readonly command: CommandReceipt;
  readonly stdoutPreview?: string;
  readonly stderrPreview?: string;
  readonly error?: string;
}

export type IsolatedTestRunner = (params: {
  readonly clonePath: string;
  readonly timeoutMs: number;
  readonly sandbox: SandboxCheckResult;
}) => Promise<TestRunnerResult>;

export type OptionalSonarRescanner = (params: {
  readonly clonePath: string;
  readonly projectKey: string;
}) => Promise<SonarRescanResult>;

export interface RemediationToolsDependencies {
  readonly tirionClient?: TirionClient;
  /** Optional test-only seam for unit tests simulating an isolated test runner. */
  readonly isolatedTestRunner?: IsolatedTestRunner;
  /** Optional hook for mocked SonarQube rescan testing. */
  readonly sonarRescanner?: OptionalSonarRescanner;
  readonly testTimeoutMs?: number;
  readonly patchesDir?: string;
}

async function loadOptionalStage3Assessments(
  stage3ReportPath: string | undefined,
  selectedFindingKeys: readonly string[]
): Promise<{
  readonly assessments: readonly RiskFindingAssessment[];
  readonly runId?: string;
}> {
  if (!stage3ReportPath || !stage3ReportPath.trim()) {
    return { assessments: [] };
  }
  const resolved = path.resolve(stage3ReportPath.trim());
  const raw = JSON.parse(await readFile(resolved, "utf8")) as Record<string, unknown>;
  let report: RiskAnalystReport | undefined;
  let runId: string | undefined;

  if (raw.schemaVersion === "nightwatch.run-evidence/v1" && raw.report && typeof raw.report === "object") {
    report = raw.report as RiskAnalystReport;
    if (typeof raw.runId === "string") runId = raw.runId;
  } else if (raw.schemaVersion === "nightwatch.stage3-risk-analysis/v1") {
    report = raw as unknown as RiskAnalystReport;
  }

  if (!report || report.schemaVersion !== "nightwatch.stage3-risk-analysis/v1") {
    throw new RemediationGuardError(
      "invalid_stage3_input",
      `Unsupported Stage 3 report at ${resolved}; expected nightwatch.stage3-risk-analysis/v1.`
    );
  }

  const keySet = new Set(selectedFindingKeys);
  const assessments = (report.assessments ?? []).filter((a) => keySet.has(a.findingKey));
  return {
    assessments,
    ...(runId ? { runId } : {})
  };
}

export async function validateRemediationRequest(
  request: RemediationRequestInput,
  tirionClient: TirionClient,
  patchesDir: string
): Promise<ValidatedRemediationRequest> {
  const allowedPathPrefixes =
    request.allowedPathPrefixes && request.allowedPathPrefixes.length > 0
      ? [...request.allowedPathPrefixes]
      : [...DEFAULT_ALLOWED_PATH_PREFIXES];

  const resolvedPatchesDir = path.resolve(patchesDir);
  const resolvedTargetRepo = path.resolve(request.targetRepoPath);
  const ignoreCheckPromise = isPathInsideRoot(NIGHTWATCH_ROOT, resolvedPatchesDir)
    ? checkPatchStorageIgnored(
        path.relative(NIGHTWATCH_ROOT, path.join(resolvedPatchesDir, "verify.patch")).replace(/\\/g, "/") || "state/patches/verify.patch",
        NIGHTWATCH_ROOT
      )
    : isPathInsideRoot(resolvedTargetRepo, resolvedPatchesDir)
      ? Promise.resolve({ ignored: false, detail: "patch storage must not be inside target repository" })
      : Promise.resolve({ ignored: true, detail: "outside NightWatch and target repositories" });

  const [sandbox, telemetry, ignoreCheck] = await Promise.all([
    tirionClient.checkSandboxAvailability(),
    tirionClient.checkTelemetryDisabled(),
    ignoreCheckPromise
  ]);

  const environment: RemediationEnvironmentCheck = {
    status: sandbox.available && telemetry.disabled && ignoreCheck.ignored ? "succeeded" : "failed",
    sandbox,
    telemetry,
    patchStorageIgnored: ignoreCheck.ignored,
    patchStorageIgnoreDetail: ignoreCheck.detail,
    ...(!sandbox.available
      ? { errorCode: "sandbox_unavailable" as const, error: sandbox.reason }
      : !telemetry.disabled
        ? { errorCode: "telemetry_not_disabled" as const, error: telemetry.reason }
        : !ignoreCheck.ignored
          ? { errorCode: "patch_storage_not_ignored" as const, error: `Patch storage is not gitignored: ${ignoreCheck.detail}` }
          : {})
  };

  let targetRepoPath: string;
  try {
    targetRepoPath = await validateTargetRepoPath(request.targetRepoPath);
  } catch (err) {
    const code: Stage4ErrorCode =
      err instanceof TargetRepositoryError
        ? err.code === "self_scan_forbidden"
          ? "self_modify_forbidden"
          : err.code
        : "missing_path";
    throw new RemediationGuardError(code, (err as Error).message);
  }

  const rawCloneRoot = request.cloneRoot?.trim() || process.env.NIGHTWATCH_CLONE_ROOT?.trim() || DEFAULT_CLONE_ROOT;
  const cloneRoot = await validateCloneRootPath(rawCloneRoot, targetRepoPath);

  let stage2Raw: unknown;
  try {
    stage2Raw = JSON.parse(await readFile(path.resolve(request.stage2ReportPath), "utf8"));
  } catch (err) {
    throw new RemediationGuardError(
      "invalid_stage2_input",
      `Failed to read Stage 2 report (${request.stage2ReportPath}): ${(err as Error).message}`
    );
  }

  let validatedStage2;
  try {
    validatedStage2 = validateStage2ReportInput(stage2Raw);
  } catch (err) {
    throw new RemediationGuardError("invalid_stage2_input", (err as Error).message);
  }

  const selectedFindings = validateExplicitFindingSelection(
    validatedStage2.findings,
    request.findingKeys
  );

  const advisory = await loadOptionalStage3Assessments(
    request.stage3ReportPath,
    selectedFindings.map((f) => f.key)
  );

  const snapshot = await snapshotOriginalRepo(targetRepoPath);
  if (snapshot.statusEntries.length > 0) {
    throw new RemediationGuardError(
      "dirty_target_repo",
      `Target repository working tree must be clean before Stage 4 remediation (${snapshot.statusEntries.length} uncommitted entries).`
    );
  }

  if (environment.status === "failed") {
    return {
      status: "failed",
      stage2ReportPath: path.resolve(request.stage2ReportPath),
      ...(validatedStage2.sourceStage2RunId ? { sourceStage2RunId: validatedStage2.sourceStage2RunId } : {}),
      projectKey: validatedStage2.report.projectKey,
      targetRepoPath,
      baseSha: snapshot.headSha,
      cloneRoot,
      allowedPathPrefixes,
      selectedFindings,
      qualityGate: validatedStage2.qualityGate,
      advisoryStage3Assessments: advisory.assessments,
      ...(advisory.runId ? { advisoryStage3RunId: advisory.runId } : {}),
      environment,
      errorCode: environment.errorCode,
      error: environment.error
    };
  }

  return {
    status: "succeeded",
    stage2ReportPath: path.resolve(request.stage2ReportPath),
    ...(validatedStage2.sourceStage2RunId ? { sourceStage2RunId: validatedStage2.sourceStage2RunId } : {}),
    projectKey: validatedStage2.report.projectKey,
    targetRepoPath,
    baseSha: snapshot.headSha,
    cloneRoot,
    allowedPathPrefixes,
    selectedFindings,
    qualityGate: validatedStage2.qualityGate,
    advisoryStage3Assessments: advisory.assessments,
    ...(advisory.runId ? { advisoryStage3RunId: advisory.runId } : {}),
    environment
  };
}

export function buildVerificationGateDecision(params: {
  readonly request: ValidatedRemediationRequest;
  readonly tirion?: TirionExecutionReceipt;
  readonly diff?: DiffInspectionResult;
  readonly testVerification?: TestVerificationResult;
  readonly sonarqubeRescan: SonarRescanResult;
}): VerificationGateDecision {
  const reasons: string[] = [];

  if (!params.request.environment.sandbox.available) {
    reasons.push(`sandbox_unavailable: ${params.request.environment.sandbox.reason}`);
  }
  if (!params.request.environment.telemetry.disabled) {
    reasons.push(`telemetry_not_disabled: ${params.request.environment.telemetry.reason ?? "Telemetry not confirmed off."}`);
  }
  if (!params.request.environment.patchStorageIgnored) {
    reasons.push("patch_storage_not_ignored: Patch storage is not ignored by Git.");
  }
  if (params.tirion && params.tirion.status !== "succeeded") {
    reasons.push(`${params.tirion.errorCode ?? "tirion_failed"}: ${params.tirion.error ?? "Tirion did not succeed."}`);
  }
  if (!params.diff || params.diff.status !== "succeeded") {
    reasons.push(`${params.diff?.errorCode ?? "empty_diff"}: ${params.diff?.error ?? "No valid diff captured."}`);
  } else {
    if (!params.diff.originalRepoUnchanged) {
      reasons.push("orig_repo_mutated_during_prep: Original target repository changed during preparation.");
    }
    if (params.diff.changedFiles.length === 0) {
      reasons.push("empty_diff: Diff contains zero changed files.");
    }
  }
  if (!params.testVerification || !params.testVerification.passed) {
    reasons.push(
      `${params.testVerification?.errorCode ?? "tests_failed"}: ${params.testVerification?.reason ?? params.testVerification?.error ?? "Verification tests did not pass."}`
    );
  }
  if (params.sonarqubeRescan.status === "failed") {
    reasons.push(`verification_failed: Optional SonarQube rescan failed (${params.sonarqubeRescan.error ?? params.sonarqubeRescan.reason}).`);
  }

  return {
    passed: reasons.length === 0,
    reasons,
    baseSha: params.request.baseSha,
    ...(params.diff?.patchSha256 ? { patchSha256: params.diff.patchSha256 } : {}),
    changedFiles: params.diff?.changedFiles ?? []
  };
}

export function assembleRemediationReport(params: {
  readonly request: ValidatedRemediationRequest;
  readonly cloneInfo?: IsolatedCloneInfo;
  readonly tirion?: TirionExecutionReceipt;
  readonly diff?: DiffInspectionResult;
  readonly testVerification?: TestVerificationResult;
  readonly sonarqubeRescan: SonarRescanResult;
  readonly verificationGate: VerificationGateDecision;
  readonly approval?: ApprovalBinding;
  readonly applyResult?: ApplyPatchResult;
}): Stage4RemediationReport {
  let overallStatus: Stage4OverallStatus;
  let errorCode: Stage4ErrorCode | undefined;
  let error: string | undefined;

  if (!params.request.environment.sandbox.available) {
    overallStatus = "sandbox_unavailable";
    errorCode = "sandbox_unavailable";
    error = params.request.environment.sandbox.reason;
  } else if (params.request.status !== "succeeded") {
    overallStatus = "failed";
    errorCode = params.request.errorCode;
    error = params.request.error;
  } else if (!params.verificationGate.passed) {
    overallStatus = "rejected_by_verification";
    errorCode = params.testVerification?.errorCode ?? params.diff?.errorCode ?? params.tirion?.errorCode ?? "verification_failed";
    error = params.verificationGate.reasons.join("; ");
  } else if (params.approval?.decision === "reject") {
    overallStatus = "rejected_by_human";
  } else if (params.applyResult?.applied) {
    overallStatus = "applied_pending_commit";
  } else if (params.applyResult && params.applyResult.status === "failed") {
    overallStatus = "apply_failed";
    errorCode = params.applyResult.errorCode;
    error = params.applyResult.error;
  } else {
    overallStatus = "failed";
    error = "Remediation workflow ended without approval or apply completion.";
  }

  return {
    schemaVersion: "nightwatch.stage4-remediation/v1",
    generatedAt: new Date().toISOString(),
    ...(params.request.sourceStage2RunId ? { sourceStage2RunId: params.request.sourceStage2RunId } : {}),
    ...(params.request.advisoryStage3RunId ? { advisoryStage3RunId: params.request.advisoryStage3RunId } : {}),
    projectKey: params.request.projectKey,
    targetRepoPath: params.request.targetRepoPath,
    isolationMode: "independent_git_clone",
    usesGitWorktree: false,
    baseSha: params.request.baseSha,
    ...(params.cloneInfo?.clonePath ? { clonePath: params.cloneInfo.clonePath } : {}),
    selectedFindingKeys: params.request.selectedFindings.map((f) => f.key),
    originalFindings: params.request.selectedFindings,
    qualityGate: params.request.qualityGate,
    advisoryContext: {
      authoritative: false,
      assessments: params.request.advisoryStage3Assessments
    },
    overallStatus,
    environment: params.request.environment,
    ...(params.tirion ? { tirion: params.tirion } : {}),
    ...(params.diff ? { diff: params.diff } : {}),
    ...(params.testVerification ? { testVerification: params.testVerification } : {}),
    sonarqubeRescan: params.sonarqubeRescan,
    verificationGate: params.verificationGate,
    ...(params.approval ? { approval: params.approval } : {}),
    ...(params.applyResult ? { applyResult: params.applyResult } : {}),
    gitSideEffects: {
      committed: false,
      merged: false,
      pushed: false
    },
    checkpointing: {
      granularity: "workflow_step",
      note: STAGE4_CHECKPOINT_NOTE
    },
    ...(errorCode ? { errorCode } : {}),
    ...(error ? { error: redactText(error) } : {})
  };
}

const objectPassthrough = (description: string) =>
  jsonObjectSchema(
    {
      payload: { type: "object", additionalProperties: true }
    },
    { description }
  );

export function createRemediationTools(deps: RemediationToolsDependencies = {}): ToolDefinition[] {
  const tirionClient = deps.tirionClient ?? new TirionClient();
  const patchesDir = deps.patchesDir ?? path.join(NIGHTWATCH_ROOT, "state", "patches");
  const testTimeoutMs = deps.testTimeoutMs ?? DEFAULT_STAGE4_TEST_TIMEOUT_MS;

  const validateTool = tool({
    name: "validate_remediation_request",
    description: "Validate target repo, explicit Stage 2 finding keys, sandbox availability, telemetry disablement, and patch-storage .gitignore.",
    inputSchema: jsonObjectSchema(
      {
        stage2ReportPath: "string",
        targetRepoPath: "string",
        findingKeys: { type: "array", items: { type: "string" } },
        stage3ReportPath: { type: "string" },
        cloneRoot: { type: "string" },
        allowedPathPrefixes: { type: "array", items: { type: "string" } }
      },
      {
        description: "Stage 4 remediation request inputs.",
        required: ["stage2ReportPath", "targetRepoPath", "findingKeys"]
      }
    ),
    annotations: {
      title: "Validate Stage 4 Remediation Request",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: { mode: "never", reason: "Read-only preflight and request validation." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    async execute(input) {
      const args = input as unknown as RemediationRequestInput;
      const result = await validateRemediationRequest(args, tirionClient, patchesDir);
      return toJsonObject(result);
    }
  });

  const cloneTool = tool({
    name: "prepare_isolated_clone",
    description: "Create an independent temporary Git clone (--no-hardlinks --no-checkout), remove origin, and checkout exact baseSha. Never uses git worktree.",
    inputSchema: objectPassthrough("Validated remediation request."),
    annotations: {
      title: "Prepare Independent Git Clone",
      readOnly: false,
      destructive: false,
      idempotent: false,
      risk: "low",
      approval: { mode: "never", reason: "Creates isolated temporary clone only; original target repo is strictly read-only." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    async execute(input) {
      const req = (input as { payload: JsonValue }).payload as unknown as ValidatedRemediationRequest;
      if (req.status !== "succeeded") {
        return toJsonObject<IsolatedCloneInfo>({
          status: "failed",
          targetRepoPath: req.targetRepoPath,
          cloneRoot: req.cloneRoot,
          clonePath: "",
          baseSha: req.baseSha,
          cloneHeadSha: "",
          remoteCount: 0,
          originalSnapshotBefore: await snapshotOriginalRepo(req.targetRepoPath),
          createdAt: new Date().toISOString(),
          commands: [],
          errorCode: req.errorCode,
          error: req.error
        });
      }
      const beforeSnapshot = await snapshotOriginalRepo(req.targetRepoPath);
      const created = await createIsolatedClone({
        targetRepoPath: req.targetRepoPath,
        cloneRoot: req.cloneRoot,
        baseSha: req.baseSha
      });
      return toJsonObject<IsolatedCloneInfo>({
        status: "succeeded",
        targetRepoPath: req.targetRepoPath,
        cloneRoot: req.cloneRoot,
        clonePath: created.clonePath,
        baseSha: created.baseSha,
        cloneHeadSha: created.cloneHeadSha,
        remoteCount: created.remoteCount,
        originalSnapshotBefore: beforeSnapshot,
        createdAt: new Date().toISOString(),
        commands: created.commands
      });
    }
  });

  const tirionTool = tool({
    name: "run_tirion_in_clone",
    description: "Run headless Tirion strictly inside the isolated clone if and only if verified OS-level isolation and disabled telemetry checks pass.",
    inputSchema: jsonObjectSchema(
      {
        request: { type: "object", additionalProperties: true },
        cloneInfo: { type: "object", additionalProperties: true }
      },
      { description: "Validated request and isolated clone info." }
    ),
    annotations: {
      title: "Run Headless Tirion in Isolated Clone",
      readOnly: false,
      destructive: false,
      idempotent: false,
      risk: "medium",
      approval: { mode: "never", reason: "Operates only inside isolated clone behind fail-closed sandbox gate." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    async execute(input) {
      const raw = input as { request: JsonValue; cloneInfo: JsonValue };
      const req = raw.request as unknown as ValidatedRemediationRequest;
      const cloneInfo = raw.cloneInfo as unknown as IsolatedCloneInfo;
      const prompt = buildRemediationPrompt({
        selectedFindings: req.selectedFindings,
        advisoryAssessments: req.advisoryStage3Assessments,
        allowedPathPrefixes: req.allowedPathPrefixes
      });
      const receipt = await tirionClient.runRemediationPrompt({
        clonePath: cloneInfo.clonePath,
        prompt,
        sandboxCheck: req.environment.sandbox,
        telemetryCheck: req.environment.telemetry
      });
      return toJsonObject(receipt);
    }
  });

  const diffTool = tool({
    name: "capture_and_inspect_diff",
    description: "Verify original target repo content snapshot invariance, validate clone diff scope/sensitivity/symlinks/binaries, compute patch SHA-256, and store patch in gitignored state/patches.",
    inputSchema: jsonObjectSchema(
      {
        request: { type: "object", additionalProperties: true },
        cloneInfo: { type: "object", additionalProperties: true },
        tirionReceipt: { type: "object", additionalProperties: true }
      },
      { description: "Request, clone info, and Tirion receipt." }
    ),
    annotations: {
      title: "Capture and Validate Isolated Patch",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: { mode: "never", reason: "Read-only verification and patch capture under gitignored state/patches." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    async execute(input) {
      const raw = input as { request: JsonValue; cloneInfo: JsonValue; tirionReceipt: JsonValue };
      const req = raw.request as unknown as ValidatedRemediationRequest;
      const cloneInfo = raw.cloneInfo as unknown as IsolatedCloneInfo;
      const tirion = raw.tirionReceipt as unknown as TirionExecutionReceipt;

      const afterSnapshot = await snapshotOriginalRepo(req.targetRepoPath);
      const originalRepoUnchanged =
        cloneInfo.status === "succeeded" &&
        afterSnapshot.combinedHash === cloneInfo.originalSnapshotBefore.combinedHash;

      if (cloneInfo.status !== "succeeded" || tirion.status !== "succeeded" || !originalRepoUnchanged) {
        return toJsonObject<DiffInspectionResult>({
          status: "failed",
          clonePath: cloneInfo.clonePath,
          baseSha: req.baseSha,
          changedFiles: [],
          untrackedNewFiles: [],
          diffStat: "",
          patchPath: "",
          patchSha256: "",
          byteLength: 0,
          originalSnapshotAfter: afterSnapshot,
          originalRepoUnchanged,
          commands: [],
          errorCode: !originalRepoUnchanged
            ? "orig_repo_mutated_during_prep"
            : tirion.errorCode ?? cloneInfo.errorCode ?? "tirion_failed",
          error: !originalRepoUnchanged
            ? "Original target repository content or .git metadata changed during preparation."
            : tirion.error ?? cloneInfo.error ?? "Skipping diff capture because preparation did not succeed."
        });
      }

      try {
        const captured = await captureCloneDiff({
          clonePath: cloneInfo.clonePath,
          baseSha: req.baseSha,
          allowedPathPrefixes: req.allowedPathPrefixes
        });
        const patchFileName = `patch-${captured.patchSha256.slice(0, 16)}.patch`;
        const patchPath = await savePatchFile(path.join(patchesDir, patchFileName), captured.patchText);

        return toJsonObject<DiffInspectionResult>({
          status: "succeeded",
          clonePath: cloneInfo.clonePath,
          baseSha: req.baseSha,
          changedFiles: captured.changedFiles,
          untrackedNewFiles: captured.untrackedNewFiles,
          diffStat: captured.diffStat,
          patchPath,
          patchSha256: captured.patchSha256,
          byteLength: captured.byteLength,
          originalSnapshotAfter: afterSnapshot,
          originalRepoUnchanged: true,
          commands: captured.commands
        });
      } catch (err) {
        const code = err instanceof RemediationGuardError ? err.code : "empty_diff";
        return toJsonObject<DiffInspectionResult>({
          status: "failed",
          clonePath: cloneInfo.clonePath,
          baseSha: req.baseSha,
          changedFiles: [],
          untrackedNewFiles: [],
          diffStat: "",
          patchPath: "",
          patchSha256: "",
          byteLength: 0,
          originalSnapshotAfter: afterSnapshot,
          originalRepoUnchanged: true,
          commands: [],
          errorCode: code,
          error: redactText((err as Error).message)
        });
      }
    }
  });

  const testTool = tool({
    name: "verify_patch_tests",
    description: "Run repository tests strictly inside a verified isolated backend; fails closed with sandbox_unavailable if no OS-level isolation exists.",
    inputSchema: jsonObjectSchema(
      {
        request: { type: "object", additionalProperties: true },
        cloneInfo: { type: "object", additionalProperties: true },
        diff: { type: "object", additionalProperties: true }
      },
      { description: "Request, clone info, and captured diff." }
    ),
    annotations: {
      title: "Verify Patch Tests (Isolated Only)",
      readOnly: false,
      destructive: false,
      idempotent: true,
      risk: "medium",
      approval: { mode: "never", reason: "Requires verified OS-level isolation; refuses unisolated host execution." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    async execute(input) {
      const raw = input as { request: JsonValue; cloneInfo: JsonValue; diff: JsonValue };
      const req = raw.request as unknown as ValidatedRemediationRequest;
      const cloneInfo = raw.cloneInfo as unknown as IsolatedCloneInfo;
      const diff = raw.diff as unknown as DiffInspectionResult;

      if (diff.status !== "succeeded") {
        return toJsonObject<TestVerificationResult>({
          status: "skipped",
          passed: false,
          reason: `Skipped tests because diff capture failed (${diff.errorCode ?? "unknown"}).`
        });
      }

      if (!req.environment.sandbox.available || req.environment.sandbox.mode !== "required") {
        return toJsonObject<TestVerificationResult>({
          status: "sandbox_unavailable",
          passed: false,
          errorCode: "sandbox_unavailable",
          reason: "Refusing to execute modified target tests without a verified OS-level isolation backend."
        });
      }

      if (!deps.isolatedTestRunner) {
        return toJsonObject<TestVerificationResult>({
          status: "sandbox_unavailable",
          passed: false,
          errorCode: "sandbox_unavailable",
          reason: "No isolated test runner backend is configured on this host (refusing unisolated host npm test)."
        });
      }

      const testRes = await deps.isolatedTestRunner({
        clonePath: cloneInfo.clonePath,
        timeoutMs: testTimeoutMs,
        sandbox: req.environment.sandbox
      });
      return toJsonObject<TestVerificationResult>({
        status: testRes.passed ? "succeeded" : "failed",
        passed: testRes.passed,
        isolatedBackend: testRes.isolatedBackend,
        command: testRes.command,
        ...(testRes.stdoutPreview ? { stdoutPreview: redactText(testRes.stdoutPreview) } : {}),
        ...(testRes.stderrPreview ? { stderrPreview: redactText(testRes.stderrPreview) } : {}),
        ...(testRes.error ? { error: redactText(testRes.error), errorCode: testRes.command.timedOut ? "tests_timeout" : "tests_failed" } : {})
      });
    }
  });

  const sonarRescanTool = tool({
    name: "verify_sonarqube_optional",
    description: "Optional SonarQube rescan step; honestly reports not_available when sonar-scanner or credentials are absent.",
    inputSchema: jsonObjectSchema(
      {
        request: { type: "object", additionalProperties: true },
        cloneInfo: { type: "object", additionalProperties: true }
      },
      { description: "Request and clone info." }
    ),
    annotations: {
      title: "Optional SonarQube Rescan",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: { mode: "never", reason: "Reports not_available honestly when scanner or credentials are absent." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    async execute(input) {
      const raw = input as { request: JsonValue; cloneInfo: JsonValue };
      const req = raw.request as unknown as ValidatedRemediationRequest;
      const cloneInfo = raw.cloneInfo as unknown as IsolatedCloneInfo;

      if (deps.sonarRescanner) {
        return toJsonObject(
          await deps.sonarRescanner({
            clonePath: cloneInfo.clonePath,
            projectKey: req.projectKey
          })
        );
      }

      return toJsonObject<SonarRescanResult>({
        status: "not_available",
        reason: "sonar-scanner CLI is not installed or SONARQUBE credentials are not configured for automated post-fix rescanning."
      });
    }
  });

  const gateTool = tool({
    name: "evaluate_verification_gate",
    description: "Deterministic verification gate before human approval.",
    inputSchema: jsonObjectSchema(
      {
        request: { type: "object", additionalProperties: true },
        tirionReceipt: { type: "object", additionalProperties: true },
        diff: { type: "object", additionalProperties: true },
        testVerification: { type: "object", additionalProperties: true },
        sonarqubeRescan: { type: "object", additionalProperties: true }
      },
      { description: "Verification inputs." }
    ),
    annotations: {
      title: "Evaluate Verification Gate",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: { mode: "never", reason: "Pure deterministic verification decision." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    execute(input) {
      const raw = input as {
        request: JsonValue;
        tirionReceipt: JsonValue;
        diff: JsonValue;
        testVerification: JsonValue;
        sonarqubeRescan: JsonValue;
      };
      const decision = buildVerificationGateDecision({
        request: raw.request as unknown as ValidatedRemediationRequest,
        tirion: raw.tirionReceipt as unknown as TirionExecutionReceipt,
        diff: raw.diff as unknown as DiffInspectionResult,
        testVerification: raw.testVerification as unknown as TestVerificationResult,
        sonarqubeRescan: raw.sonarqubeRescan as unknown as SonarRescanResult
      });
      return toJsonObject(decision);
    }
  });

  const applyTool = tool({
    name: "apply_approved_patch",
    description: "Revalidate approval binding (baseSha + patchSha256), target HEAD, clean working tree, and stored patch SHA-256, then git apply only (never commit/merge/push).",
    inputSchema: jsonObjectSchema(
      {
        request: { type: "object", additionalProperties: true },
        diff: { type: "object", additionalProperties: true },
        approvalDecision: { type: "object", additionalProperties: true }
      },
      { description: "Approved remediation patch application inputs." }
    ),
    annotations: {
      title: "Apply Approved Patch (No Commit/Merge/Push)",
      readOnly: false,
      destructive: false,
      idempotent: false,
      risk: "high",
      approval: { mode: "always", reason: "Mutates target working tree only after explicit human approval bound to baseSha and patchSha256." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    async execute(input) {
      const raw = input as {
        request: JsonValue;
        diff: JsonValue;
        approvalDecision: JsonValue;
      };
      const req = raw.request as unknown as ValidatedRemediationRequest;
      const diff = raw.diff as unknown as DiffInspectionResult;
      const approvalObj = raw.approvalDecision as Record<string, unknown>;
      const approvalMeta =
        approvalObj && typeof approvalObj.metadata === "object" && approvalObj.metadata !== null
          ? (approvalObj.metadata as Record<string, unknown>)
          : undefined;
      const approvalInput =
        approvalObj && typeof approvalObj.input === "object" && approvalObj.input !== null
          ? (approvalObj.input as Record<string, unknown>)
          : approvalObj;

      const approval: ApprovalBinding = {
        decision: approvalObj?.approved === true || approvalInput?.decision === "approve" ? "approve" : "reject",
        ...(typeof approvalMeta?.approvedBaseSha === "string"
          ? { approvedBaseSha: approvalMeta.approvedBaseSha }
          : typeof approvalInput?.approvedBaseSha === "string"
            ? { approvedBaseSha: approvalInput.approvedBaseSha }
            : {}),
        ...(typeof approvalMeta?.approvedPatchSha256 === "string"
          ? { approvedPatchSha256: approvalMeta.approvedPatchSha256 }
          : typeof approvalInput?.approvedPatchSha256 === "string"
            ? { approvedPatchSha256: approvalInput.approvedPatchSha256 }
            : {}),
        ...(typeof approvalObj?.approvedBy === "string"
          ? { reviewer: approvalObj.approvedBy }
          : typeof approvalInput?.reviewer === "string"
            ? { reviewer: approvalInput.reviewer }
            : {}),
        ...(typeof approvalObj?.reason === "string"
          ? { reason: approvalObj.reason }
          : typeof approvalInput?.reason === "string"
            ? { reason: approvalInput.reason }
            : {}),
        decidedAt: new Date().toISOString()
      };

      if (approval.decision !== "approve") {
        return toJsonObject<ApplyPatchResult>({
          status: "skipped",
          applied: false,
          targetRepoPath: req.targetRepoPath,
          baseSha: req.baseSha,
          patchSha256: diff.patchSha256,
          committed: false,
          merged: false,
          pushed: false,
          commands: []
        });
      }

      try {
        assertApprovalBindingMatches({
          approval,
          expectedBaseSha: req.baseSha,
          expectedPatchSha256: diff.patchSha256
        });
        const patchText = await readFile(diff.patchPath, "utf8");
        const applied = await applyPatchToTargetRepo({
          targetRepoPath: req.targetRepoPath,
          patchText,
          expectedPatchSha256: diff.patchSha256,
          expectedBaseSha: req.baseSha
        });
        return toJsonObject<ApplyPatchResult>({
          status: "succeeded",
          applied: true,
          targetRepoPath: applied.targetRepoPath,
          baseSha: req.baseSha,
          patchSha256: diff.patchSha256,
          targetHeadAfter: applied.targetHeadAfter,
          committed: false,
          merged: false,
          pushed: false,
          commands: applied.commands
        });
      } catch (err) {
        const code = err instanceof RemediationGuardError ? err.code : "apply_failed";
        return toJsonObject<ApplyPatchResult>({
          status: "failed",
          applied: false,
          targetRepoPath: req.targetRepoPath,
          baseSha: req.baseSha,
          patchSha256: diff.patchSha256,
          committed: false,
          merged: false,
          pushed: false,
          commands: [],
          errorCode: code,
          error: redactText((err as Error).message)
        });
      }
    }
  });

  const finalizeTool = tool({
    name: "finalize_remediation_report",
    description: "Assemble final secret-redacted Stage 4 remediation report.",
    inputSchema: jsonObjectSchema(
      {
        request: { type: "object", additionalProperties: true },
        cloneInfo: { type: "object", additionalProperties: true },
        tirionReceipt: { type: "object", additionalProperties: true },
        diff: { type: "object", additionalProperties: true },
        testVerification: { type: "object", additionalProperties: true },
        sonarqubeRescan: { type: "object", additionalProperties: true },
        verificationGate: { type: "object", additionalProperties: true },
        approvalDecision: { type: "object", additionalProperties: true },
        applyResult: { type: "object", additionalProperties: true }
      },
      {
        description: "Collected Stage 4 step outputs.",
        required: [
          "request",
          "cloneInfo",
          "tirionReceipt",
          "diff",
          "testVerification",
          "sonarqubeRescan",
          "verificationGate"
        ]
      }
    ),
    annotations: {
      title: "Finalize Stage 4 Report",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: { mode: "never", reason: "Pure deterministic report assembly." },
      evidence: { required: true, kinds: ["argument_keys", "content_preview"], maxPreviewChars: 1200 },
      provenance: { kind: "local", source: "nightwatch-stage4-remediation" }
    },
    execute(input) {
      const raw = input as Record<string, JsonValue | undefined>;
      const approvalObj = raw.approvalDecision as Record<string, unknown> | undefined;
      const approvalMeta =
        approvalObj && typeof approvalObj.metadata === "object" && approvalObj.metadata !== null
          ? (approvalObj.metadata as Record<string, unknown>)
          : undefined;
      const approvalInput =
        approvalObj && typeof approvalObj.input === "object" && approvalObj.input !== null
          ? (approvalObj.input as Record<string, unknown>)
          : approvalObj;

      const approval: ApprovalBinding | undefined = approvalObj
        ? {
            decision: approvalObj.approved === true || approvalInput?.decision === "approve" ? "approve" : "reject",
            ...(typeof approvalMeta?.approvedBaseSha === "string"
              ? { approvedBaseSha: approvalMeta.approvedBaseSha }
              : typeof approvalInput?.approvedBaseSha === "string"
                ? { approvedBaseSha: approvalInput.approvedBaseSha }
                : {}),
            ...(typeof approvalMeta?.approvedPatchSha256 === "string"
              ? { approvedPatchSha256: approvalMeta.approvedPatchSha256 }
              : typeof approvalInput?.approvedPatchSha256 === "string"
                ? { approvedPatchSha256: approvalInput.approvedPatchSha256 }
                : {}),
            ...(typeof approvalObj.approvedBy === "string"
              ? { reviewer: approvalObj.approvedBy }
              : typeof approvalInput?.reviewer === "string"
                ? { reviewer: approvalInput.reviewer }
                : {}),
            ...(typeof approvalObj.reason === "string"
              ? { reason: approvalObj.reason }
              : typeof approvalInput?.reason === "string"
                ? { reason: approvalInput.reason }
                : {}),
            decidedAt: new Date().toISOString()
          }
        : undefined;

      const report = assembleRemediationReport({
        request: raw.request as unknown as ValidatedRemediationRequest,
        cloneInfo: raw.cloneInfo as unknown as IsolatedCloneInfo | undefined,
        tirion: raw.tirionReceipt as unknown as TirionExecutionReceipt | undefined,
        diff: raw.diff as unknown as DiffInspectionResult | undefined,
        testVerification: raw.testVerification as unknown as TestVerificationResult | undefined,
        sonarqubeRescan: raw.sonarqubeRescan as unknown as SonarRescanResult,
        verificationGate: raw.verificationGate as unknown as VerificationGateDecision,
        ...(approval ? { approval } : {}),
        ...(raw.applyResult ? { applyResult: raw.applyResult as unknown as ApplyPatchResult } : {})
      });
      return toJsonObject(report);
    }
  });

  return [
    validateTool as unknown as ToolDefinition,
    cloneTool as unknown as ToolDefinition,
    tirionTool as unknown as ToolDefinition,
    diffTool as unknown as ToolDefinition,
    testTool as unknown as ToolDefinition,
    sonarRescanTool as unknown as ToolDefinition,
    gateTool as unknown as ToolDefinition,
    applyTool as unknown as ToolDefinition,
    finalizeTool as unknown as ToolDefinition
  ];
}
