import { removeIsolatedClone } from "../omega/clone-manager.js";
import { DEFAULT_CLONE_ROOT, RemediationGuardError } from "../omega/remediation-guards.js";
import {
  resumeRemediation,
  runRemediationPreparation
} from "../omega/remediation-workflow.js";

function parseArgs(argv: readonly string[]): {
  readonly stage2?: string;
  readonly target?: string;
  readonly findings?: readonly string[];
  readonly stage3?: string;
  readonly cloneRoot?: string;
  readonly allowPaths?: readonly string[];
  readonly approveRunId?: string;
  readonly rejectRunId?: string;
  readonly resumeRunId?: string;
  readonly approvedBaseSha?: string;
  readonly approvedPatchSha256?: string;
  readonly reviewer?: string;
  readonly reason?: string;
  readonly cleanupClonePath?: string;
  readonly storePath?: string;
} {
  let stage2: string | undefined;
  let target: string | undefined;
  let findings: string[] | undefined;
  let stage3: string | undefined;
  let cloneRoot: string | undefined;
  let allowPaths: string[] | undefined;
  let approveRunId: string | undefined;
  let rejectRunId: string | undefined;
  let resumeRunId: string | undefined;
  let approvedBaseSha: string | undefined;
  let approvedPatchSha256: string | undefined;
  let reviewer: string | undefined;
  let reason: string | undefined;
  let cleanupClonePath: string | undefined;
  let storePath: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--allow-best-effort-sandbox" || arg === "--skip-sandbox" || arg === "--unsafe-no-sandbox") {
      throw new RemediationGuardError(
        "sandbox_unavailable",
        `Flag "${arg}" is forbidden. Stage 4 never permits bypassing the fail-closed OS sandbox gate.`
      );
    }
    if (arg === "--stage2") stage2 = argv[++i];
    else if (arg === "--target") target = argv[++i];
    else if (arg === "--findings") findings = (argv[++i] ?? "").split(",").map((s) => s.trim()).filter(Boolean);
    else if (arg === "--stage3") stage3 = argv[++i];
    else if (arg === "--clone-root") cloneRoot = argv[++i];
    else if (arg === "--allow-path") allowPaths = (argv[++i] ?? "").split(",").map((s) => s.trim()).filter(Boolean);
    else if (arg === "--approve") approveRunId = argv[++i];
    else if (arg === "--reject") rejectRunId = argv[++i];
    else if (arg === "--resume") resumeRunId = argv[++i];
    else if (arg === "--base-sha") approvedBaseSha = argv[++i];
    else if (arg === "--patch-sha256") approvedPatchSha256 = argv[++i];
    else if (arg === "--reviewer") reviewer = argv[++i];
    else if (arg === "--reason") reason = argv[++i];
    else if (arg === "--cleanup-clone") cleanupClonePath = argv[++i];
    else if (arg === "--store") storePath = argv[++i];
  }

  return {
    ...(stage2 ? { stage2 } : {}),
    ...(target ? { target } : {}),
    ...(findings ? { findings } : {}),
    ...(stage3 ? { stage3 } : {}),
    ...(cloneRoot ? { cloneRoot } : {}),
    ...(allowPaths ? { allowPaths } : {}),
    ...(approveRunId ? { approveRunId } : {}),
    ...(rejectRunId ? { rejectRunId } : {}),
    ...(resumeRunId ? { resumeRunId } : {}),
    ...(approvedBaseSha ? { approvedBaseSha } : {}),
    ...(approvedPatchSha256 ? { approvedPatchSha256 } : {}),
    ...(reviewer ? { reviewer } : {}),
    ...(reason ? { reason } : {}),
    ...(cleanupClonePath ? { cleanupClonePath } : {}),
    ...(storePath ? { storePath } : {})
  };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));

  if (args.cleanupClonePath) {
    const root = args.cloneRoot ?? process.env.NIGHTWATCH_CLONE_ROOT ?? DEFAULT_CLONE_ROOT;
    await removeIsolatedClone(root, args.cleanupClonePath);
    console.log(JSON.stringify({ status: "cleaned", cloneRoot: root, clonePath: args.cleanupClonePath }, null, 2));
    return;
  }

  if (args.approveRunId || args.rejectRunId || args.resumeRunId) {
    const runId = args.approveRunId ?? args.rejectRunId ?? args.resumeRunId!;
    const decision = args.approveRunId ? "approve" : args.rejectRunId ? "reject" : undefined;
    const result = await resumeRemediation({
      runId,
      ...(args.storePath ? { storePath: args.storePath } : {}),
      ...(decision
        ? {
            approvalDecision: {
              decision,
              ...(args.approvedBaseSha ? { approvedBaseSha: args.approvedBaseSha } : {}),
              ...(args.approvedPatchSha256 ? { approvedPatchSha256: args.approvedPatchSha256 } : {}),
              ...(args.reviewer ? { reviewer: args.reviewer } : {}),
              ...(args.reason ? { reason: args.reason } : {})
            }
          }
        : {})
    });
    console.log(
      JSON.stringify(
        {
          runId: result.record.id,
          status: result.record.status,
          overallStatus: result.report?.overallStatus ?? null,
          evidenceFilePath: result.evidenceFilePath ?? null,
          gitSideEffects: result.report?.gitSideEffects ?? { committed: false, merged: false, pushed: false },
          errorCode: result.report?.errorCode ?? null,
          error: result.report?.error ?? null
        },
        null,
        2
      )
    );
    return;
  }

  if (!args.stage2 || !args.target || !args.findings || args.findings.length === 0) {
    console.error(
      "Usage:\n" +
        "  npm run remediate -- --stage2 <report.json> --target <repo-dir> --findings <key1,key2> [--stage3 <report.json>] [--allow-path src/,tests/]\n" +
        "  npm run remediate -- --approve <runId> --base-sha <sha> --patch-sha256 <sha256> [--reviewer <name>] [--reason <text>]\n" +
        "  npm run remediate -- --reject <runId> [--reviewer <name>] [--reason <text>]\n" +
        "  npm run remediate -- --resume <runId>\n" +
        "  npm run remediate -- --cleanup-clone <clonePath> [--clone-root <dir>]"
    );
    process.exitCode = 2;
    return;
  }

  const result = await runRemediationPreparation({
    request: {
      stage2ReportPath: args.stage2,
      targetRepoPath: args.target,
      findingKeys: args.findings,
      ...(args.stage3 ? { stage3ReportPath: args.stage3 } : {}),
      ...(args.cloneRoot ? { cloneRoot: args.cloneRoot } : {}),
      ...(args.allowPaths ? { allowedPathPrefixes: args.allowPaths } : {})
    },
    ...(args.storePath ? { storePath: args.storePath } : {})
  });

  console.log(
    JSON.stringify(
      {
        runId: result.record.id,
        status: result.record.status,
        overallStatus: result.report?.overallStatus ?? null,
        evidenceFilePath: result.evidenceFilePath ?? null,
        errorCode: result.report?.errorCode ?? null,
        error: result.report?.error ?? null
      },
      null,
      2
    )
  );
  if (result.report?.overallStatus === "sandbox_unavailable" || result.report?.overallStatus === "failed") {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  const code = err instanceof RemediationGuardError ? err.code : "invalid_config";
  console.error(JSON.stringify({ status: "failed", errorCode: code, error: (err as Error).message }, null, 2));
  process.exitCode = 1;
});
