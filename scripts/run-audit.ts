import { resumeStage1Audit, runStage1Audit } from "../omega/audit-workflow.js";
import { TargetRepositoryError } from "../omega/security.js";

function parseArgs(argv: readonly string[]): {
  readonly repoPath?: string;
  readonly resumeRunId?: string;
  readonly storePath?: string;
} {
  let repoPath: string | undefined;
  let resumeRunId: string | undefined;
  let storePath: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--resume") {
      resumeRunId = argv[++i];
    } else if (arg === "--store") {
      storePath = argv[++i];
    } else if (!arg.startsWith("-") && repoPath === undefined) {
      repoPath = arg;
    }
  }

  return {
    ...(repoPath !== undefined ? { repoPath } : {}),
    ...(resumeRunId !== undefined ? { resumeRunId } : {}),
    ...(storePath !== undefined ? { storePath } : {})
  };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));

  if (!args.repoPath && !args.resumeRunId) {
    console.error("Usage:");
    console.error("  npm run audit -- <path-to-sample-repo> [--store <path>]");
    console.error("  npm run audit -- --resume <run-id> [--store <path>]");
    process.exitCode = 1;
    return;
  }

  const result = args.resumeRunId
    ? await resumeStage1Audit({
        runId: args.resumeRunId,
        ...(args.storePath !== undefined ? { storePath: args.storePath } : {})
      })
    : await runStage1Audit({
        repoPath: args.repoPath!,
        ...(args.storePath !== undefined ? { storePath: args.storePath } : {})
      });

  console.log(
    JSON.stringify(
      {
        runId: result.record.id,
        workflowId: result.record.workflowId,
        status: result.record.status,
        supersteps: result.run.supersteps,
        checkpointCount: result.run.checkpoints.length,
        storePath: result.storePath,
        evidenceFilePath: result.evidenceFilePath ?? null,
        summary: result.report?.summary ?? null,
        remediation: result.report?.remediation ?? { enabled: false }
      },
      null,
      2
    )
  );

  if (result.record.status === "failed" || result.record.status === "refused") {
    process.exitCode = 1;
  }
}

main().catch((error: unknown) => {
  if (error instanceof TargetRepositoryError) {
    console.error(`Refused target repository [${error.code}]: ${error.message}`);
  } else {
    console.error(error instanceof Error ? error.message : String(error));
  }
  process.exitCode = 1;
});
