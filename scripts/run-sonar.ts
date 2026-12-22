import { SonarQubeError } from "../omega/sonarqube-client.js";
import { resumeSonarQubeAudit, runSonarQubeAudit } from "../omega/sonarqube-workflow.js";

function parseArgs(argv: readonly string[]): {
  readonly projectKey?: string;
  readonly branch?: string;
  readonly pullRequest?: string;
  readonly resumeRunId?: string;
  readonly storePath?: string;
} {
  let projectKey: string | undefined;
  let branch: string | undefined;
  let pullRequest: string | undefined;
  let resumeRunId: string | undefined;
  let storePath: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--project") {
      projectKey = argv[++i];
    } else if (arg === "--branch") {
      branch = argv[++i];
    } else if (arg === "--pr") {
      pullRequest = argv[++i];
    } else if (arg === "--resume") {
      resumeRunId = argv[++i];
    } else if (arg === "--store") {
      storePath = argv[++i];
    }
  }

  return {
    ...(projectKey !== undefined ? { projectKey } : {}),
    ...(branch !== undefined ? { branch } : {}),
    ...(pullRequest !== undefined ? { pullRequest } : {}),
    ...(resumeRunId !== undefined ? { resumeRunId } : {}),
    ...(storePath !== undefined ? { storePath } : {})
  };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));

  const result = args.resumeRunId
    ? await resumeSonarQubeAudit({
        runId: args.resumeRunId,
        ...(args.storePath !== undefined ? { storePath: args.storePath } : {})
      })
    : await runSonarQubeAudit({
        ...(args.projectKey !== undefined ? { projectKey: args.projectKey } : {}),
        ...(args.branch !== undefined ? { branch: args.branch } : {}),
        ...(args.pullRequest !== undefined ? { pullRequest: args.pullRequest } : {}),
        ...(args.storePath !== undefined ? { storePath: args.storePath } : {})
      });

  console.log(
    JSON.stringify(
      {
        runId: result.record.id,
        workflowId: result.record.workflowId,
        status: result.record.status,
        overallStatus: result.report?.overallStatus ?? null,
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
  if (error instanceof SonarQubeError) {
    console.error(`SonarQube error [${error.code}]: ${error.message}`);
  } else {
    console.error(error instanceof Error ? error.message : String(error));
  }
  process.exitCode = 1;
});
