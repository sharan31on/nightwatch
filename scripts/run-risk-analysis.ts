import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { OllamaClient, OllamaClientError } from "../omega/ollama-client.js";
import { RiskSchemaError } from "../omega/risk-schema.js";
import { resumeRiskAnalysis, runRiskAnalysis } from "../omega/risk-workflow.js";
import { NIGHTWATCH_ROOT } from "../omega/security.js";

function parseArgs(argv: readonly string[]): {
  readonly inputPath?: string;
  readonly resumeRunId?: string;
  readonly model?: string;
  readonly storePath?: string;
} {
  let inputPath: string | undefined;
  let resumeRunId: string | undefined;
  let model: string | undefined;
  let storePath: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--input") {
      inputPath = argv[++i];
    } else if (arg === "--resume") {
      resumeRunId = argv[++i];
    } else if (arg === "--model") {
      model = argv[++i];
    } else if (arg === "--store") {
      storePath = argv[++i];
    }
  }

  return {
    ...(inputPath !== undefined ? { inputPath } : {}),
    ...(resumeRunId !== undefined ? { resumeRunId } : {}),
    ...(model !== undefined ? { model } : {}),
    ...(storePath !== undefined ? { storePath } : {})
  };
}

async function findLatestStage2RunFile(): Promise<string | undefined> {
  const runsDir = path.join(NIGHTWATCH_ROOT, "runs");
  let entries: string[];
  try {
    entries = await readdir(runsDir);
  } catch {
    return undefined;
  }

  const candidates: Array<{ filePath: string; generatedAt: string }> = [];
  for (const name of entries) {
    if (!name.endsWith(".json")) continue;
    const full = path.join(runsDir, name);
    try {
      const parsed = JSON.parse(await readFile(full, "utf8")) as {
        workflowId?: string;
        status?: string;
        endedAt?: string;
        report?: { schemaVersion?: string; overallStatus?: string };
      };
      if (
        parsed.workflowId === "nightwatch-stage2-sonarqube" &&
        parsed.status === "succeeded" &&
        parsed.report?.schemaVersion === "nightwatch.stage2-sonarqube/v1" &&
        parsed.report.overallStatus === "completed"
      ) {
        candidates.push({ filePath: full, generatedAt: parsed.endedAt ?? "" });
      }
    } catch {
      // Skip unreadable files.
    }
  }

  candidates.sort((a, b) => b.generatedAt.localeCompare(a.generatedAt));
  return candidates[0]?.filePath;
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const client = args.model ? new OllamaClient({ model: args.model }) : new OllamaClient();

  if (args.resumeRunId) {
    const resumed = await resumeRiskAnalysis({
      runId: args.resumeRunId,
      client,
      ...(args.storePath !== undefined ? { storePath: args.storePath } : {})
    });
    console.log(
      JSON.stringify(
        {
          runId: resumed.record.id,
          workflowId: resumed.record.workflowId,
          status: resumed.record.status,
          overallStatus: resumed.report?.overallStatus ?? null,
          checkpointCount: resumed.run.checkpoints.length,
          checkpointGranularity: "workflow_step",
          evidenceFilePath: resumed.evidenceFilePath ?? null,
          summary: resumed.report?.summary ?? null,
          remediation: resumed.report?.remediation ?? { enabled: false, tirionInvoked: false }
        },
        null,
        2
      )
    );
    return;
  }

  const reportPath = args.inputPath ?? await findLatestStage2RunFile();
  if (!reportPath) {
    console.error("Usage: npm run risk -- --input <stage2-run-evidence.json> [--model llama3.2:3b] [--store <path>]");
    console.error("No completed Stage 2 SonarQube evidence file was found under runs/.");
    process.exitCode = 1;
    return;
  }

  const result = await runRiskAnalysis({
    reportPath,
    client,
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
        checkpointGranularity: "workflow_step",
        evidenceFilePath: result.evidenceFilePath ?? null,
        advisoryNotice: result.report?.advisoryNotice ?? null,
        summary: result.report?.summary ?? null,
        remediation: result.report?.remediation ?? { enabled: false, tirionInvoked: false }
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
  if (error instanceof OllamaClientError || error instanceof RiskSchemaError) {
    console.error(`Risk analyst error [${error.code}]: ${error.message}`);
  } else {
    console.error(error instanceof Error ? error.message : String(error));
  }
  process.exitCode = 1;
});
