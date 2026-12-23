import path from "node:path";
import { fileURLToPath } from "node:url";
import type { JsonObject } from "@future-agi/omega-core";
import {
  DEFAULT_AGENT_RUNS_DIR,
  loadAgentTaskState,
  resumeNightWatchAgent,
  runNightWatchAgent
} from "../omega/agent-workflow.js";
import { OllamaClient, loadOllamaConfigFromEnv } from "../omega/ollama-client.js";
import { redactJsonWithEnv, redactTextWithEnv } from "../omega/pipeline-manifest.js";
import { RemediationGuardError } from "../omega/remediation-guards.js";
import { DEFAULT_OLLAMA_MODEL } from "../omega/risk-types.js";
import {
  DEFAULT_PIPELINE_SONAR_BRANCH,
  DEFAULT_PIPELINE_SONAR_PROJECT,
  DEFAULT_PIPELINE_TARGET_REPO
} from "./run-pipeline.js";

interface AgentCliArgs {
  readonly mode: "run" | "resume" | "approve" | "reject" | "status" | "help";
  readonly taskId?: string;
  readonly targetRepoPath: string;
  readonly sonarProjectKey: string;
  readonly sonarBranch: string;
  readonly stage2ReportPath?: string;
  readonly model?: string;
  readonly allowHostTests: boolean;
  readonly enableTirion: boolean;
  readonly remediateFindingKeys: readonly string[];
  readonly cloneRoot?: string;
  readonly allowedPathPrefixes: readonly string[];
  readonly approvedBaseSha?: string;
  readonly approvedPatchSha256?: string;
  readonly storePath?: string;
  readonly runsDir?: string;
  readonly reviewer?: string;
  readonly reason?: string;
}

function parseAgentArgs(argv: readonly string[]): AgentCliArgs {
  let mode: AgentCliArgs["mode"] = "run";
  let taskId: string | undefined;
  let targetRepoPath = DEFAULT_PIPELINE_TARGET_REPO;
  let sonarProjectKey = DEFAULT_PIPELINE_SONAR_PROJECT;
  let sonarBranch = DEFAULT_PIPELINE_SONAR_BRANCH;
  let stage2ReportPath: string | undefined;
  let model: string | undefined;
  let allowHostTests = false;
  let enableTirion = false;
  let remediateFindingKeys: string[] = [];
  let cloneRoot: string | undefined;
  let allowedPathPrefixes: string[] = [];
  let approvedBaseSha: string | undefined;
  let approvedPatchSha256: string | undefined;
  let storePath: string | undefined;
  let runsDir: string | undefined;
  let reviewer: string | undefined;
  let reason: string | undefined;

  const readVal = (flag: string, i: number): string => {
    const val = argv[i + 1];
    if (!val || val.startsWith("-")) {
      throw new Error(`Missing value for ${flag}.`);
    }
    return val;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--allow-best-effort-sandbox" || arg === "--skip-sandbox" || arg === "--unsafe-no-sandbox") {
      throw new RemediationGuardError(
        "sandbox_unavailable",
        `Flag "${arg}" is forbidden. NightWatch never permits bypassing the fail-closed OS sandbox gate.`
      );
    }
    if (arg === "--help" || arg === "-h") {
      mode = "help";
    } else if (arg === "--resume") {
      mode = "resume";
      taskId = readVal(arg, i);
      i += 1;
    } else if (arg === "--approve") {
      mode = "approve";
      taskId = readVal(arg, i);
      i += 1;
    } else if (arg === "--reject") {
      mode = "reject";
      taskId = readVal(arg, i);
      i += 1;
    } else if (arg === "--status") {
      mode = "status";
      taskId = readVal(arg, i);
      i += 1;
    } else if (arg === "--task-id") {
      taskId = readVal(arg, i);
      i += 1;
    } else if (arg === "--target") {
      targetRepoPath = readVal(arg, i);
      i += 1;
    } else if (arg === "--project") {
      sonarProjectKey = readVal(arg, i);
      i += 1;
    } else if (arg === "--branch") {
      sonarBranch = readVal(arg, i);
      i += 1;
    } else if (arg === "--stage2") {
      stage2ReportPath = readVal(arg, i);
      i += 1;
    } else if (arg === "--model") {
      model = readVal(arg, i);
      i += 1;
    } else if (arg === "--run-tests") {
      allowHostTests = true;
    } else if (arg === "--enable-tirion") {
      enableTirion = true;
    } else if (arg === "--findings" || arg === "--remediate-findings") {
      remediateFindingKeys = readVal(arg, i).split(",").map((s) => s.trim()).filter(Boolean);
      i += 1;
    } else if (arg === "--clone-root") {
      cloneRoot = readVal(arg, i);
      i += 1;
    } else if (arg === "--allow-path") {
      allowedPathPrefixes = readVal(arg, i).split(",").map((s) => s.trim()).filter(Boolean);
      i += 1;
    } else if (arg === "--base-sha") {
      approvedBaseSha = readVal(arg, i);
      i += 1;
    } else if (arg === "--patch-sha256") {
      approvedPatchSha256 = readVal(arg, i);
      i += 1;
    } else if (arg === "--store") {
      storePath = readVal(arg, i);
      i += 1;
    } else if (arg === "--runs-dir") {
      runsDir = readVal(arg, i);
      i += 1;
    } else if (arg === "--reviewer") {
      reviewer = readVal(arg, i);
      i += 1;
    } else if (arg === "--reason") {
      reason = readVal(arg, i);
      i += 1;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return {
    mode,
    targetRepoPath,
    sonarProjectKey,
    sonarBranch,
    allowHostTests,
    enableTirion,
    remediateFindingKeys,
    allowedPathPrefixes,
    ...(taskId !== undefined ? { taskId } : {}),
    ...(stage2ReportPath !== undefined ? { stage2ReportPath } : {}),
    ...(model !== undefined ? { model } : {}),
    ...(cloneRoot !== undefined ? { cloneRoot } : {}),
    ...(approvedBaseSha !== undefined ? { approvedBaseSha } : {}),
    ...(approvedPatchSha256 !== undefined ? { approvedPatchSha256 } : {}),
    ...(storePath !== undefined ? { storePath } : {}),
    ...(runsDir !== undefined ? { runsDir } : {}),
    ...(reviewer !== undefined ? { reviewer } : {}),
    ...(reason !== undefined ? { reason } : {})
  };
}

function printUsage(): void {
  console.log("Usage:");
  console.log("  npm run agent -- [options]");
  console.log("  npm run agent -- --enable-tirion --findings <key1,key2> [--allow-path src/,tests/] [--clone-root <dir>]");
  console.log("  npm run agent -- --resume <task-id> [--store <path>] [--runs-dir <path>]");
  console.log("  npm run agent -- --approve <task-id> [--base-sha <sha> --patch-sha256 <sha256>] [--reviewer <name>] [--reason <text>]");
  console.log("  npm run agent -- --reject <task-id> [--reviewer <name>] [--reason <text>]");
  console.log("  npm run agent -- --status <task-id> [--runs-dir <path>]");
  console.log("");
  console.log("Options:");
  console.log(`  --target <path>        External target repository (default: ${DEFAULT_PIPELINE_TARGET_REPO})`);
  console.log(`  --project <key>        SonarQube Cloud project key (default: ${DEFAULT_PIPELINE_SONAR_PROJECT})`);
  console.log(`  --branch <name>        SonarQube Cloud branch (default: ${DEFAULT_PIPELINE_SONAR_BRANCH})`);
  console.log("  --stage2 <path>        Use an existing Stage 2 report JSON instead of live SonarQube fetch");
  console.log(`  --model <name>         Local Ollama model (default: OLLAMA_MODEL or ${DEFAULT_OLLAMA_MODEL})`);
  console.log("  --run-tests            Explicitly enable running target npm test (secret-stripped minimal env)");
  console.log("  --enable-tirion        Delegate selected findings to Stage 4 Tirion (independent clone, required sandbox)");
  console.log("  --findings <k1,k2>     Explicit Stage 2 finding keys required with --enable-tirion");
  console.log("  --allow-path <p1,p2>   Optional allowed path prefixes for Stage 4 diff inspection (default: src/,tests/)");
  console.log("  --clone-root <dir>     Optional isolated clone root outside NightWatch and target repo");
  console.log("  --base-sha <sha>       Required with --approve when Stage 4 prepared a patch");
  console.log("  --patch-sha256 <hash>  Required with --approve when Stage 4 prepared a patch");
  console.log("  --task-id <id>         Explicit task ID for a new agent run");
  console.log("  --store <path>         Override Omega workflow store path");
  console.log("  --runs-dir <path>      Override evidence directory (task state saved in <runs-dir>/agent/)");
  console.log("  --reviewer <name>      Human reviewer name for --approve/--reject");
  console.log("  --reason <text>        Optional rationale for --approve/--reject");
  console.log("  -h, --help             Show this help message");
}

async function main(): Promise<void> {
  const args = parseAgentArgs(process.argv.slice(2));
  if (args.mode === "help") {
    printUsage();
    return;
  }

  const runsDir = args.runsDir ?? DEFAULT_AGENT_RUNS_DIR;
  if (args.mode === "status") {
    const { statePath, state } = loadAgentTaskState(runsDir, args.taskId!);
    console.log(
      JSON.stringify(
        redactJsonWithEnv({ statePath, ...state } as unknown as JsonObject, process.env),
        null,
        2
      )
    );
    return;
  }

  let interrupted = false;
  let signalName: "SIGINT" | "SIGTERM" | null = null;
  let signalCount = 0;

  const onSignal = (sig: "SIGINT" | "SIGTERM") => {
    signalCount += 1;
    signalName = sig;
    interrupted = true;
    if (signalCount === 1) {
      console.error(
        `Received ${sig}; waiting for active Omega step to settle so checkpoint persistence may finish (not guaranteed).`
      );
      return;
    }
    console.error(`Second ${sig} received; exiting immediately. In-flight checkpoint may NOT be saved.`);
    process.exit(sig === "SIGINT" ? 130 : 143);
  };

  const onSigint = () => onSignal("SIGINT");
  const onSigterm = () => onSignal("SIGTERM");
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);

  try {
    const ollamaCfg = loadOllamaConfigFromEnv(process.env);
    const ollamaClient = new OllamaClient({
      baseUrl: ollamaCfg.baseUrl,
      model: args.model ?? ollamaCfg.model,
      timeoutMs: ollamaCfg.timeoutMs
    });

    const result =
      args.mode === "run"
        ? await runNightWatchAgent({
            ...(args.taskId ? { taskId: args.taskId } : {}),
            targetRepoPath: args.targetRepoPath,
            sonarProjectKey: args.sonarProjectKey,
            sonarBranch: args.sonarBranch,
            ...(args.stage2ReportPath ? { stage2ReportPath: args.stage2ReportPath } : {}),
            allowHostTests: args.allowHostTests,
            enableTirion: args.enableTirion,
            remediateFindingKeys: args.remediateFindingKeys,
            ...(args.cloneRoot ? { cloneRoot: args.cloneRoot } : {}),
            allowedPathPrefixes: args.allowedPathPrefixes,
            ...(args.storePath ? { storePath: args.storePath } : {}),
            ...(args.runsDir ? { runsDir: args.runsDir } : {}),
            isInterrupted: () => interrupted,
            deps: { ollamaClient, env: process.env }
          })
        : await resumeNightWatchAgent({
            taskId: args.taskId!,
            ...(args.storePath ? { storePath: args.storePath } : {}),
            ...(args.runsDir ? { runsDir: args.runsDir } : {}),
            isInterrupted: () => interrupted,
            deps: { ollamaClient, env: process.env },
            ...(args.mode === "approve" || args.mode === "reject"
              ? {
                  approvalDecision: {
                    decision: args.mode,
                    ...(args.approvedBaseSha ? { approvedBaseSha: args.approvedBaseSha } : {}),
                    ...(args.approvedPatchSha256 ? { approvedPatchSha256: args.approvedPatchSha256 } : {}),
                    ...(args.reviewer ? { reviewer: args.reviewer } : {}),
                    ...(args.reason ? { reason: args.reason } : {})
                  }
                }
              : {})
          });

    const summary = {
      taskId: result.taskState.taskId,
      workflowId: result.taskState.workflowId,
      status: result.taskState.status,
      omegaRunId: result.record.id,
      resumedFromRunId: result.taskState.resumedFromRunId,
      completedSteps: result.taskState.completedSteps,
      checkpointCount: result.taskState.checkpointIds.length,
      approvalRequired: result.taskState.approvalRequired,
      approvalDecision: result.taskState.approvalDecision,
      proposalDigestSha256: result.taskState.proposalDigestSha256,
      tirionStatus: result.taskState.stage4Status,
      stage4RunId: result.taskState.stage4RunId,
      stage4ApprovalRequired: result.taskState.stage4ApprovalRequired,
      stage4BaseSha: result.taskState.stage4BaseSha,
      stage4PatchSha256: result.taskState.stage4PatchSha256,
      statePath: result.statePath,
      evidenceFilePath: result.evidenceFilePath,
      qualityGateAlertStatus: result.report?.sonarAndRisk.qualityGateAlertStatus ?? null,
      codeModified: result.report?.sideEffects.codeModified ?? false,
      committed: false,
      merged: false,
      pushed: false
    };

    console.log(JSON.stringify(redactJsonWithEnv(summary as unknown as JsonObject, process.env), null, 2));

    if (interrupted) {
      process.exitCode = signalName === "SIGTERM" ? 143 : 130;
    } else if (result.taskState.status === "failed") {
      process.exitCode = 1;
    }
  } finally {
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  main().catch((err: unknown) => {
    console.error(`Agent error: ${redactTextWithEnv(err instanceof Error ? err.message : String(err), process.env)}`);
    process.exitCode = 1;
  });
}
