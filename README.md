# CyberNexus NightWatch

**Repository:** https://github.com/sharan31on/nightwatch

**NightWatch** is a TypeScript/Node.js DevSecOps auditing, risk-analysis, and fail-closed remediation orchestration system built on **Omega** (`@future-agi/omega-core` / `@future-agi/omega-sdk` `^1.9.0`), **SonarQube Cloud Web API V1**, **local Ollama (`llama3.2:3b`)**, and an isolated **Tirion CLI** remediation adapter.

Stage 1 local repository audit and Stage 4 remediation operate strictly on a separate target repository (for example, `nightwatch-sample-app`) and reject NightWatch's own repository and its subdirectories through `validateTargetRepoPath()` in `omega/security.ts` (`self_scan_forbidden`, verified in `tests/stage1-audit.test.ts`). Stage 2 SonarQube Cloud API querying is separate: it is **not** restricted by `validateTargetRepoPath()` and can query whichever project is configured via `SONARQUBE_PROJECT_KEY` (or `--project`). NightWatch's own repository has **not** been scanned by the local Stage 1 or Stage 4 workflows.

> [!IMPORTANT]
> **Honest Status Summary**
> - **Implemented & automated-tested (58/58 passing):** Stage 1 (read-only repo audit), Stage 2 (SonarQube Cloud client & workflow), Stage 3 (local Ollama Risk Analyst & factual-grounding validators), the integrated Stage 1–3 pipeline with durable manifest & resume (`omega/pipeline-manifest.ts`, `scripts/run-pipeline.ts`), and Stage 4 (remediation orchestration infrastructure, independent clone manager, guards, approval gate, and mocked workflow tests).
> - **Live-verified (against the separate sample repo `nightwatch-sample-app`):** Stage 1 local audit, Stage 2 SonarQube Cloud read-only fetch for `sharan31on_nightwatch-sample-app` (`alertStatus: "ERROR"`, 3 open findings — **not** passing), Stage 3 local Ollama `llama3.2:3b` risk analysis (3/3 sample findings assessed, 0 failures), and Stage 4 independent Git clone isolation preflight.
> - **SonarCloud project status (distinct from sample-app evidence):**
>   - `sharan31on_nightwatch-sample-app` (separate sample repo): live Stage 2 result shows `alertStatus: "ERROR"` (1 failing condition: `new_security_rating` actual `4` > threshold `1`).
>   - `sharan31on_nightwatch` (NightWatch's own repo, created for the hackathon Quality Gate requirement): Quality Gate is **`PASSED`** using the built-in **Sonar way** gate with **Automatic Analysis** enabled (latest analysis commit: `27c03ec8`, matching GitHub `main` commit `27c03ec`). Not all Sonar issues are resolved — the latest overview reported **19 open issues**, including **one low-impact security issue**.
> - **Blocked / unavailable / not yet verified:**
>   - **Stage 4 live remediation is BLOCKED (`sandbox_unavailable`)** on the current WSL host because `bubblewrap`, `docker`, `podman`, and `firejail` are absent and Linux user namespaces hold no capabilities. No live Tirion remediation has been executed, and live Tirion `--deny-tool` enforcement remains unverified.
>   - **Automated post-fix SonarCloud rescanning is `not_available`** (`sonar-scanner` CLI is not installed locally).
>   - **No six-hour unattended execution** and **no physical pull-the-plug crash test** have been performed. Checkpointing and resume are verified via deterministic workflow-step breakpoints.
>   - **Dashboard UI** (planned Vite + TypeScript light-theme web dashboard) is **not yet implemented**; NightWatch is currently CLI- and JSON-evidence-driven.

---

## Project Overview

NightWatch separates **authoritative static-analysis facts** from **advisory AI reasoning** and **human-gated remediation** across four deterministic Omega workflows:

| Stage | Workflow ID | Purpose | Status | Live Evidence |
|---|---|---|---|---|
| **Stage 1** | `nightwatch-stage1-audit` | Read-only local repo inventory, Git audit, and `npm audit` | Implemented, tested (10/10), live-verified | Local run `workflow_run_2b0379a5-9d5c-4de2-a38a-dee6a806221f` (`completed`, target unmodified) |
| **Stage 2** | `nightwatch-stage2-sonarqube` | Read-only SonarQube Cloud Web API V1 issue search & Quality Gate measures | Implemented, tested (12/12), live-verified on sample project | Local run `workflow_run_4a5069dd-c1eb-459a-a6a0-acdb2b65d2ee` on `sharan31on_nightwatch-sample-app` (3 open findings, `alertStatus: "ERROR"`) |
| **Stage 3** | `nightwatch-stage3-risk-analyst` | Local Ollama (`llama3.2:3b`) advisory risk analysis with strict schema & factual-grounding validation | Implemented, tested (12/12), live-verified | Local run `workflow_run_0f2f9752-00ba-4abe-a1d3-6319948a48a2` (3/3 assessed, 0 failures) |
| **Stage 4** | `nightwatch-stage4-remediation` | Fail-closed remediation using an independent temporary Git clone, telemetry-disabled Tirion adapter, SHA-256 patch binding, and Omega human approval | Infrastructure implemented & mocked-tested (6/6); clone preflight passed; **live remediation blocked (`sandbox_unavailable`)** | Isolation preflight passed; no live remediation run |
| **Dashboard** | *(Planned)* | Enterprise light-theme Vite + TypeScript UI | Planned — not implemented | None |

---

## Architecture

Each stage is built as an explicit **Omega `AgentWorkflow`** executed via `AgentWorkflowRunner`, backed by `NightWatchRunStore` (`FileWorkflowRunStore` with `durability: "sync"` and a per-run tool journal).

```text
Target Repository (external, e.g. nightwatch-sample-app)
   │
   ├── Stage 1: nightwatch-stage1-audit (read-only)
   │     repo_inventory -> git_audit -> npm_audit -> audit_report_assemble
   │
   ├── Stage 2: nightwatch-stage2-sonarqube (read-only HTTPS GET)
   │     sonarqube_issues_search -> sonarqube_quality_gate_measures -> sonarqube_report_assemble
   │     (authoritative findings + alert_status + quality_gate_details)
   │
   ├── Stage 3: nightwatch-stage3-risk-analyst (local Ollama loopback only, advisory)
   │     load_stage2_report -> risk_analyze_findings -> risk_summarize_project -> risk_report_assemble
   │     (keeps SonarQube facts verbatim & separate from advisory AI outputs)
   │
   └── Stage 4: nightwatch-stage4-remediation (fail-closed, independent clone)
         validate_remediation_request (sandbox + telemetry + .gitignore + target checks)
           -> prepare_isolated_clone (git clone --no-hardlinks --no-checkout, remote remove origin)
           -> run_tirion_in_clone (blocked unless verified OS sandbox + telemetry off)
           -> capture_and_inspect_diff (snapshot invariance, scope/sensitive/binary/symlink guards, patch SHA-256)
           -> verify_patch_tests (isolated backend only; refuses unisolated host npm test)
           -> verify_sonarqube_optional (reports not_available without sonar-scanner)
           -> evaluate_verification_gate
                ├── [failed] -> finalize_rejected_report
                └── [passed] -> human_approval (Omega approvalStep, status="waiting")
                                  ├── [reject]  -> finalize_human_rejected_report
                                  └── [approve] -> apply_approved_patch (rechecks HEAD, clean tree, patch SHA-256; git apply only)
                                                     -> finalize_applied_report
```

### Core Integrations

- **Omega Orchestration (`@future-agi/omega-core` & `@future-agi/omega-sdk` `^1.9.0`):**
  - Provides `defineWorkflow`, `toolStep`, `approvalStep`, `AgentWorkflowRunner`, `ToolRegistry`, `FileWorkflowRunStore`, tool journaling, breakpoint pause/resume, and secret redaction helpers (`redactSecretsInText`, `redactSecretsInJsonValue`).
  - Note: the repository also retains the initial `omega init` scaffold (`omega.agent.json`, `omega.workflow.json`, `omega.capabilities.json`, `tools.ts`, `skills.ts`, `quickstart.ts`, `scripts/check-scaffold.ts`) using the placeholder `echo` model. The working NightWatch stages live under `omega/` and `scripts/run-*.ts`.
- **SonarQube Cloud (`omega/sonarqube-client.ts`, `omega/sonarqube-tools.ts`, `omega/sonarqube-workflow.ts`):**
  - Read-only HTTPS `GET` requests using native `fetch` and `Authorization: Bearer` (`SONARQUBE_TOKEN`).
  - Uses `/api/issues/search` (`componentKeys`, `issueStatuses=OPEN,CONFIRMED`, pagination) and `/api/measures/component` (`component`, `metricKeys=alert_status,quality_gate_details`). Explicitly rejects the deprecated `qualitygates/project_status` endpoint, non-HTTPS URLs, and embedded credentials.
  - Handles retries for HTTP `429` (`Retry-After`), `AbortController` timeouts, and blocks redirects. Never logs or serializes `SONARQUBE_TOKEN`.
- **Local Ollama Risk Analysis (`omega/ollama-client.ts`, `omega/risk-schema.ts`, `omega/risk-tools.ts`, `omega/risk-workflow.ts`):**
  - Loopback-only (`127.0.0.1`, `localhost`, `::1`) `POST /api/chat` against `llama3.2:3b` (`stream: false`, `temperature: 0`, `redirect: "error"`). Rejects remote or paid API endpoints.
  - Preserves original Stage 2 findings and Quality Gate verbatim. AI outputs are explicitly tagged `classification: "advisory_recommendation"`, `authoritative: false`.
  - Attaches canonical `findingKey`, `impactArea`, and `qualityGateVerdict` deterministically in application code (the model is never allowed to supply IDs, `impactArea`, or `verify_false_positive` without explicit evidence).
  - Enforces strict factual-grounding validation without silently rewriting invalid prose: rejects `confidence === 1` on metadata-only input, mismatched `QUALITY:SEVERITY` tokens, `legacySeverity: MAJOR` inflation, unqualified `"critical vulnerability"`/`"critical issue"`/`"critical nature"`/`"critical-impact"` claims that contradict authoritative impact and priority, unhedged conditional sensitive-context claims on security rules, irrelevant `"sensitive context"` boilerplate on non-security findings, unsupported `manual_security_review` on non-security `CODE_SMELL`/`BUG` findings without explicit security rationale, unsupported historical trend claims, Quality Gate status contradictions across `qualityGateAssessment`/`summary`/`recommendedFocus`, and mismatched finding-type or impact-subset counts (including enum-style plurals like `VULNERABILITYs`, `CODE_SMELLs`, and `SECURITY_HOTSPOTS`).
- **Tirion Remediation Adapter & Workflow (`omega/tirion-client.ts`, `omega/clone-manager.ts`, `omega/remediation-guards.ts`, `omega/remediation-tools.ts`, `omega/remediation-workflow.ts`):**
  - Targets local Tirion CLI (`tirion 0.4.0.980+ed94bc524628` verified installed at `/home/sharan/.local/bin/tirion`) with local model `llama3.2:3b`.
  - Uses an **independent temporary Git clone** (`git clone --no-hardlinks --no-checkout file://...`, `remote remove origin`, `checkout --detach <baseSha>`, `core.hooksPath=/dev/null`, `GIT_OPTIONAL_LOCKS=0` on original-repo reads) — **never `git worktree`**, so the original repository's `.git/` administrative metadata is untouched during preparation.
  - Enforces fail-closed `--shell-sandbox required`, `--prompt-permission-mode fail-on-ask`, `--access workspace`, no `--allow-network`, an explicit `--allow-tool` allowlist (read/search/edit only), and a `--deny-tool` list covering shell (`Bash`, `NetCommand`, `shell`, `cargo_verify`, `cargo_refresh_facts`), network/web, MCP/resources, browser/computer/publish, agent/delegation, and memory/instruction-scope tools.
  - Forces `TIRION_DISABLE_TELEMETRY=1` and `TIRION_DISABLE_TRACE_UPLOADS=1` per subprocess and verifies both report `off` via `tirion config show` before any live execution — without modifying global `~/.tirion/config/user-settings.toml`.

### Directory Layout

```text
nightwatch/
├── omega/
│   ├── security.ts              # Target validation, self-scan block, secret redaction, safe execFile
│   ├── store.ts                 # NightWatchRunStore (FileWorkflowRunStore + tool journal)
│   ├── types.ts                 # Stage 1 report & command receipt types
│   ├── audit-tools.ts           # Stage 1 read-only repo inventory, Git audit, npm audit
│   ├── audit-workflow.ts        # Stage 1 Omega workflow
│   ├── sonarqube-types.ts       # Stage 2 types
│   ├── sonarqube-client.ts      # Stage 2 read-only SonarQube Cloud Web API V1 client
│   ├── sonarqube-tools.ts       # Stage 2 Omega tools
│   ├── sonarqube-workflow.ts    # Stage 2 Omega workflow
│   ├── ollama-client.ts         # Stage 3 loopback-only Ollama HTTP client
│   ├── pipeline-manifest.ts     # Integrated pipeline atomic manifest & resume validation
│   ├── risk-types.ts            # Stage 3 types & error codes
│   ├── risk-schema.ts           # Stage 3 JSON schemas, deterministic derivations, factual validators
│   ├── risk-tools.ts            # Stage 3 Omega tools & grounded prompts
│   ├── risk-workflow.ts         # Stage 3 Omega workflow
│   ├── remediation-types.ts     # Stage 4 types & error codes
│   ├── remediation-guards.ts    # Stage 4 selection, clone-root, cleanup, diff-scope & approval guards
│   ├── clone-manager.ts         # Stage 4 independent clone, content snapshot, patch & apply manager
│   ├── tirion-client.ts         # Stage 4 fail-closed Tirion adapter, env/arg builders & telemetry check
│   ├── remediation-tools.ts     # Stage 4 Omega tools
│   └── remediation-workflow.ts  # Stage 4 Omega workflow with native approvalStep
├── scripts/
│   ├── check-scaffold.ts        # Generated Omega scaffold check
│   ├── run-audit.ts             # Stage 1 CLI
│   ├── run-sonar.ts             # Stage 2 CLI
│   ├── run-risk-analysis.ts     # Stage 3 CLI
│   ├── run-pipeline.ts          # Integrated Stage 1-3 pipeline CLI
│   └── run-remediation.ts       # Stage 4 CLI
├── tests/
│   ├── pipeline.test.ts
│   ├── stage1-audit.test.ts
│   ├── stage2-sonarqube.test.ts
│   ├── stage3-risk-analyst.test.ts
│   └── stage4-remediation.test.ts
├── .env.example                 # Non-secret environment variable template
├── package.json
├── tsconfig.json
└── LICENSE                      # MIT License (Copyright (c) 2026 S.P. Sharan)
```

---

## Prerequisites

- **Node.js** `v22.x` (tested with `v22.24.0` and `npm 10.9.9` under WSL Ubuntu)
- **Git** (`2.43.0` verified on WSL)
- **A separate target Git repository** (Stage 1 local audit and Stage 4 remediation reject NightWatch's own repository via `validateTargetRepoPath()`)
- **Optional for Stage 2 live runs:** SonarQube Cloud project key and server-side token (`SONARQUBE_TOKEN`)
- **Optional for Stage 3 live runs:** Local [Ollama](https://ollama.com/) running on loopback with `llama3.2:3b` pulled (`ollama pull llama3.2:3b`)
- **Required for Stage 4 live remediation (currently missing on this WSL host):**
  - Tirion CLI (`tirion 0.4.0.980+ed94bc524628` verified installed)
  - A **verified OS-level isolation backend** — either working Linux `bubblewrap`/user-namespace support passing `tirion doctor --linux-sandbox` or a container/VM runtime (`docker` / `podman`)
- **Optional for Stage 4 post-fix SonarCloud rescan:** `sonar-scanner` CLI (not currently installed)

---

## Setup & Configuration

```bash
git clone https://github.com/sharan31on/nightwatch.git
cd nightwatch
npm install
```

> [!NOTE]
> The individual stage scripts (`audit`, `sonar`, `risk`, `remediate`) read configuration directly from **shell environment variables** (`process.env`) and do **not** automatically load a `.env` file. By contrast, `npm run pipeline` loads `.env` using Node.js's native `--env-file=.env` flag (`node --env-file=.env --import tsx scripts/run-pipeline.ts`). `.env.example` is provided as a non-secret reference template.

For individual stage scripts (`audit`, `sonar`, `risk`, `remediate`), export the variables you need in your shell before running them, since they do not automatically load `.env`. For the integrated pipeline (`npm run pipeline`), you may store real tokens in a local, Git-ignored `.env` file, but never commit, publish, or place real tokens in source code, scripts, or this README:

```bash
# Stage 2 (SonarQube Cloud read-only fetch)
export SONARQUBE_TOKEN="<your-sonarqube-token>"
export SONARQUBE_PROJECT_KEY="sharan31on_nightwatch-sample-app"

# Stage 3 (local Ollama — loopback only)
export OLLAMA_URL="http://127.0.0.1:11434"
export OLLAMA_MODEL="llama3.2:3b"
```

Never commit `.env`, API tokens, or private workflow state.

### Environment Variables

All names match [`.env.example`](.env.example):

| Variable | Stage | Default | Purpose |
|---|---|---|---|
| `SONARQUBE_TOKEN` | Stage 2 | *(unset)* | Server-side SonarQube Cloud bearer token (never passed to Tirion or frontend) |
| `SONARQUBE_PROJECT_KEY` | Stage 2 | `sharan31on_nightwatch-sample-app` | Target SonarQube Cloud project key |
| `SONARQUBE_URL` | Stage 2 | `https://sonarcloud.io/api` | HTTPS API base URL (non-HTTPS & embedded creds rejected) |
| `SONARQUBE_TIMEOUT_MS` | Stage 2 | `15000` | Per-request timeout (ms) |
| `SONARQUBE_MAX_RETRIES` | Stage 2 | `2` | Retries for HTTP `429` rate limits |
| `SONARQUBE_PAGE_SIZE` | Stage 2 | `100` | Issue search page size |
| `OLLAMA_URL` | Stage 3 | `http://127.0.0.1:11434` | Loopback-only Ollama base URL (remote URLs rejected) |
| `OLLAMA_MODEL` | Stage 3 | `llama3.2:3b` | Local Ollama model name |
| `OLLAMA_TIMEOUT_MS` | Stage 3 | `60000` | Per-call timeout (ms) |
| `TIRION_BIN` | Stage 4 | `/home/sharan/.local/bin/tirion` | Path to Tirion CLI binary |
| `TIRION_MODEL` | Stage 4 | `llama3.2:3b` | Local model passed via `--build-base-model` |
| `TIRION_TIMEOUT_SECONDS` | Stage 4 | `180` | Wall-clock timeout for Tirion runs (seconds) |
| `TIRION_MAX_MODEL_REQUESTS` | Stage 4 | `12` | Max model turns per headless Tirion invocation |
| `NIGHTWATCH_CLONE_ROOT` | Stage 4 | `~/.local/share/nightwatch/clones` | Clone root strictly outside both NightWatch and target repo |
| `STAGE4_TEST_TIMEOUT_MS` | Stage 4 | `60000` | Timeout for isolated post-patch test runs (ms) |
| `OMEGA_MODEL_API_KEY`, `OMEGA_MODEL_BASE_URL`, `OMEGA_MODEL`, `OMEGA_TOOL_*` | Scaffold | *(unset/review)* | Optional variables for the generated `omega init` scaffold only |

---

## Usage & Commands

### Stage 1 — Read-Only Repository Audit

```bash
npm run audit -- /path/to/target-repo [--store <path>]
npm run audit -- --resume <run-id> [--store <path>]
```

### Stage 2 — SonarQube Cloud Audit (Read-Only)

Requires `SONARQUBE_TOKEN` in your shell environment (or exported before running). If `SONARQUBE_TOKEN` is missing, Stage 2 reports an honest `not_connected` state without making network calls.

```bash
npm run sonar -- [--project <key>] [--branch <name>] [--pr <id>] [--store <path>]
npm run sonar -- --resume <run-id> [--store <path>]
```

### Stage 3 — Local Ollama Risk Analyst (Advisory)

Requires Ollama running locally with `llama3.2:3b`. If `--input` is omitted, the CLI selects the latest completed Stage 2 report under `runs/`.

```bash
npm run risk -- --input runs/<stage2-run>.json [--model llama3.2:3b] [--store <path>]
npm run risk -- --resume <run-id> [--model llama3.2:3b] [--store <path>]
```

### Integrated Pipeline — Stages 1–3

Runs the existing Stage 1–3 Omega workflows sequentially via `node --env-file=.env --import tsx scripts/run-pipeline.ts` (preserving Omega checkpoints, journaling, and per-stage evidence files):

```bash
npm run pipeline
npm run pipeline -- --resume <pipeline-id>
npm run pipeline -- --resume <pipeline-id> --retry-failed
```

Execution sequence:
1. **Stage 1 (`runStage1Audit` / `resumeStage1Audit`):** Read-only target repository audit.
2. **Stage 2 (`runSonarQubeAudit` / `resumeSonarQubeAudit`):** Read-only SonarQube Cloud analysis.
3. **Stage 3 (`runRiskAnalysis` / `resumeRiskAnalysis`):** Local Ollama advisory risk analysis, passing Stage 2's actual `evidenceFilePath` directly as Stage 3's `reportPath`.

Supported options (matching `scripts/run-pipeline.ts`):

| Option | Default | Description |
|---|---|---|
| `--target <path>` | `/home/sharan/nightwatch-sample-app` | Target repository path |
| `--project <key>` | `sharan31on_nightwatch-sample-app` | SonarQube Cloud project key |
| `--branch <name>` | `main` | SonarQube Cloud branch |
| `--model <name>` | `OLLAMA_MODEL` or `llama3.2:3b` | Local Ollama model name |
| `--store <path>` | Default Omega store path | Override Omega workflow store path |
| `--runs-dir <path>` | Default `runs/` directory | Override evidence output directory (manifests saved in `<runs-dir>/pipelines/`) |
| `--resume <pipeline-id>` | — | Resume an interrupted or failed pipeline from its persisted manifest |
| `--retry-failed` | `false` | Explicitly start a new attempt for a terminal tool-level failure (`not_connected`, `completed_with_errors`, `ollama_unavailable`) while preserving completed stages |
| `-h`, `--help` | — | Show usage help |

Behavior, durable recovery, and fail-closed guarantees:
- **Sequential gating:** Stage 2 does not run unless Stage 1 completes cleanly with a valid report, zero `stepErrors`, and a valid `evidenceFilePath`. Stage 3 does not run unless Stage 2 completes cleanly with `issues.status === "succeeded"`, `issues.truncated === false`, `qualityGate.status === "succeeded"`, zero `stepErrors`, a valid report, and `evidenceFilePath`. Stage 3 rejects `ollama_unavailable`, `completed_with_errors`, non-zero `failedCount`/`missingOrMismatchedCount`, and `stepErrors`.
- **Durable pipeline manifest & exclusive lock:** Persists a secret-redacted `nightwatch.pipeline-manifest/v1` JSON file atomically via exclusive temp file (`wx`, mode `0o600`), `fsync`, `rename`, and best-effort parent-directory `fsync` inside `<runs-dir>/pipelines/` (mode `0o700`, Git-ignored under `runs/`). Acquires an exclusive lock (`<manifest>.lock`) for the entire execution/resume lifecycle and refuses concurrent runs (`pipeline_locked`); if lock initialization fails after creation, only the newly created lock owned by this process is removed. Redacts both pattern-matched secrets and exact runtime values of known secret environment variables (`SONARQUBE_TOKEN`, `OMEGA_MODEL_API_KEY`, and `*_TOKEN`/`*_API_KEY`/`*_SECRET`/`*_PASSWORD`/`*_PRIVATE_KEY`/`*_ACCESS_KEY`/`*_CREDENTIAL`) consistently across manifest writes, lock/manifest load errors, and printed summaries.
- **Resume validation & terminal failure handling (`--resume <pipeline-id>`):** Avoids creating `<runs-dir>/pipelines/` or a lock file for nonexistent resume IDs. Validates manifest schema and `pipelineId` (blocking path traversal), checks explicitly provided CLI overrides against stored config (`config_mismatch`), requires `evidenceSha256` on completed stages (legacy manifests lacking `evidenceSha256` fail closed explicitly rather than skipping verification), verifies completed stages have unmodified evidence inside `<runs-dir>` (symlink-safe containment, matching `runId`/`workflowId`/`targetRepoPath`/`projectKey`, zero `stepErrors`/`failedCount`, valid Stage 2 `qualityGate.alertStatus`, `openIssueCount === findings.length`, and SHA-256 digest match), skips genuinely completed stages (preserving the original `endedAt` when re-resuming an already-completed pipeline), and resumes mid-workflow interrupted/running/error stages via `resume*` with `workflowId` and `resumedFromRunId` lineage verification before updating the manifest's active `runId` (`run_id_mismatch` — Omega 1.9.0 assigns a new `runId` on resume and records `metadata.resumedFromRunId` pointing to the prior run). If a stage has no stored `runId` or no resumable checkpoint, it fails closed (`no_resumable_checkpoint`) without starting a duplicate run. Because Omega records terminal tool-level failures (`not_connected`, `completed_with_errors`, `ollama_unavailable`) as completed tool outputs, plain `--resume` fails closed (`terminal_stage_failure`) rather than replaying cached failing outputs; fix the root cause and pass `--resume <pipeline-id> --retry-failed` to archive the prior attempt (`previousAttempts`) and explicitly start a new attempt for that stage.
- **Stale-lock inspection & manual recovery:** NightWatch **never** automatically steals or deletes another process's `<manifest>.lock` file. If a previous run terminated abruptly (`SIGKILL` or power loss), inspect `<runs-dir>/pipelines/<pipeline-id>.json.lock` to read its `pid` and `acquiredAt`, verify with `ps -p <pid>` that the process is no longer running, remove only that specific stale lock file manually, and then run `npm run pipeline -- --resume <pipeline-id>`.
- **Signal handling (`SIGINT` / `SIGTERM`):** First signal records the interruption request, writes `status: "interrupted"` atomically, lets the active workflow settle so any in-progress Omega checkpoint may finish (checkpoint persistence is **not** guaranteed), never marks an active stage `completed` unless validation passes, sets `failedStage: null` when stopping before an unstarted stage, and exits non-zero (`130` for `SIGINT`, `143` for `SIGTERM`). A second `SIGINT`/`SIGTERM` logs a warning that any in-flight checkpoint may not have been persisted, performs idempotent best-effort manifest update and lock release, and forces immediate exit (via `setImmediate` in the CLI; programmatic callers attaching `onForceExit` should likewise defer `process.exit()` so cleanup listeners run first).
- **JSON pipeline summary:** Prints a secret-redacted `nightwatch.pipeline-summary/v1` JSON object to stdout containing `pipelineId`, `manifestFilePath`, `resumed`, `interrupted`, `exitCode`, all three run IDs, workflow IDs, statuses, `overallStatus`, evidence file paths, timestamps, relevant finding counts, and `remediation: { enabled: false, tirionInvoked: false }`.

Limitations:
- **Automatic remediation is disabled** in this integrated pipeline.
- **Tirion is not invoked** by this pipeline.
- **Stage 3 recommendations are advisory**, not authoritative — original SonarQube findings and Quality Gate results remain authoritative.
- **Physical crash recovery has not yet been verified** by an actual external `SIGINT`/`SIGTERM`/`SIGKILL` interruption-and-restart run; real `FileWorkflowRunStore` checkpoint replay for Stage 1 is covered in automated tests alongside injected-runner tests for Stages 1–3.
- **No `AbortSignal` propagation to active HTTP/Ollama calls:** A first `SIGINT`/`SIGTERM` waits for the active workflow call to settle (or time out); use a second signal to force immediate exit (risking loss of any in-flight checkpoint).
- **A successful short pipeline run is not proof of the six-hour unattended-run requirement** (and neither a physical pull-the-plug test nor live Tirion remediation has been completed).

### Stage 4 — Remediation Workflow (Fail-Closed)

> [!WARNING]
> On hosts without a verified OS-level sandbox passing `tirion doctor --linux-sandbox` (such as the current WSL host), `npm run remediate` **refuses to invoke Tirion or run modified target tests** and exits with `sandbox_unavailable`. Bypass flags (`--allow-best-effort-sandbox`, `--skip-sandbox`, `--unsafe-no-sandbox`) are explicitly rejected.

```bash
# Prepare isolated clone, run Tirion + verification inside sandbox, pause for approval
npm run remediate -- --stage2 <stage2-report.json> --target <repo-dir> --findings <key1,key2> [--stage3 <stage3-report.json>] [--allow-path src/,tests/] [--clone-root <dir>] [--store <path>]

# Resume paused human_approval step with explicit SHA-bound decision
npm run remediate -- --approve <runId> --base-sha <sha> --patch-sha256 <sha256> [--reviewer <name>] [--reason <text>]
npm run remediate -- --reject <runId> [--reviewer <name>] [--reason <text>]

# Resume from latest persisted workflow-step checkpoint
npm run remediate -- --resume <runId> [--store <path>]

# Safely delete an isolated temporary clone (enforces containment inside cloneRoot)
npm run remediate -- --cleanup-clone <clonePath> [--clone-root <dir>]
```

### Other Scripts

```bash
npm run pipeline -- --help  # Show integrated Stage 1-3 pipeline options
npm run typecheck           # tsc --noEmit
npm test                    # tsx --test tests/**/*.test.ts
npm start                   # Runs generated omega init quickstart (echo model)
npm run check:scaffold      # Generated scaffold check (fails while stub tools remain in tools.ts)
```

---

## Testing & Verification

Run type-checking and the full automated test suite:

```bash
npm run typecheck
npm test
```

Latest verified run (Node `v22.24.0` under WSL Ubuntu):

- **`npm run typecheck` (`tsc --noEmit`):** Passed (0 errors)
- **`npm test` (`tsx --test tests/**/*.test.ts`):** **58 passed, 0 failed, 0 skipped** across **13 suites**
  - Integrated Pipeline (`tests/pipeline.test.ts`): 18/18 passed (sequential execution with SHA-256 atomic manifest & exclusive lock, `--retry-failed` handling for terminal tool-level failures, strict evidence containment/symlink/identity/stepErrors/failedCount/SHA-256/legacy-missing-SHA/Stage 2 `alertStatus` & `openIssueCount` checks, first/second/multi-signal `SIGINT`/`SIGTERM` handling with `failedStage: null` pre-stage interruption & valid Stage 3 signal exit, opaque runtime secret redaction including `ACCESS_KEY`/`CREDENTIAL`, real `FileWorkflowRunStore` Stage 1 checkpoint replay & `running`-stage recovery, preserved `endedAt` on re-resume, atomic-write failure preservation, lineage verification before `runId` overwrite, Stage 1/2/3 interruption resume, missing/invalid/wrong-schema/path-traversal manifests, nonexistent resume ID no-mkdir guard, lock-init cleanup, config mismatch, non-interrupted missing checkpoint, full Stage 1/2/3 fail-closed matrix, CLI arg parsing & `package.json` `--env-file=.env` check)
  - Stage 1 (`tests/stage1-audit.test.ts`): 10/10 passed (target validation, self-scan block, URL credential redaction, read-only inventory/Git/`npm audit`, `GIT_OPTIONAL_LOCKS=0` Git-read hardening, Omega checkpoint pause/resume)
  - Stage 2 (`tests/stage2-sonarqube.test.ts`): 12/12 passed (config/token safety, `not_connected` state, mocked pagination, `quality_gate_details` parsing, `429` retry, timeout, redirect block, checkpoint pause/resume)
  - Stage 3 (`tests/stage3-risk-analyst.test.ts`): 12/12 passed (loopback-only guard, strict ID-free & `impactArea`-free schema, priority calibration, factual-grounding regressions from live runs, partial-assessment counts, receipt preservation, Ollama errors, checkpoint pause/resume)
  - Stage 4 (`tests/stage4-remediation.test.ts`): 6/6 passed (explicit finding selection, clone-root & cleanup escape guards, fail-closed `sandbox_unavailable` & `telemetry_not_disabled` gates, secret-free Tirion env & deny list, content-based original-repo snapshot detecting same-size/same-mtime edits, diff scope/sensitive/symlink/binary rejection, approval/rejection/tampered-patch/wrong-SHA/dirty-target/moved-HEAD/valid-apply flows, no commit/merge/push, and breakpoint resume)
- **`git diff --check`:** Passed (no whitespace errors)

All Stage 2 HTTP tests, Stage 3 Ollama tests, and Stage 4 Tirion/isolated-test-runner tests use **mocks and temporary Git repositories** — no external services or live remediation are invoked during `npm test`.

---

## Checkpointing, Recovery & Approval Controls

- **Persistent Store:** All four workflows persist runs and checkpoints via `NightWatchRunStore` (`FileWorkflowRunStore` with `durability: "sync"`) to `state/workflow-runs.json` plus per-run tool journals (`*.tool-journal.json`). Both are gitignored.
- **Step-Level Granularity (Honest Limitation):** Omega checkpoints persist at **workflow-step boundaries**. Completed steps are skipped on resume (verified with breakpoint pause/resume tests across Stages 1–4). However, individual per-finding Ollama calls inside Stage 3's `risk_analyze_findings` are **not** independently checkpointed — a crash mid-step restarts that step from the beginning.
- **Local Evidence:** Generated workflow evidence under `runs/<runId>.json` remains local and should only be explicitly staged for submission after reviewing it for secrets and relevance. `.omega/` remains gitignored.
- **Stage 4 Human Approval Binding:**
  - Any verification failure (`sandbox_unavailable`, `telemetry_not_disabled`, empty/invalid/out-of-scope diff, original-repo drift, or failed tests) bypasses `human_approval` and routes straight to `finalize_rejected_report`.
  - Passing runs pause at Omega's native `approvalStep("human_approval", { required: true, allowedDecisions: ["approve", "reject"] })` with `status: "waiting"`.
  - Approving requires **both** exact `approvedBaseSha` and exact `approvedPatchSha256`.
  - Immediately before applying, `apply_approved_patch` re-validates `validateTargetRepoPath()`, `HEAD === baseSha`, clean `git status --porcelain -uall`, stored patch SHA-256, and `git apply --check` before `git apply`.
  - Stage 4 **never** executes `git commit`, `git merge`, or `git push`.

---

## Security Considerations & Limitations

1. **Local self-scan and self-modification protection (Stages 1 & 4 only):** `validateTargetRepoPath()` in `omega/security.ts` resolves target paths via `realpath()` and rejects NightWatch's own repository and its subdirectories with `self_scan_forbidden` (verified in `tests/stage1-audit.test.ts`). This applies to the local Stage 1 audit and Stage 4 remediation workflows. Stage 2 SonarQube Cloud API querying is separate and is **not** protected by `validateTargetRepoPath()` — it queries whichever project key is configured via `SONARQUBE_PROJECT_KEY` (or `--project`).
2. **Stage 4 live remediation is blocked on this WSL host (`sandbox_unavailable`):** `bwrap`, `docker`, `podman`, and `firejail` are absent, and `tirion doctor --linux-sandbox` exits `1` because Linux user namespaces hold no capabilities. `--access workspace` alone does **not** confine shell filesystem access (`tirion permissions check shell -- echo test` confirmed `allow` with `filesystem: best_effort_unavailable`). NightWatch therefore refuses both live Tirion execution and unisolated host `npm test` with no bypass flag or automatic `best-effort` fallback.
3. **Runtime `--deny-tool` enforcement is unverified live:** Allowlist/deny list entries match `tirion permissions tools` output and CLI flag parsing only; they have not yet been tested against a live Tirion turn.
4. **Tirion telemetry default:** `tirion config show telemetry.enabled` reports `on` by default in user config (while `traces.uploads_enabled` reports `off`). Stage 4 injects `TIRION_DISABLE_TELEMETRY=1` and `TIRION_DISABLE_TRACE_UPLOADS=1` per process and aborts if either does not evaluate to `off`. NightWatch never modifies global `~/.tirion/config/user-settings.toml`.
5. **No automated SonarQube rescan:** `sonar-scanner` is not installed locally; `verify_sonarqube_optional` honestly reports `not_available`.
6. **Local 3B model grounding limits:** Stage 3 validates metadata-only risk analysis with deterministic pattern rules, which catch known contradictions (mismatched `QUALITY:SEVERITY`, `MAJOR` inflation, unqualified `critical` labels, `confidence === 1`, unhedged conditional sensitive-context claims, irrelevant sensitive-context language on non-security findings, wrong `manual_security_review`, trend claims, and count mismatches) but cannot detect every subtle semantic hallucination without source-code context.
7. **Target-repo integrity & cleanup:** Original repository integrity uses content-based SHA-256 snapshots of `HEAD`, `show-ref`, status, `.git` control/ref files, `.git/worktrees` presence, and tracked working-tree files. Clone cleanup requires `realpath` containment inside `cloneRoot`, a non-symlink directory, and basename matching `^nw-clone-[a-z0-9-]+$`.
8. **Mid-apply OS failure:** `git apply --check` catches patch conflicts, though an OS I/O error mid-`git apply` could leave partial unstaged edits in the target working tree (recoverable with `git restore` / `git clean` because nothing is committed).
9. **No paid API dependencies:** Stages 1–4 require no paid LLM API keys. Stage 2 uses a free/user-provided SonarQube Cloud token; Stage 3 uses local Ollama; Stage 4 is configured for local Ollama via Tirion.

---

## Hackathon Demonstration

### SonarCloud Projects (Distinct)

Do not conflate the separate sample target project with NightWatch's own SonarCloud project:

| SonarCloud Project Key | Repository | Quality Gate Status | Role |
|---|---|---|---|
| `sharan31on_nightwatch-sample-app` | Separate sample target app (`nightwatch-sample-app`) | `alertStatus: "ERROR"` (`new_security_rating` actual `4` > threshold `1`; 3 real open findings) | Genuine sample-project evidence consumed by local NightWatch Stage 2 & Stage 3 workflows |
| `sharan31on_nightwatch` | NightWatch itself (`nightwatch`) | **`PASSED`** (built-in **Sonar way** gate; Automatic Analysis enabled; commit `27c03ec8` matching GitHub `main` `27c03ec`; **19 open issues**, including **1 low-impact security issue**) | Separate SonarCloud project created for the hackathon's Quality Gate requirement; **not** targeted by local Stage 1/Stage 4 workflows (Stage 2 API querying is not blocked by `validateTargetRepoPath()` and queries `SONARQUBE_PROJECT_KEY`) |

### Verified Local Evidence Summary

- **Stage 1 (Read-only audit of sample app):** `workflow_run_2b0379a5-9d5c-4de2-a38a-dee6a806221f` (`nightwatch-stage1-audit`) audited `/home/sharan/nightwatch-sample-app` (at its earlier commit `5daa599`, 4 files) with `readOnly: true`, `targetMutated: false`, and `overallStatus: "completed"`. NightWatch's own repository was never scanned by local workflows.
- **Stage 2 (Live SonarQube Cloud — sample app only):** `workflow_run_4a5069dd-c1eb-459a-a6a0-acdb2b65d2ee` (`nightwatch-stage2-sonarqube`) fetched real open findings for `sharan31on_nightwatch-sample-app`:
  - `javascript:S4790` (`VULNERABILITY`, `legacySeverity: CRITICAL`, `SECURITY:HIGH`) — `src/user-service.js:26`
  - `javascript:S2245` (`VULNERABILITY`, `legacySeverity: MAJOR`, `SECURITY:MEDIUM`) — `src/user-service.js:34`
  - `javascript:S8786` (`CODE_SMELL`, `legacySeverity: MAJOR`, `RELIABILITY:MEDIUM`) — `src/validation.js:11`
  - **Quality Gate (`sharan31on_nightwatch-sample-app`):** `alertStatus: "ERROR"` (1 failing condition: `new_security_rating` actual `4` > threshold `1`). **Not passing.** (By contrast, NightWatch's own SonarCloud project `sharan31on_nightwatch` reports Quality Gate **`PASSED`** under the built-in Sonar way gate with Automatic Analysis enabled at commit `27c03ec8`, matching GitHub `main` commit `27c03ec`; 19 open issues remain, including one low-impact security issue.)
- **Stage 3 (Live local Ollama `llama3.2:3b`):** `workflow_run_0f2f9752-00ba-4abe-a1d3-6319948a48a2` (`nightwatch-stage3-risk-analyst`) assessed all 3 real findings with `assessmentFailures: []`, `overallStatus: "completed"`, deterministic `qualityGateVerdict: "FAILED"`, `priorityCounts: { critical: 1, medium: 2 }`:
  - `S4790`: `impactArea: "security"`, `priority: "critical"`, `confidence: 0.8`, `manual_security_review`, hedged sensitive-context phrasing.
  - `S2245`: `impactArea: "security"`, `priority: "medium"`, `confidence: 0.8`, `manual_security_review`, `MAJOR`→`MEDIUM` aligned.
  - `S8786`: `impactArea: "reliability"`, `priority: "medium"`, `confidence: 0.8`, `schedule_refactor`, no irrelevant sensitive-context boilerplate.
  - Project summary accurately reflected `2 VULNERABILITYs (1 HIGH-impact, 1 MEDIUM-impact) and 1 CODE_SMELL (1 MEDIUM-impact)` and failed Quality Gate cause (`new_security_rating` `4` > `1`).
- **Stage 4 (Isolation preflight):** Verified independent `--no-hardlinks --no-checkout` clone of `nightwatch-sample-app` at `230c82fd49b04c1918c071066603e7b091ea2a1c`, zero remotes, identical reproducible patch SHA-256 (`7b26d10e99b7d8cc980ad55fcfcf91b15beb1f5197e470d096470e6c1f1f1c62`), and unchanged original repo `HEAD`, status, and `.git` metadata hash (`07555169c7f010b75cef1e993078b86b0dc623b820658927fa9acbe8b509c90d`).

### Reproducing the Demo Locally

```bash
# 1. Verify types and all 58 automated tests
npm run typecheck
npm test

# 2. Run Stage 1 read-only audit on a separate sample repo
npm run audit -- /path/to/nightwatch-sample-app

# 3. Run Stage 2 SonarQube Cloud fetch (requires SONARQUBE_TOKEN in env)
npm run sonar -- --project sharan31on_nightwatch-sample-app

# 4. Run Stage 3 local Ollama risk analysis (requires Ollama + llama3.2:3b)
npm run risk -- --input runs/<stage2-run>.json

# 5. Observe Stage 4 fail-closed sandbox protection on a host without bwrap/container
npm run remediate -- --stage2 runs/<stage2-run>.json --target /path/to/nightwatch-sample-app --findings <finding-key>
```

---

## License

MIT License — Copyright (c) 2026 **S.P. Sharan**. See [LICENSE](LICENSE) for full text.
