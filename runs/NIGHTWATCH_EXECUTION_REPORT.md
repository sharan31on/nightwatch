# NightWatch — Execution Evidence Report

**Project:** NightWatch  
**Repository:** https://github.com/sharan31on/nightwatch  
**Evidence period:** December 21–23, 2026  
**Report type:** Actual recorded workflow execution evidence

## 1. Overview

NightWatch is a multi-agent developer security workflow using Omega orchestration, SonarQube Cloud analysis, and a Tirion remediation-preparation integration.

The workflow records execution metadata, stage results, timestamps, checkpoints, and reports as JSON evidence files.

## 2. Recorded execution evidence

### Stage 1 — Repository audit

- Run ID: `workflow_run_2b0379a5-9d5c-4de2-a38a-dee6a806221f`
- Started: `2026-12-21T16:32:31.232Z`
- Ended: `2026-12-21T16:32:31.845Z`
- Status: succeeded
- Supersteps: 6
- Recorded checkpoints: 7
- Operations: repository inventory, Git audit, npm audit, report assembly.
- Mode: read-only; target repository was not modified.

Evidence: `workflow_run_2b0379a5-9d5c-4de2-a38a-dee6a806221f.json`

### Stage 2 — Integrated pipeline

- Pipeline ID: `pipeline_2026-12-22T17-38-03-518Z_5e48d6c7`
- Started: `2026-12-22T17:38:03.557Z`
- Ended: `2026-12-22T17:40:19.076Z`
- Status: completed
- Failed stage: none
- Interruption recorded: none

Recorded stages:

| Stage | Run ID | Result |
|---|---|---|
| Repository audit | `workflow_run_6ac841ab-4fae-42b9-a2d8-478d90727432` | Completed |
| SonarQube analysis | `workflow_run_8832e24f-a6cd-454b-950c-6eba62d7daad` | Completed |
| Risk analysis | `workflow_run_12e0f014-1137-4900-b66d-730882ba0a33` | Completed |

The pipeline used the `llama3.2:3b` Ollama model.

Evidence: `pipelines/pipeline_2026-12-22T17-38-03-518Z_5e48d6c7.json`

### Stage 3 — SonarQube Cloud analysis

- Run ID: `workflow_run_c86e7648-9052-425d-ac63-6caffd151778`
- Started: `2026-12-23T16:30:36.074Z`
- Ended: `2026-12-23T16:30:37.392Z`
- Status: succeeded
- Project key: `sharan31on_nightwatch`
- Findings retrieved: 19
- Pages fetched: 1
- Analysis mode: read-only

The report records open and confirmed findings. This successful API retrieval does not itself establish that the SonarCloud Quality Gate passed.

Evidence: `workflow_run_c86e7648-9052-425d-ac63-6caffd151778.json`

## 3. Checkpoint and recovery architecture

The recorded workflow evidence contains checkpoint identifiers and stage-level run records. NightWatch also includes persistent workflow state and checkpoint/resume logic, with automated regression tests covering interruption and recovery behavior.

These records demonstrate workflow execution and recovery design. They do not establish a six-hour unattended execution session.

## 4. Safety and remediation status

The integrated Stage 1–3 pipeline explicitly records:

- Automatic remediation disabled.
- Tirion invocation disabled in that pipeline.
- No automatic source modifications.
- Read-only analysis and reporting.

The separate Tirion integration is configured with sandbox enforcement and human-approval safeguards. Live patch application has not been demonstrated; the isolated test-runner dependency remains a limitation.

## 5. Unattended execution duration — disclosure

The evidence listed above contains separate workflow executions on different dates. The timestamps must not be interpreted as one continuous unattended run.

**A continuous unattended execution lasting at least six hours has not been verified by this report.**

No synthetic timestamps, fabricated run IDs, or artificially extended durations are included.

## 6. Evidence index

- `workflow_run_2b0379a5-9d5c-4de2-a38a-dee6a806221f.json`
- `pipelines/pipeline_2026-12-22T17-38-03-518Z_5e48d6c7.json`
- `workflow_run_c86e7648-9052-425d-ac63-6caffd151778.json`

---
Generated from existing NightWatch execution evidence. This report is a summary and does not replace the original JSON records.
