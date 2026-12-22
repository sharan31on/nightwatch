import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  FileWorkflowRunStore,
  workflowRunBreakpointPause,
  workflowRunEvidence
} from "@future-agi/omega-core";
import {
  loadOllamaConfigFromEnv,
  normalizeLocalOllamaUrl,
  OllamaClient,
  OllamaClientError
} from "../omega/ollama-client.js";
import {
  auditAssessmentKeyIntegrity,
  computeAuthoritativeFindingCounts,
  deriveAuthoritativeImpactArea,
  deriveQualityGateVerdict,
  FINDING_ASSESSMENT_JSON_SCHEMA,
  RiskSchemaError,
  validateFindingAssessment,
  validateProjectRiskSummary,
  validateStage2ReportInput
} from "../omega/risk-schema.js";
import {
  analyzeFindingsWithOllama,
  createRiskAnalystTools,
  summarizeProjectWithOllama
} from "../omega/risk-tools.js";
import {
  resumeRiskAnalysis,
  runRiskAnalysis
} from "../omega/risk-workflow.js";
import { NightWatchRunStore } from "../omega/store.js";
import type { SonarQubeAuditReport } from "../omega/sonarqube-types.js";

function withTempDir(prefix: string, fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  return fn(dir).finally(() => {
    rmSync(dir, { recursive: true, force: true });
  });
}

function makeStage2Report(overrides?: { readonly findings?: SonarQubeAuditReport["issues"]["findings"] }): SonarQubeAuditReport {
  const findings = overrides?.findings ?? [
    {
      key: "AaKZu6qDdRLvphnYsBLH",
      rule: "javascript:S4790",
      message: "Make sure this weak hash algorithm is not used in a sensitive context here.",
      component: "sharan31on_nightwatch-sample-app:src/user-service.js",
      filePath: "src/user-service.js",
      line: 26,
      textRange: { startLine: 26, endLine: 27, startOffset: 9, endOffset: 15 },
      type: "VULNERABILITY",
      legacySeverity: "CRITICAL",
      issueStatus: "OPEN",
      impacts: [{ softwareQuality: "SECURITY", severity: "HIGH" }],
      effort: "30min",
      tags: ["cryptography", "cwe"],
      creationDate: "2026-12-21T16:56:56+0000",
      updateDate: "2026-12-21T17:52:01+0000"
    },
    {
      key: "AaKZu6qDdRLvphnYsBLI",
      rule: "javascript:S2245",
      message: "Make sure that using this pseudorandom number generator is safe here.",
      component: "sharan31on_nightwatch-sample-app:src/user-service.js",
      filePath: "src/user-service.js",
      line: 34,
      textRange: { startLine: 34, endLine: 34, startOffset: 16, endOffset: 29 },
      type: "VULNERABILITY",
      legacySeverity: "MAJOR",
      issueStatus: "OPEN",
      impacts: [{ softwareQuality: "SECURITY", severity: "MEDIUM" }],
      effort: "10min",
      tags: ["cryptography", "cwe"],
      creationDate: "2026-12-21T16:56:56+0000",
      updateDate: "2026-12-21T17:52:01+0000"
    },
    {
      key: "AaKZu6oxdRLvphnYsBLG",
      rule: "javascript:S8786",
      message: "Simplify this regular expression to reduce its runtime, as it has super-linear performance due to backtracking.",
      component: "sharan31on_nightwatch-sample-app:src/validation.js",
      filePath: "src/validation.js",
      line: 11,
      textRange: { startLine: 11, endLine: 11, startOffset: 22, endOffset: 50 },
      type: "CODE_SMELL",
      legacySeverity: "MAJOR",
      issueStatus: "OPEN",
      impacts: [{ softwareQuality: "RELIABILITY", severity: "MEDIUM" }],
      effort: "20min",
      tags: ["performance", "regex"],
      creationDate: "2026-12-21T16:56:56+0000",
      updateDate: "2026-12-21T17:52:01+0000"
    }
  ];

  return {
    schemaVersion: "nightwatch.stage2-sonarqube/v1",
    generatedAt: "2026-12-22T03:38:52.189Z",
    source: "sonarcloud-api-v1",
    projectKey: "sharan31on_nightwatch-sample-app",
    apiBaseUrl: "https://sonarcloud.io/api",
    readOnly: true,
    issuesModified: false,
    remediation: { enabled: false, reason: "Read-only Stage 2." },
    overallStatus: "completed",
    issues: {
      status: "succeeded",
      projectKey: "sharan31on_nightwatch-sample-app",
      apiBaseUrl: "https://sonarcloud.io/api",
      startedAt: "2026-12-22T03:38:50.608Z",
      endedAt: "2026-12-22T03:38:51.613Z",
      durationMs: 1005,
      issueStatuses: ["OPEN", "CONFIRMED"],
      totalReported: findings.length,
      fetchedCount: findings.length,
      pagesFetched: 1,
      truncated: false,
      findings,
      receipts: []
    },
    qualityGate: {
      status: "succeeded",
      projectKey: "sharan31on_nightwatch-sample-app",
      apiBaseUrl: "https://sonarcloud.io/api",
      componentName: "nightwatch-sample-app",
      startedAt: "2026-12-22T03:38:51.661Z",
      endedAt: "2026-12-22T03:38:52.136Z",
      durationMs: 475,
      alertStatus: "ERROR",
      qualityGateDetails: {
        level: "ERROR",
        ignoredConditions: false,
        conditions: [
          {
            metric: "new_security_rating",
            op: "GT",
            period: 1,
            error: "1",
            actual: "4",
            level: "ERROR"
          }
        ]
      }
    },
    summary: {
      openIssueCount: findings.length,
      totalReported: findings.length,
      truncated: false,
      alertStatus: "ERROR",
      failingConditionCount: 1,
      impactCounts: {},
      legacySeverityCounts: {},
      stepErrors: []
    }
  };
}

function ollamaChatResponse(contentObj: unknown, status = 200): Response {
  return new Response(
    JSON.stringify({
      model: "llama3.2:3b",
      message: {
        role: "assistant",
        content: typeof contentObj === "string" ? contentObj : JSON.stringify(contentObj)
      },
      prompt_eval_count: 120,
      eval_count: 64
    }),
    {
      status,
      headers: { "content-type": "application/json" }
    }
  );
}

describe("Stage 3 local Ollama guardrails & config", () => {
  it("allows loopback URLs only and rejects remote or paid API endpoints", () => {
    const cfg = loadOllamaConfigFromEnv({});
    assert.equal(cfg.baseUrl, "http://127.0.0.1:11434");
    assert.equal(cfg.model, "llama3.2:3b");
    assert.equal(normalizeLocalOllamaUrl("http://localhost:11434/"), "http://localhost:11434");
    assert.equal(normalizeLocalOllamaUrl("http://[::1]:11434"), "http://[::1]:11434");

    assert.throws(
      () => normalizeLocalOllamaUrl("https://api.openai.com"),
      (err: unknown) => err instanceof OllamaClientError && err.code === "remote_ollama_forbidden"
    );
    assert.throws(
      () => normalizeLocalOllamaUrl("https://ollama.example.com"),
      (err: unknown) => err instanceof OllamaClientError && err.code === "remote_ollama_forbidden"
    );
    assert.throws(
      () => normalizeLocalOllamaUrl("http://user:pass@127.0.0.1:11434"),
      (err: unknown) => err instanceof OllamaClientError && err.code === "invalid_config"
    );
  });
});

describe("Stage 3 strict schema validation", () => {
  it("accepts wrapped run-evidence and raw Stage 2 reports and rejects invalid inputs", () => {
    const raw = makeStage2Report();
    const parsedRaw = validateStage2ReportInput(raw);
    assert.equal(parsedRaw.findings.length, 3);

    const wrapped = validateStage2ReportInput({
      schemaVersion: "nightwatch.run-evidence/v1",
      runId: "workflow_run_stage2_test",
      report: raw
    });
    assert.equal(wrapped.sourceStage2RunId, "workflow_run_stage2_test");
    assert.equal(wrapped.findings.length, 3);

    assert.throws(
      () => validateStage2ReportInput({ schemaVersion: "wrong/v0" }),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "invalid_stage2_input"
    );
  });

  it("derives authoritative impactArea, rejects model-supplied findingKey/impactArea, enforces priority calibration, and blocks unsupported false-positive actions", () => {
    const [fS4790, fS2245, fS8786] = makeStage2Report().issues.findings;

    assert.equal(FINDING_ASSESSMENT_JSON_SCHEMA.additionalProperties, false);
    assert.ok(!FINDING_ASSESSMENT_JSON_SCHEMA.required.includes("findingKey" as never));
    assert.ok(!Object.hasOwn(FINDING_ASSESSMENT_JSON_SCHEMA.properties, "findingKey"));
    assert.ok(!FINDING_ASSESSMENT_JSON_SCHEMA.required.includes("impactArea" as never));
    assert.ok(!Object.hasOwn(FINDING_ASSESSMENT_JSON_SCHEMA.properties, "impactArea"));
    assert.ok(
      !FINDING_ASSESSMENT_JSON_SCHEMA.properties.recommendedNextAction.enum.includes("verify_false_positive" as never)
    );

    // Authoritative impactArea derivation matches SonarQube software qualities exactly.
    assert.equal(deriveAuthoritativeImpactArea(fS4790), "security");
    assert.equal(deriveAuthoritativeImpactArea(fS2245), "security");
    assert.equal(deriveAuthoritativeImpactArea(fS8786), "reliability");
    assert.equal(
      deriveAuthoritativeImpactArea({
        ...fS4790,
        impacts: [
          { softwareQuality: "SECURITY", severity: "HIGH" },
          { softwareQuality: "RELIABILITY", severity: "MEDIUM" }
        ]
      }),
      "multiple"
    );

    // SECURITY:HIGH accepts `high` (not forced to `critical`).
    const highValid = validateFindingAssessment(
      JSON.stringify({
        priority: "high",
        reasoning: "MD5 weak hashing weakens integrity protection for sensitive data.",
        confidence: 0.85,
        recommendedNextAction: "prioritize_for_remediation",
        actionRationale: "Review cryptographic hashing replacement options."
      }),
      fS4790
    );
    assert.equal(highValid.classification, "advisory_recommendation");
    assert.equal(highValid.authoritative, false);
    assert.equal(highValid.findingKey, "AaKZu6qDdRLvphnYsBLH");
    assert.equal(highValid.impactArea, "security");
    assert.equal(highValid.priority, "high");
    assert.equal(highValid.authoritativeLegacySeverity, "CRITICAL");

    // RELIABILITY:MEDIUM receives `reliability` deterministically when rated `medium`.
    const reliabilityValid = validateFindingAssessment(
      JSON.stringify({
        priority: "medium",
        reasoning: "Regex backtracking can degrade runtime performance on long inputs.",
        confidence: 0.8,
        recommendedNextAction: "schedule_refactor",
        actionRationale: "Simplify the regular expression pattern in a planned refactor."
      }),
      fS8786
    );
    assert.equal(reliabilityValid.impactArea, "reliability");
    assert.equal(reliabilityValid.priority, "medium");

    // Rejects malformed JSON.
    assert.throws(
      () => validateFindingAssessment("{broken-json", fS4790),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "malformed_model_output"
    );

    // Rejects unexpected findingKey (including omitted-Z or matching key).
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            findingKey: "AaKu6qDdRLvphnYsBLH",
            priority: "high",
            reasoning: "Weak hash algorithm impacts security.",
            confidence: 0.8,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Inspect cryptographic usage in code."
          }),
          fS4790
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "schema_validation_failed" && err.message.includes("findingKey")
    );

    // Rejects model-supplied impactArea (even if wrong like `security` on S8786).
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            impactArea: "security",
            priority: "medium",
            reasoning: "Regex backtracking degrades reliability.",
            confidence: 0.7,
            recommendedNextAction: "schedule_refactor",
            actionRationale: "Simplify expression in upcoming refactor."
          }),
          fS8786
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "impact_area_mismatch"
    );

    // Rejects inflating MEDIUM findings to `critical`.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "critical",
            reasoning: "Regex backtracking degrades reliability.",
            confidence: 0.5,
            recommendedNextAction: "schedule_refactor",
            actionRationale: "Simplify expression in upcoming refactor."
          }),
          fS8786
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "priority_calibration_violation"
    );

    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "critical",
            reasoning: "Non-cryptographic PRNG may weaken tokens.",
            confidence: 0.5,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Review how generated random values are used."
          }),
          fS2245
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "priority_calibration_violation"
    );

    // Rejects downgrading SECURITY:HIGH / CRITICAL finding to `medium` or `low`.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "medium",
            reasoning: "Weak hash algorithm in sensitive context.",
            confidence: 0.5,
            recommendedNextAction: "monitor",
            actionRationale: "Monitor the finding for future review."
          }),
          fS4790
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "priority_calibration_violation"
    );

    // Rejects unsupported verify_false_positive without explicit evidence.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "medium",
            reasoning: "Without source code it is unclear whether PRNG is sensitive.",
            confidence: 0.5,
            recommendedNextAction: "verify_false_positive",
            actionRationale: "Verify whether this finding is a false positive."
          }),
          fS2245
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "unsupported_false_positive_recommendation"
    );

    // Rejects bare duration echoes like "30min" or "20min".
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "medium",
            reasoning: "Regex backtracking degrades runtime performance.",
            confidence: 0.5,
            recommendedNextAction: "schedule_refactor",
            actionRationale: "20min"
          }),
          fS8786
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "schema_validation_failed"
    );

    // Rejects invalid enum, out-of-range confidence, and missing field.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "urgent",
            reasoning: "Weak hash algorithm impacts security.",
            confidence: 0.5,
            recommendedNextAction: "monitor",
            actionRationale: "Review in security triage."
          }),
          fS4790
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "schema_validation_failed"
    );

    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning: "Weak hash algorithm impacts security.",
            confidence: 1.5,
            recommendedNextAction: "monitor",
            actionRationale: "Review in security triage."
          }),
          fS4790
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "schema_validation_failed"
    );
  });

  it("detects missing, duplicate, unknown finding IDs and Quality Gate status mismatches", () => {
    const integrity = auditAssessmentKeyIntegrity(["k1", "k2", "k3"], [
      {
        classification: "advisory_recommendation",
        authoritative: false,
        findingKey: "k1",
        authoritativeLegacySeverity: "MAJOR",
        authoritativeImpacts: [{ softwareQuality: "SECURITY", severity: "MEDIUM" }],
        priority: "high",
        impactArea: "security",
        reasoning: "Valid finding reasoning text.",
        confidence: 0.7,
        recommendedNextAction: "monitor",
        actionRationale: "Monitor during upcoming review."
      },
      {
        classification: "advisory_recommendation",
        authoritative: false,
        findingKey: "k1",
        authoritativeLegacySeverity: "MAJOR",
        authoritativeImpacts: [{ softwareQuality: "SECURITY", severity: "MEDIUM" }],
        priority: "high",
        impactArea: "security",
        reasoning: "Duplicate finding reasoning text.",
        confidence: 0.7,
        recommendedNextAction: "monitor",
        actionRationale: "Monitor during upcoming review."
      },
      {
        classification: "advisory_recommendation",
        authoritative: false,
        findingKey: "ghost-key",
        authoritativeLegacySeverity: "MINOR",
        authoritativeImpacts: [{ softwareQuality: "RELIABILITY", severity: "LOW" }],
        priority: "low",
        impactArea: "reliability",
        reasoning: "Unknown finding reasoning text.",
        confidence: 0.5,
        recommendedNextAction: "monitor",
        actionRationale: "Monitor during upcoming review."
      }
    ]);

    assert.deepEqual(integrity.duplicateKeys, ["k1"]);
    assert.deepEqual(integrity.unknownKeys, ["ghost-key"]);
    assert.deepEqual(integrity.missingKeys, ["k2", "k3"]);

    assert.equal(deriveQualityGateVerdict("ERROR"), "FAILED");
    assert.equal(deriveQualityGateVerdict("OK"), "PASSED");
    assert.equal(deriveQualityGateVerdict("WARN"), "WARNING");
    assert.equal(deriveQualityGateVerdict(null), "UNKNOWN");

    // Rejects invented key in topPriorityFindingKeys.
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating.",
            summary: "Two security issues and one reliability finding require review.",
            topPriorityFindingKeys: ["k1", "hallucinated-key"],
            recommendedFocus: "Focus on security vulnerabilities first."
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "unknown_finding_id"
    );

    // Rejects "succeeded" / "passed" Quality Gate prose when authoritative alertStatus is ERROR.
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "succeeded",
            summary: "Quality Gate failed with ERROR status.",
            topPriorityFindingKeys: ["k1"],
            recommendedFocus: "Focus on security vulnerabilities first."
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "schema_validation_failed"
    );

    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "The quality gate passed all conditions.",
            summary: "Quality Gate summary text.",
            topPriorityFindingKeys: ["k1"],
            recommendedFocus: "Focus on security vulnerabilities first."
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "quality_gate_status_mismatch"
    );

    // Rejects single-word recommendedFocus like "security".
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating.",
            summary: "Project has an ERROR Quality Gate due to security findings.",
            topPriorityFindingKeys: ["k1"],
            recommendedFocus: "security"
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) => err instanceof RiskSchemaError && err.code === "schema_validation_failed"
    );

    // Accepts accurate summary and attaches deterministic qualityGateVerdict="FAILED".
    const okSummary = validateProjectRiskSummary(
      JSON.stringify({
        overallRiskLevel: "high",
        qualityGateAssessment: "Quality Gate failed with ERROR because new_security_rating is 4 (threshold 1).",
        summary: "Project has an ERROR Quality Gate driven by security findings.",
        topPriorityFindingKeys: ["k1"],
        recommendedFocus: "Prioritize reviewing high-impact security findings first."
      }),
      ["k1", "k2"],
      "ERROR"
    );
    assert.equal(okSummary.qualityGateVerdict, "FAILED");
    assert.equal(okSummary.qualityGateAlertStatus, "ERROR");
    assert.equal(okSummary.authoritative, false);
  });

  it("enforces factual grounding for reasoning, actionRationale, confidence < 1, conditional rules, summary fields, and trend claims", () => {
    const [fS4790, fS2245] = makeStage2Report().issues.findings;

    // 1. Exact live S2245 reasoning contradiction (SECURITY:HIGH on SECURITY:MEDIUM) is rejected.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning:
              "The finding is a MEDIUM-impact security vulnerability (SECURITY:HIGH) with a legacy severity of MAJOR, indicating a potentially critical issue.",
            confidence: 0.8,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Review how the pseudorandom number generator is used in code."
          }),
          fS2245
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("SECURITY:HIGH")
    );

    // 2. actionRationale is also validated against authoritative QUALITY:SEVERITY impacts.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "medium",
            reasoning: "This SECURITY:MEDIUM finding warrants review of PRNG usage.",
            confidence: 0.75,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Address this SECURITY:CRITICAL issue after manual inspection."
          }),
          fS2245
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("actionRationale") &&
        err.message.includes("SECURITY:CRITICAL")
    );

    // 3. Rejects misrepresenting legacy MAJOR as higher/critical severity than MEDIUM.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning: "Although the current severity is set to MEDIUM, the legacy severity suggests a more severe impact.",
            confidence: 0.75,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Inspect random number generation context manually."
          }),
          fS2245
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("MAJOR")
    );

    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "medium",
            reasoning: "This SECURITY:MEDIUM finding requires inspection of PRNG usage.",
            confidence: 0.75,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Treat as a high-impact vulnerability during manual security triage."
          }),
          fS2245
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction"
    );

    // 4. Legitimate advisory priority "high" remains VALID for MEDIUM findings when factually grounded.
    const justifiedHigh = validateFindingAssessment(
      JSON.stringify({
        priority: "high",
        reasoning: "SonarQube reports SECURITY:MEDIUM (legacy MAJOR). If this PRNG generates security tokens, predictability could justify elevated review priority.",
        confidence: 0.75,
        recommendedNextAction: "manual_security_review",
        actionRationale: "Inspect call sites to verify whether generated values are security-sensitive."
      }),
      fS2245
    );
    assert.equal(justifiedHigh.priority, "high");
    assert.equal(justifiedHigh.impactArea, "security");
    assert.equal(justifiedHigh.confidence, 0.75);

    // 5. Rejects confidence === 1 on metadata-only findings without silently capping.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning: "Weak hash algorithm flagged with SECURITY:HIGH; verify whether used on sensitive data.",
            confidence: 1,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Perform manual security review because source-code context is unavailable."
          }),
          fS4790
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "schema_validation_failed" &&
        err.message.includes("strictly less than 1")
    );

    // 6. Rejects treating conditional SonarQube rule messages as confirmed sensitive-context usage or exploitability.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "critical",
            reasoning: "The finding indicates a critical vulnerability (SECURITY:HIGH) in a sensitive context, which requires immediate attention.",
            confidence: 0.85,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Review cryptographic hashing code manually."
          }),
          fS4790
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("in a sensitive context")
    );

    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning: "This weak hash algorithm is confirmed exploitable in production.",
            confidence: 0.8,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Inspect hashing code manually."
          }),
          fS4790
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction"
    );

    // 7. Hedged advisory reference to sensitive context is accepted.
    const hedgedValid = validateFindingAssessment(
      JSON.stringify({
        priority: "high",
        reasoning: "SonarQube reports SECURITY:HIGH. Verify whether this weak hash algorithm is used in a sensitive context.",
        confidence: 0.8,
        recommendedNextAction: "manual_security_review",
        actionRationale: "Manual review is needed because source-code context is unavailable."
      }),
      fS4790
    );
    assert.equal(hedgedValid.confidence, 0.8);
    assert.equal(hedgedValid.priority, "high");

    // 7b. Exact S4790 live-output reproduction: priority "high" with unqualified "critical vulnerability"
    // and "critical nature" contradicts SECURITY:HIGH modern impact and advisory priority "high".
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning:
              "The finding indicates a critical vulnerability (CRITICAL) in the use of a weak hash algorithm, which is a security concern (SECURITY).",
            confidence: 0.8,
            recommendedNextAction: "manual_security_review",
            actionRationale:
              "Given the critical nature of the vulnerability and the lack of source code context, a manual security review is necessary to assess the impact and potential exposure."
          }),
          fS4790
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("critical vulnerability")
    );

    // actionRationale unqualified "critical nature" is also rejected independently.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning: "SonarQube reports legacySeverity CRITICAL and modern impact SECURITY:HIGH for weak hashing.",
            confidence: 0.8,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Given the critical nature of the vulnerability and lack of source code context, review manually."
          }),
          fS4790
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("actionRationale") &&
        err.message.includes("critical nature")
    );

    // Unqualified "critical issue" is rejected when priority is "high" on SECURITY:HIGH.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning: "This is a critical issue involving a weak hash algorithm.",
            confidence: 0.8,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Review hash algorithm call sites manually."
          }),
          fS4790
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("critical issue")
    );

    // "critical-impact" is rejected on SECURITY:HIGH even when advisory priority is "critical".
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "critical",
            reasoning: "Weak hash algorithm represents a critical-impact security defect.",
            confidence: 0.8,
            recommendedNextAction: "manual_security_review",
            actionRationale: "Perform manual security review to evaluate actual exposure."
          }),
          fS4790
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("critical-impact")
    );

    // Truthful citation distinguishing legacySeverity CRITICAL, modern impact SECURITY:HIGH,
    // and advisory priority "high" is ACCEPTED.
    const distinctS4790 = validateFindingAssessment(
      JSON.stringify({
        priority: "high",
        reasoning:
          "SonarQube assigns legacySeverity CRITICAL and modern impact SECURITY:HIGH for this weak hash algorithm; advisory priority is high pending manual review.",
        confidence: 0.8,
        recommendedNextAction: "manual_security_review",
        actionRationale:
          "Because source-code context is unavailable, a manual security review is needed to assess whether the hash is used with sensitive data."
      }),
      fS4790
    );
    assert.equal(distinctS4790.priority, "high");
    assert.equal(distinctS4790.authoritativeLegacySeverity, "CRITICAL");
    assert.equal(distinctS4790.impactArea, "security");

    // Qualified legacy label citation is also ACCEPTED with priority "high".
    const qualifiedLegacy = validateFindingAssessment(
      JSON.stringify({
        priority: "high",
        reasoning:
          "Although legacy severity labels this a critical vulnerability, modern impact is SECURITY:HIGH and advisory priority is high.",
        confidence: 0.8,
        recommendedNextAction: "manual_security_review",
        actionRationale: "Review hashing usage manually because source-code context is unavailable."
      }),
      fS4790
    );
    assert.equal(qualifiedLegacy.priority, "high");

    // Legitimate advisory priority "critical" remains ACCEPTED on S4790 when it does not claim "critical-impact".
    const justifiedCritical = validateFindingAssessment(
      JSON.stringify({
        priority: "critical",
        reasoning:
          "SonarQube reports legacySeverity CRITICAL and SECURITY:HIGH impact; weak hashing warrants urgent review as a critical vulnerability until exposure is ruled out.",
        confidence: 0.8,
        recommendedNextAction: "manual_security_review",
        actionRationale: "Perform an urgent manual security review because source-code context is unavailable."
      }),
      fS4790
    );
    assert.equal(justifiedCritical.priority, "critical");
    assert.equal(justifiedCritical.authoritative, false);

    // 8. Contradictory Quality Gate prose is rejected in summary AND recommendedFocus (not only qualityGateAssessment).
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "The quality gate passed all checks overall.",
            topPriorityFindingKeys: ["k1"],
            recommendedFocus: "Review open security findings."
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "quality_gate_status_mismatch" &&
        err.message.includes("summary")
    );

    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "Open security findings need triage.",
            topPriorityFindingKeys: ["k1"],
            recommendedFocus: "Maintain the green passing gate while reviewing findings."
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "quality_gate_status_mismatch" &&
        err.message.includes("recommendedFocus")
    );

    // 9. Unsupported historical trend claims are rejected across all three summary fields.
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR. The new security rating has increased significantly compared to the threshold.",
            summary: "Security findings require manual review.",
            topPriorityFindingKeys: ["k1"],
            recommendedFocus: "Review the flagged security findings."
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "unsupported_trend_claim" &&
        err.message.includes("qualityGateAssessment")
    );

    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "The project regressed since the previous scan due to security findings.",
            topPriorityFindingKeys: ["k1"],
            recommendedFocus: "Review the flagged security findings."
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "unsupported_trend_claim" &&
        err.message.includes("summary")
    );

    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "Two security vulnerabilities and one reliability issue require review.",
            topPriorityFindingKeys: ["k1"],
            recommendedFocus: "Review the code to prevent further increases in the security rating."
          }),
          ["k1", "k2"],
          "ERROR"
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "unsupported_trend_claim" &&
        err.message.includes("recommendedFocus")
    );
  });

  it("rejects mismatched manual_security_review on S8786 and validates authoritative project-summary finding counts", () => {
    const stage2 = makeStage2Report();
    const findings = stage2.issues.findings;
    const fS8786 = findings[2];
    const validKeys = findings.map((f) => f.key);

    // 1. Exact S8786 live-output reproduction from workflow_run_751bbc19:
    // CODE_SMELL / RELIABILITY:MEDIUM should NOT receive manual_security_review without security justification.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "medium",
            reasoning:
              "The finding indicates a potential performance improvement by simplifying a regular expression, which could reduce runtime due to backtracking. However, without source code context, it is unclear if this is a genuine issue or a false positive.",
            confidence: 0.7,
            recommendedNextAction: "manual_security_review",
            actionRationale:
              "Given the lack of source code context, it is not possible to determine the actual impact of this finding. A manual review is necessary to assess the severity of the issue and determine the best course of action."
          }),
          fS8786
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("manual_security_review")
    );

    // 2. Non-security S8786 with schedule_refactor is ACCEPTED.
    const refactorOk = validateFindingAssessment(
      JSON.stringify({
        priority: "medium",
        reasoning: "Super-linear regex backtracking affects RELIABILITY:MEDIUM runtime performance.",
        confidence: 0.75,
        recommendedNextAction: "schedule_refactor",
        actionRationale: "Simplify the regular expression during a planned refactoring pass."
      }),
      fS8786
    );
    assert.equal(refactorOk.recommendedNextAction, "schedule_refactor");
    assert.equal(refactorOk.impactArea, "reliability");

    // 3. Legitimate manual_security_review on a regex CODE_SMELL IS accepted when rationale cites concrete security risk.
    const justifiedSecurityReview = validateFindingAssessment(
      JSON.stringify({
        priority: "medium",
        reasoning: "Super-linear regex backtracking can enable ReDoS denial-of-service if fed untrusted input.",
        confidence: 0.7,
        recommendedNextAction: "manual_security_review",
        actionRationale: "Verify whether untrusted input reaches this regex before deciding between refactoring and input limits."
      }),
      fS8786
    );
    assert.equal(justifiedSecurityReview.recommendedNextAction, "manual_security_review");

    // 4. Deterministic authoritative finding counts computed from original Stage 2 findings.
    const counts = computeAuthoritativeFindingCounts(findings);
    assert.equal(counts.total, 3);
    assert.equal(counts.byType.VULNERABILITY, 2);
    assert.equal(counts.byType.CODE_SMELL, 1);
    assert.equal(counts.byType.BUG, 0);
    assert.equal(counts.byType.SECURITY_HOTSPOT, 0);
    assert.deepEqual(counts.vulnerabilitiesByHighestImpactSeverity, {
      HIGH: 1,
      MEDIUM: 1,
      LOW: 0
    });

    // 5. Exact projectSummary live-output reproduction from workflow_run_751bbc19:
    // miscounts "Three vulnerabilities" (actual: 2) and "two of the vulnerabilities rated as HIGH impact" (actual: 1).
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment:
              "The project has failed the Quality Gate assessment with an ERROR alert status due to a new security rating metric exceeding the threshold.",
            summary:
              "The project has failed the Quality Gate assessment with an ERROR alert status due to a new security rating metric exceeding the threshold. Three vulnerabilities and one code smell were identified, with two of the vulnerabilities rated as HIGH impact and one as MEDIUM impact.",
            topPriorityFindingKeys: [findings[0].key, findings[1].key],
            recommendedFocus:
              "Address the identified vulnerabilities and code smell to bring the project back to a PASS status."
          }),
          validKeys,
          "ERROR",
          findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction"
    );

    // 6. Isolated HIGH-impact vulnerability subset mismatch is rejected even when total type counts are correct.
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary:
              "Two vulnerabilities and one code smell were identified, with two of the vulnerabilities rated as HIGH impact and one as MEDIUM impact.",
            topPriorityFindingKeys: [findings[0].key, findings[1].key],
            recommendedFocus: "Review the security findings first."
          }),
          validKeys,
          "ERROR",
          findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("HIGH-impact")
    );

    // 7. Code-smell count mismatch and total finding count mismatch are rejected.
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "Two vulnerabilities and two code smells were identified.",
            topPriorityFindingKeys: [findings[0].key],
            recommendedFocus: "Review open findings."
          }),
          validKeys,
          "ERROR",
          findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("CODE_SMELL")
    );

    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "Four findings were identified in this snapshot.",
            topPriorityFindingKeys: [findings[0].key],
            recommendedFocus: "Review open findings."
          }),
          validKeys,
          "ERROR",
          findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("total finding count")
    );

    // 8. Accurate authoritative counts are ACCEPTED.
    const accurateCountsSummary = validateProjectRiskSummary(
      JSON.stringify({
        overallRiskLevel: "high",
        qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
        summary:
          "Two vulnerabilities and one code smell were identified, with one HIGH-impact vulnerability and one MEDIUM-impact vulnerability.",
        topPriorityFindingKeys: [findings[0].key, findings[1].key],
        recommendedFocus: "Prioritize manual security reviews for the security vulnerabilities and refactor the regex code smell."
      }),
      validKeys,
      "ERROR",
      findings
    );
    assert.equal(accurateCountsSummary.qualityGateVerdict, "FAILED");
    assert.equal(accurateCountsSummary.authoritative, false);
  });
});

describe("Stage 3 Omega workflow, authoritative separation, errors & resume", () => {
  it("registers only read-only tools", () => {
    const tools = createRiskAnalystTools(new OllamaClient());
    assert.equal(tools.length, 4);
    for (const t of tools) {
      assert.equal(t.annotations?.readOnly, true);
      assert.equal(t.annotations?.destructive, false);
      assert.ok(!t.name.toLowerCase().includes("tirion"));
    }
  });

  it("analyzes real-shaped findings, keeps SonarQube data authoritative, persists checkpoints, and resumes at step level", async () => {
    await withTempDir("nw-stage3-wf-", async (baseDir) => {
      const stage2Path = path.join(baseDir, "stage2.json");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      const runsDir = path.join(baseDir, "runs");
      const stage2 = makeStage2Report();
      writeFileSync(stage2Path, JSON.stringify({
        schemaVersion: "nightwatch.run-evidence/v1",
        runId: "workflow_run_stage2_live_ref",
        report: stage2
      }, null, 2));

      let ollamaCalls = 0;
      const seenFindingPrompts: string[] = [];
      const mockOllama = new OllamaClient({
        baseUrl: "http://127.0.0.1:11434",
        model: "llama3.2:3b",
        fetchImpl: async (_input, init) => {
          ollamaCalls += 1;
          const body = JSON.parse(String(init?.body)) as {
            model: string;
            stream: boolean;
            format: { properties?: Record<string, unknown>; additionalProperties?: boolean };
            messages: Array<{ role: string; content: string }>;
          };
          assert.equal(body.model, "llama3.2:3b");
          assert.equal(body.stream, false);
          const systemMsg = body.messages.find((m) => m.role === "system")?.content ?? "";
          const userMsg = body.messages.find((m) => m.role === "user")?.content ?? "";

          if (userMsg.includes("Analyze this single authoritative SonarQube finding")) {
            seenFindingPrompts.push(userMsg);
            // Prove the system prompt does not prime the 3B model with literal SECURITY:HIGH and documents metadata-only limits.
            assert.ok(!systemMsg.includes("SECURITY:HIGH"));
            assert.ok(systemMsg.includes("source-code context is NOT available"));
            assert.ok(systemMsg.includes("legacySeverity MAJOR corresponds to MEDIUM"));
            assert.ok(systemMsg.includes("legacySeverity CRITICAL"));
            assert.ok(systemMsg.includes("impacts[].severity"));
            assert.ok(systemMsg.includes("never output confidence 1.0"));
            // Prove the model is never asked to copy opaque SonarQube finding keys or choose impactArea.
            assert.ok(!userMsg.includes("AaKZu6qDdRLvphnYsBLH"));
            assert.ok(!userMsg.includes("AaKZu6qDdRLvphnYsBLI"));
            assert.ok(!userMsg.includes("AaKZu6oxdRLvphnYsBLG"));
            assert.ok(!userMsg.includes("\"effort\""));
            assert.equal(body.format.additionalProperties, false);
            assert.ok(!Object.hasOwn(body.format.properties ?? {}, "findingKey"));
            assert.ok(!Object.hasOwn(body.format.properties ?? {}, "impactArea"));

            if (userMsg.includes("javascript:S4790")) {
              return ollamaChatResponse({
                priority: "high",
                reasoning: "Weak MD5 hash algorithm may weaken protection for sensitive data.",
                confidence: 0.85,
                recommendedNextAction: "prioritize_for_remediation",
                actionRationale: "Review cryptographic hashing algorithm and plan migration."
              });
            }
            if (userMsg.includes("javascript:S2245")) {
              return ollamaChatResponse({
                priority: "medium",
                reasoning: "Non-cryptographic PRNG may be predictable if used for security tokens.",
                confidence: 0.75,
                recommendedNextAction: "manual_security_review",
                actionRationale: "Inspect token generation context before selecting a fix."
              });
            }
            return ollamaChatResponse({
              priority: "medium",
              reasoning: "Super-linear regex backtracking can degrade runtime reliability.",
              confidence: 0.8,
              recommendedNextAction: "schedule_refactor",
              actionRationale: "Simplify the regular expression pattern to avoid backtracking."
            });
          }

          // Prove the project prompt never leaks HTTP fetch status "succeeded" into authoritativeQualityGate,
          // declares single-point snapshot scope, and separates authoritative findings from advisory assessments.
          assert.ok(!userMsg.includes("\"status\": \"succeeded\""));
          assert.ok(userMsg.includes("\"verdict\": \"FAILED\""));
          assert.ok(userMsg.includes("\"alertStatus\": \"ERROR\""));
          assert.ok(userMsg.includes("\"snapshotScope\": \"single_point_no_history\""));
          assert.ok(userMsg.includes("\"authoritativeFindingCounts\""));
          assert.ok(userMsg.includes("\"VULNERABILITY\": 2"));
          assert.ok(userMsg.includes("\"CODE_SMELL\": 1"));
          assert.ok(userMsg.includes("\"authoritativeFindings\""));
          assert.ok(userMsg.includes("\"advisoryAssessments\""));
          assert.ok(userMsg.includes("\"legacySeverity\": \"MAJOR\""));
          assert.ok(systemMsg.includes("NO historical baseline or trend data"));
          assert.ok(systemMsg.includes("do NOT recalculate them"));

          return ollamaChatResponse({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR due to new_security_rating (actual 4 > threshold 1).",
            summary: "Two security vulnerabilities and one regex reliability issue require review.",
            topPriorityFindingKeys: ["AaKZu6qDdRLvphnYsBLH", "AaKZu6qDdRLvphnYsBLI"],
            recommendedFocus: "Prioritize weak hashing and PRNG security findings first."
          });
        }
      });

      const full = await runRiskAnalysis({
        reportPath: stage2Path,
        client: mockOllama,
        storePath,
        runsDir
      });

      assert.equal(full.record.status, "succeeded");
      assert.ok(full.report);
      assert.equal(full.report.overallStatus, "completed");
      assert.equal(full.report.readOnly, true);
      assert.equal(full.report.remediation.enabled, false);
      assert.equal(full.report.remediation.tirionInvoked, false);
      assert.equal(full.report.checkpointing.granularity, "workflow_step");
      assert.ok(full.report.checkpointing.note.includes("not independently checkpointed"));
      assert.equal(full.report.sourceStage2RunId, "workflow_run_stage2_live_ref");
      // Authoritative SonarQube data preserved verbatim and strictly separate from AI output.
      assert.deepEqual(full.report.originalFindings, stage2.issues.findings);
      assert.deepEqual(full.report.qualityGate, stage2.qualityGate);
      assert.equal(full.report.assessments.length, 3);
      assert.equal(seenFindingPrompts.length, 3);
      assert.deepEqual(
        full.report.assessments.map((a) => ({ key: a.findingKey, priority: a.priority, impactArea: a.impactArea })),
        [
          { key: "AaKZu6qDdRLvphnYsBLH", priority: "high", impactArea: "security" },
          { key: "AaKZu6qDdRLvphnYsBLI", priority: "medium", impactArea: "security" },
          { key: "AaKZu6oxdRLvphnYsBLG", priority: "medium", impactArea: "reliability" }
        ]
      );
      assert.ok(full.report.assessments.every((a) => a.classification === "advisory_recommendation" && a.authoritative === false));
      assert.equal(full.report.projectSummary?.classification, "advisory_recommendation");
      assert.equal(full.report.projectSummary?.authoritative, false);
      assert.equal(full.report.projectSummary?.qualityGateVerdict, "FAILED");
      assert.equal(full.report.projectSummary?.qualityGateAlertStatus, "ERROR");
      assert.equal(full.report.summary.qualityGateAlertStatus, "ERROR");
      assert.equal(full.report.summary.qualityGateFailingConditions, 1);
      assert.equal(ollamaCalls, 4); // 3 findings + 1 project summary
      assert.ok(full.evidenceFilePath);

      const reloaded = await new FileWorkflowRunStore(storePath).get(full.record.id);
      assert.ok(reloaded);
      assert.ok(reloaded.run.checkpoints.length >= 4);
      assert.equal(workflowRunEvidence(reloaded).id, full.record.id);
      assert.ok(readFileSync(full.evidenceFilePath!, "utf8").includes("advisory_recommendation"));

      // Step-level checkpoint pause & resume: verify risk_analyze_findings is NOT re-run.
      const callsBeforePause = ollamaCalls;
      const finishedFirst: string[] = [];
      const paused = await runRiskAnalysis({
        reportPath: stage2Path,
        client: mockOllama,
        storePath,
        runsDir,
        writeEvidenceFile: false,
        breakpoints: { after: ["risk_analyze_findings"] },
        onEvent(event) {
          if (event.kind === "workflow.step.finished" && event.nodeId) {
            finishedFirst.push(event.nodeId);
          }
        }
      });

      assert.equal(paused.record.status, "waiting");
      assert.ok(workflowRunBreakpointPause(paused.run)?.after.includes("risk_analyze_findings"));
      assert.ok(finishedFirst.includes("risk_analyze_findings"));
      assert.ok(!finishedFirst.includes("risk_summarize_project"));
      assert.equal(ollamaCalls - callsBeforePause, 3);

      const storeCheck = new NightWatchRunStore(storePath);
      const { checkpoint } = await storeCheck.getResumableCheckpoint(paused.record.id, "latest");
      assert.ok(checkpoint.completedNodeIds.includes("risk_analyze_findings"));

      const finishedResume: string[] = [];
      const resumed = await resumeRiskAnalysis({
        runId: paused.record.id,
        client: mockOllama,
        storePath,
        runsDir,
        writeEvidenceFile: false,
        onEvent(event) {
          if (event.kind === "workflow.step.finished" && event.nodeId) {
            finishedResume.push(event.nodeId);
          }
        }
      });

      assert.equal(resumed.record.status, "succeeded");
      assert.ok(!finishedResume.includes("load_stage2_report"));
      assert.ok(!finishedResume.includes("risk_analyze_findings"));
      assert.ok(finishedResume.includes("risk_summarize_project"));
      assert.ok(finishedResume.includes("risk_report_assemble"));
      // Only the 1 remaining project-summary call ran on resume!
      assert.equal(ollamaCalls - callsBeforePause, 4);
    });
  });

  it("handles missing/malformed finding output honestly without inventing assessments", async () => {
    await withTempDir("nw-stage3-partial-", async (baseDir) => {
      const stage2Path = path.join(baseDir, "stage2.json");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      writeFileSync(stage2Path, JSON.stringify(makeStage2Report()));

      let idx = 0;
      const flakyClient = new OllamaClient({
        fetchImpl: async (_input, init) => {
          const userMsg = (JSON.parse(String(init?.body)) as { messages: Array<{ role: string; content: string }> }).messages
            .find((m) => m.role === "user")?.content ?? "";
          if (userMsg.includes("Analyze this single authoritative SonarQube finding")) {
            idx += 1;
            if (idx === 2) {
              return ollamaChatResponse("not valid json {{{");
            }
            return ollamaChatResponse({
              priority: idx === 1 ? "high" : "medium",
              reasoning: "Valid advisory analysis grounded in SonarQube metadata.",
              confidence: 0.75,
              recommendedNextAction: idx === 1 ? "manual_security_review" : "schedule_refactor",
              actionRationale: "Review finding context during planned triage."
            });
          }
          return ollamaChatResponse({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR status on new_security_rating.",
            summary: "Partial advisory analysis completed with one malformed model response.",
            topPriorityFindingKeys: ["AaKZu6qDdRLvphnYsBLH"],
            recommendedFocus: "Review remaining security and reliability findings."
          });
        }
      });

      const res = await runRiskAnalysis({
        reportPath: stage2Path,
        client: flakyClient,
        storePath,
        writeEvidenceFile: false
      });

      assert.equal(res.record.status, "succeeded");
      assert.equal(res.report?.overallStatus, "completed_with_errors");
      assert.equal(res.report?.assessments.length, 2);
      assert.equal(res.report?.assessmentFailures.length, 1);
      assert.equal(res.report?.assessmentFailures[0].findingKey, "AaKZu6qDdRLvphnYsBLI");
      assert.equal(res.report?.assessmentFailures[0].errorCode, "malformed_model_output");
      assert.equal(res.report?.summary.missingOrMismatchedCount, 1);
    });
  });

  it("handles zero-findings report and local Ollama unavailability/model/timeout errors honestly", async () => {
    await withTempDir("nw-stage3-errs-", async (baseDir) => {
      const zeroPath = path.join(baseDir, "zero.json");
      const stage2Path = path.join(baseDir, "stage2.json");
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      writeFileSync(zeroPath, JSON.stringify(makeStage2Report({ findings: [] })));
      writeFileSync(stage2Path, JSON.stringify(makeStage2Report()));

      // 1. Zero findings: zero per-finding calls, no invented assessments.
      let calls = 0;
      const zeroClient = new OllamaClient({
        fetchImpl: async () => {
          calls += 1;
          return ollamaChatResponse({
            overallRiskLevel: "low",
            qualityGateAssessment: "Quality Gate failed with ERROR despite zero findings in this filtered slice.",
            summary: "Zero open findings reported in the provided Stage 2 slice.",
            topPriorityFindingKeys: [],
            recommendedFocus: "Investigate Quality Gate conditions in SonarQube Cloud."
          });
        }
      });
      const zeroRes = await runRiskAnalysis({ reportPath: zeroPath, client: zeroClient, storePath, writeEvidenceFile: false });
      assert.equal(calls, 1);
      assert.equal(zeroRes.report?.assessments.length, 0);
      assert.equal(zeroRes.report?.overallStatus, "completed");

      // 2. Ollama unreachable -> ollama_unavailable (fails fast after 1 finding call + 1 summary call).
      const downClient = new OllamaClient({
        fetchImpl: async () => {
          const err = new Error("fetch failed") as Error & { cause?: { code: string } };
          err.cause = { code: "ECONNREFUSED" };
          throw err;
        }
      });
      const downRes = await runRiskAnalysis({ reportPath: stage2Path, client: downClient, storePath, writeEvidenceFile: false });
      assert.equal(downRes.report?.overallStatus, "ollama_unavailable");
      assert.equal(downRes.report?.assessments.length, 0);
      assert.equal(downRes.report?.assessmentFailures.length, 3);

      // 3. Model missing (HTTP 404).
      const missingModelClient = new OllamaClient({
        fetchImpl: async () => new Response(JSON.stringify({ error: "model 'llama3.2:3b' not found" }), { status: 404 })
      });
      const missRes = await runRiskAnalysis({ reportPath: stage2Path, client: missingModelClient, storePath, writeEvidenceFile: false });
      assert.equal(missRes.report?.overallStatus, "ollama_unavailable");
      assert.equal(missRes.report?.assessmentFailures[0].errorCode, "model_not_found");

      // 4. Timeout via AbortController.
      const timeoutClient = new OllamaClient({
        timeoutMs: 1000,
        fetchImpl: async () => {
          const err = new Error("aborted");
          err.name = "AbortError";
          throw err;
        }
      });
      const toRes = await runRiskAnalysis({ reportPath: stage2Path, client: timeoutClient, storePath, writeEvidenceFile: false });
      assert.equal(toRes.report?.overallStatus, "completed_with_errors");
      assert.equal(toRes.report?.assessmentFailures[0].errorCode, "timeout");
    });
  });

  it("handles workflow_run_6e7055eb regressions: conditional prompt reminder, partial-assessment counts, and summary receipt preservation", async () => {
    const stage2 = makeStage2Report();
    const [fS4790, fS2245, fS8786] = stage2.issues.findings;
    const validKeys = stage2.issues.findings.map((f) => f.key);

    // 1. Exact S4790 actionRationale failure from workflow_run_6e7055eb:
    // unhedged "used in a sensitive context" in actionRationale is rejected while hedged phrasing passes.
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "high",
            reasoning: "SonarQube reports legacySeverity CRITICAL and modern impact SECURITY:HIGH for weak hashing.",
            confidence: 0.8,
            recommendedNextAction: "manual_security_review",
            actionRationale:
              "A manual security review is needed because this weak hash algorithm is used in a sensitive context."
          }),
          fS4790
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("actionRationale") &&
        err.message.includes("in a sensitive context")
    );

    const hedgedActionRationale = validateFindingAssessment(
      JSON.stringify({
        priority: "high",
        reasoning: "SonarQube reports legacySeverity CRITICAL and modern impact SECURITY:HIGH for weak hashing.",
        confidence: 0.8,
        recommendedNextAction: "manual_security_review",
        actionRationale:
          "Because source-code context is unavailable, verify whether it is used in a sensitive context."
      }),
      fS4790
    );
    assert.equal(hedgedActionRationale.priority, "high");

    // 2. Conditional reminder appears in user prompt for "Make sure ..." rules (S4790, S2245) and NOT for S8786,
    // and FINDING_SYSTEM_PROMPT includes explicit hedging phrasing for both reasoning and actionRationale.
    const capturedFindingPrompts: Array<{ rule: string; system: string; user: string }> = [];
    const promptCaptureClient = new OllamaClient({
      fetchImpl: async (_input, init) => {
        const body = JSON.parse(String(init?.body)) as {
          messages: Array<{ role: string; content: string }>;
        };
        const system = body.messages.find((m) => m.role === "system")?.content ?? "";
        const user = body.messages.find((m) => m.role === "user")?.content ?? "";
        const rule = user.includes("javascript:S4790")
          ? "javascript:S4790"
          : user.includes("javascript:S2245")
            ? "javascript:S2245"
            : "javascript:S8786";
        capturedFindingPrompts.push({ rule, system, user });
        if (rule === "javascript:S8786") {
          return ollamaChatResponse({
            priority: "medium",
            reasoning: "Regex backtracking affects RELIABILITY:MEDIUM runtime performance.",
            confidence: 0.8,
            recommendedNextAction: "schedule_refactor",
            actionRationale: "Simplify the regular expression during refactoring."
          });
        }
        return ollamaChatResponse({
          priority: "high",
          reasoning:
            rule === "javascript:S4790"
              ? "SonarQube reports legacySeverity CRITICAL and SECURITY:HIGH impact; source-code context is unavailable."
              : "SonarQube reports legacySeverity MAJOR (MEDIUM impact) and SECURITY:MEDIUM impact; source-code context is unavailable.",
          confidence: 0.8,
          recommendedNextAction: "manual_security_review",
          actionRationale: "Verify whether it is used in a sensitive context before choosing remediation."
        });
      }
    });

    const analyzeRes = await analyzeFindingsWithOllama(promptCaptureClient, [fS4790, fS2245, fS8786]);
    assert.equal(analyzeRes.status, "succeeded");
    assert.equal(capturedFindingPrompts.length, 3);
    for (const p of capturedFindingPrompts) {
      assert.ok(p.system.includes("never write \"used in a sensitive context\" as a fact"));
      assert.ok(p.system.includes("verify whether it is used in a sensitive context"));
      assert.ok(p.system.includes("in \"reasoning\" or \"actionRationale\""));
      assert.ok(p.system.includes("Do NOT insert \"sensitive context\" language into unrelated RELIABILITY or MAINTAINABILITY findings"));
    }
    const s4790Prompt = capturedFindingPrompts.find((p) => p.rule === "javascript:S4790")!;
    const s2245Prompt = capturedFindingPrompts.find((p) => p.rule === "javascript:S2245")!;
    const s8786Prompt = capturedFindingPrompts.find((p) => p.rule === "javascript:S8786")!;
    assert.ok(s4790Prompt.user.includes("conditional review check"));
    assert.ok(s2245Prompt.user.includes("conditional review check"));
    assert.ok(!s8786Prompt.user.includes("conditional review check"));

    // 3. Exact partial-assessment "1 vulnerability" failure from workflow_run_6e7055eb is still rejected.
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "The project has 1 vulnerability and 1 code smell requiring review.",
            topPriorityFindingKeys: [fS2245.key],
            recommendedFocus: "Review open security findings first."
          }),
          validKeys,
          "ERROR",
          stage2.issues.findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("1 vulnerability") &&
        err.message.includes("VULNERABILITY count (2)")
    );

    // 4 & 5. Partial-assessment project prompt surfaces deterministic counts + unassessed keys,
    // and summarizeProjectWithOllama() preserves the Ollama receipt when validation fails.
    const partialAssessments = analyzeRes.assessments.filter((a) => a.findingKey !== fS4790.key);
    assert.equal(partialAssessments.length, 2);

    let capturedProjectSystem = "";
    let capturedProjectUser = "";
    const badSummaryClient = new OllamaClient({
      fetchImpl: async (_input, init) => {
        const body = JSON.parse(String(init?.body)) as {
          messages: Array<{ role: string; content: string }>;
        };
        capturedProjectSystem = body.messages.find((m) => m.role === "system")?.content ?? "";
        capturedProjectUser = body.messages.find((m) => m.role === "user")?.content ?? "";
        return ollamaChatResponse({
          overallRiskLevel: "high",
          qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
          summary: "Analysis found 1 vulnerability and 1 code smell.",
          topPriorityFindingKeys: [fS2245.key],
          recommendedFocus: "Review the remaining security vulnerability first."
        });
      }
    });

    const summaryRes = await summarizeProjectWithOllama(
      badSummaryClient,
      stage2.projectKey,
      stage2.qualityGate,
      stage2.issues.findings,
      partialAssessments
    );

    assert.ok(capturedProjectSystem.includes("advisoryAssessments may be incomplete"));
    assert.ok(capturedProjectSystem.includes("NEVER count advisoryAssessments"));
    assert.ok(
      capturedProjectUser.includes(
        "Authoritative counts across ALL original findings: 3 total (2 VULNERABILITY [1 HIGH-impact, 1 MEDIUM-impact, 0 LOW-impact], 1 CODE_SMELL [0 HIGH-impact, 1 MEDIUM-impact, 0 LOW-impact], 0 BUG, 0 SECURITY_HOTSPOT). AI assessments completed: 2; unassessed: 1."
      )
    );
    const jsonStart = capturedProjectUser.indexOf("{");
    const parsedProjectPayload = JSON.parse(capturedProjectUser.slice(jsonStart)) as {
      unassessedFindingCount: number;
      unassessedFindingKeys: string[];
      assessedCount: number;
      originalFindingCount: number;
    };
    assert.equal(parsedProjectPayload.originalFindingCount, 3);
    assert.equal(parsedProjectPayload.assessedCount, 2);
    assert.equal(parsedProjectPayload.unassessedFindingCount, 1);
    assert.deepEqual(parsedProjectPayload.unassessedFindingKeys, [fS4790.key]);

    assert.equal(summaryRes.status, "failed");
    assert.equal(summaryRes.projectSummary, null);
    assert.equal(summaryRes.errorCode, "reasoning_metadata_contradiction");
    assert.ok(summaryRes.error?.includes("1 vulnerability"));
    assert.ok(summaryRes.receipt);
    assert.equal(summaryRes.receipt.operation, "summarize_project");
    assert.equal(summaryRes.receipt.statusCode, 200);
    assert.equal(summaryRes.receipt.timedOut, false);
  });

  it("handles workflow_run_cf230f7e regressions: enum-plural impact counts, CODE_SMELL impact counts, and irrelevant sensitive-context on S8786", () => {
    const stage2 = makeStage2Report();
    const [fS4790, fS2245, fS8786] = stage2.issues.findings;
    const validKeys = stage2.issues.findings.map((f) => f.key);

    // Authoritative counts include codeSmellsByHighestImpactSeverity.
    const counts = computeAuthoritativeFindingCounts(stage2.issues.findings);
    assert.deepEqual(counts.vulnerabilitiesByHighestImpactSeverity, { HIGH: 1, MEDIUM: 1, LOW: 0 });
    assert.deepEqual(counts.codeSmellsByHighestImpactSeverity, { HIGH: 0, MEDIUM: 1, LOW: 0 });

    // 1. Exact incorrect summary from workflow_run_cf230f7e:
    // "2 VULNERABILITYs with a HIGH impact severity" (actual: 1 HIGH, 1 MEDIUM).
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment:
              "The project has failed the Quality Gate assessment with an ERROR alert status due to a new security rating of 4, which is greater than the threshold of 1.",
            summary:
              "The project has 3 original findings, with 2 VULNERABILITYs and 1 CODE_SMELL, all of which have been assessed by the AI. The authoritative finding counts indicate that there are 2 VULNERABILITYs with a HIGH impact severity, 1 CODE_SMELL with a MEDIUM impact severity, and no BUGs or SECURITY_HOTSPOTS.",
            topPriorityFindingKeys: [fS4790.key, fS2245.key],
            recommendedFocus: "Review the security vulnerabilities in src/user-service.js."
          }),
          validKeys,
          "ERROR",
          stage2.issues.findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("2 VULNERABILITYs with a HIGH impact severity")
    );

    // 2. Incorrect MEDIUM and LOW vulnerability impact counts are rejected.
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "There are 2 vulnerabilities with a MEDIUM impact severity.",
            topPriorityFindingKeys: [fS4790.key],
            recommendedFocus: "Review the security vulnerabilities first."
          }),
          validKeys,
          "ERROR",
          stage2.issues.findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("MEDIUM-impact vulnerability")
    );

    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "There is 1 vulnerability with a LOW impact severity.",
            topPriorityFindingKeys: [fS4790.key],
            recommendedFocus: "Review the security vulnerabilities first."
          }),
          validKeys,
          "ERROR",
          stage2.issues.findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("LOW-impact vulnerability")
    );

    // 3. Incorrect CODE_SMELL impact counts are rejected.
    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "There is 1 CODE_SMELL with a HIGH impact severity.",
            topPriorityFindingKeys: [fS4790.key],
            recommendedFocus: "Review security findings first."
          }),
          validKeys,
          "ERROR",
          stage2.issues.findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("HIGH-impact CODE_SMELL")
    );

    assert.throws(
      () =>
        validateProjectRiskSummary(
          JSON.stringify({
            overallRiskLevel: "high",
            qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
            summary: "There are 2 MEDIUM-impact CODE_SMELLs in this snapshot.",
            topPriorityFindingKeys: [fS4790.key],
            recommendedFocus: "Review security findings first."
          }),
          validKeys,
          "ERROR",
          stage2.issues.findings
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("MEDIUM-impact CODE_SMELL")
    );

    // 4. Enum-style plural count mismatches (VULNERABILITYs, CODE_SMELLs, SECURITY_HOTSPOTS) are rejected.
    for (const badText of [
      "There are 3 VULNERABILITYs in this snapshot.",
      "There are 2 CODE_SMELLs in this snapshot.",
      "There are 1 SECURITY_HOTSPOTS in this snapshot."
    ]) {
      assert.throws(
        () =>
          validateProjectRiskSummary(
            JSON.stringify({
              overallRiskLevel: "high",
              qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
              summary: badText,
              topPriorityFindingKeys: [fS4790.key],
              recommendedFocus: "Review security findings first."
            }),
            validKeys,
            "ERROR",
            stage2.issues.findings
          ),
        (err: unknown) =>
          err instanceof RiskSchemaError &&
          err.code === "reasoning_metadata_contradiction"
      );
    }

    // 5. Accurate impact-count wording is accepted.
    const validBreakdown = validateProjectRiskSummary(
      JSON.stringify({
        overallRiskLevel: "high",
        qualityGateAssessment: "Quality Gate failed with ERROR on new_security_rating (actual 4 > threshold 1).",
        summary:
          "Authoritative counts show 2 VULNERABILITYs (1 VULNERABILITY with a HIGH impact severity and 1 VULNERABILITY with a MEDIUM impact severity), 1 CODE_SMELL with a MEDIUM impact severity, 0 BUGs, and 0 SECURITY_HOTSPOTS.",
        topPriorityFindingKeys: [fS4790.key, fS2245.key],
        recommendedFocus: "Review security vulnerabilities first and schedule refactoring for the regex code smell."
      }),
      validKeys,
      "ERROR",
      stage2.issues.findings
    );
    assert.equal(validBreakdown.qualityGateVerdict, "FAILED");

    // 6. Exact irrelevant sensitive-context statement on S8786 from workflow_run_cf230f7e is rejected (even hedged).
    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "medium",
            reasoning:
              "The finding indicates a potential performance issue with a regular expression in the code, which could be improved for better reliability. However, without source-code context, we cannot verify whether this issue is used in a sensitive context.",
            confidence: 0.8,
            recommendedNextAction: "schedule_refactor",
            actionRationale: "Schedule a refactor to simplify the regular expression for reliability."
          }),
          fS8786
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("sensitive context")
    );

    assert.throws(
      () =>
        validateFindingAssessment(
          JSON.stringify({
            priority: "medium",
            reasoning: "Regular expression backtracking degrades RELIABILITY:MEDIUM performance.",
            confidence: 0.8,
            recommendedNextAction: "schedule_refactor",
            actionRationale: "Check whether this regex is used in a sensitive context during refactoring."
          }),
          fS8786
        ),
      (err: unknown) =>
        err instanceof RiskSchemaError &&
        err.code === "reasoning_metadata_contradiction" &&
        err.message.includes("actionRationale")
    );

    // 7. Legitimate ReDoS / untrusted-input / denial-of-service security reasoning on S8786 remains accepted.
    const redosValid = validateFindingAssessment(
      JSON.stringify({
        priority: "medium",
        reasoning: "Super-linear regex backtracking can cause ReDoS denial-of-service if fed untrusted input.",
        confidence: 0.8,
        recommendedNextAction: "manual_security_review",
        actionRationale: "Verify whether untrusted input reaches this regex before deciding on refactoring or input limits."
      }),
      fS8786
    );
    assert.equal(redosValid.recommendedNextAction, "manual_security_review");

    // 8. S4790 critical priority and hedged sensitive-context reasoning remain accepted.
    const s4790Critical = validateFindingAssessment(
      JSON.stringify({
        priority: "critical",
        reasoning:
          "The legacySeverity CRITICAL indicates a severe issue, and the modern impact severity HIGH suggests a significant security risk. Verify whether it is used in a sensitive context.",
        confidence: 0.8,
        recommendedNextAction: "manual_security_review",
        actionRationale:
          "Given the severity of the issue, a manual security review is necessary to assess the specific use case and potential exposure."
      }),
      fS4790
    );
    assert.equal(s4790Critical.priority, "critical");
    assert.equal(s4790Critical.impactArea, "security");
    assert.equal(s4790Critical.authoritativeLegacySeverity, "CRITICAL");
  });
});
