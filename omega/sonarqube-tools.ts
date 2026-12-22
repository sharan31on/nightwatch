import type { JsonObject, JsonValue, ToolDefinition } from "@future-agi/omega-core";
import { jsonObjectSchema, tool } from "@future-agi/omega-core/framework";
import { redactJson } from "./security.js";
import { SonarQubeClient } from "./sonarqube-client.js";
import {
  STAGE2_SONAR_REMEDIATION_STATUS,
  type SonarQubeAuditReport,
  type SonarQubeIssuesResult,
  type SonarQubeQualityGateResult
} from "./sonarqube-types.js";

function toJsonObject<T extends object>(value: T): JsonObject {
  return redactJson(JSON.parse(JSON.stringify(value)) as JsonObject);
}

export function assembleSonarQubeReport(
  projectKey: string,
  apiBaseUrl: string,
  issues: SonarQubeIssuesResult,
  qualityGate: SonarQubeQualityGateResult
): SonarQubeAuditReport {
  const stepErrors: string[] = [];
  if (issues.status === "failed" && issues.error) {
    stepErrors.push(`sonarqube_issues_search: ${issues.error}`);
  }
  if (qualityGate.status === "failed" && qualityGate.error) {
    stepErrors.push(`sonarqube_quality_gate_measures: ${qualityGate.error}`);
  }

  const impactCounts: Record<string, number> = {};
  const legacySeverityCounts: Record<string, number> = {};
  for (const finding of issues.findings) {
    if (finding.legacySeverity) {
      legacySeverityCounts[finding.legacySeverity] = (legacySeverityCounts[finding.legacySeverity] ?? 0) + 1;
    }
    for (const impact of finding.impacts) {
      const key = `${impact.softwareQuality}:${impact.severity}`;
      impactCounts[key] = (impactCounts[key] ?? 0) + 1;
    }
  }

  const failingConditionCount = qualityGate.qualityGateDetails
    ? qualityGate.qualityGateDetails.conditions.filter((c) => c.level === "ERROR").length
    : null;

  let overallStatus: SonarQubeAuditReport["overallStatus"];
  if (issues.status === "not_connected" && qualityGate.status === "not_connected") {
    overallStatus = "not_connected";
  } else if (stepErrors.length > 0 || issues.status === "not_connected" || qualityGate.status === "not_connected") {
    overallStatus = "completed_with_errors";
  } else {
    overallStatus = "completed";
  }

  return {
    schemaVersion: "nightwatch.stage2-sonarqube/v1",
    generatedAt: new Date().toISOString(),
    source: "sonarcloud-api-v1",
    projectKey,
    apiBaseUrl,
    readOnly: true,
    issuesModified: false,
    remediation: STAGE2_SONAR_REMEDIATION_STATUS,
    overallStatus,
    issues,
    qualityGate,
    summary: {
      openIssueCount: issues.status === "not_connected" ? null : issues.fetchedCount,
      totalReported: issues.totalReported,
      truncated: issues.truncated,
      alertStatus: qualityGate.alertStatus,
      failingConditionCount,
      impactCounts,
      legacySeverityCounts,
      stepErrors
    }
  };
}

const issuesSearchInputSchema = jsonObjectSchema(
  {
    projectKey: "string",
    branch: "string",
    pullRequest: "string"
  },
  {
    required: ["projectKey"],
    description: "Read-only parameters for GET /api/issues/search."
  }
);

const measuresInputSchema = jsonObjectSchema(
  {
    projectKey: "string",
    branch: "string",
    pullRequest: "string"
  },
  {
    required: ["projectKey"],
    description: "Read-only parameters for GET /api/measures/component."
  }
);

const assembleInputSchema = jsonObjectSchema(
  {
    projectKey: "string",
    apiBaseUrl: "string",
    issues: { type: "object", additionalProperties: true },
    qualityGate: { type: "object", additionalProperties: true }
  },
  {
    description: "Collected read-only SonarQube Cloud issue and measure results."
  }
);

export function createSonarQubeTools(client: SonarQubeClient = new SonarQubeClient()): ToolDefinition[] {
  const issuesSearchTool = tool({
    name: "sonarqube_issues_search",
    description: "Fetch real open issues from SonarQube Cloud Web API V1 (GET /api/issues/search, read-only).",
    inputSchema: issuesSearchInputSchema,
    annotations: {
      title: "SonarQube Issues Search (Read-Only)",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Strictly read-only GET request to SonarQube Cloud Web API V1."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "nightwatch-stage2-sonarqube"
      }
    },
    async execute(input) {
      const args = input as JsonObject;
      const projectKey = String(args.projectKey ?? client.projectKey);
      const branch = typeof args.branch === "string" && args.branch.trim() ? args.branch.trim() : undefined;
      const pullRequest = typeof args.pullRequest === "string" && args.pullRequest.trim() ? args.pullRequest.trim() : undefined;
      const result = await client.searchOpenIssues({
        projectKey,
        ...(branch !== undefined ? { branch } : {}),
        ...(pullRequest !== undefined ? { pullRequest } : {})
      });
      return toJsonObject(result);
    }
  });

  const qualityGateTool = tool({
    name: "sonarqube_quality_gate_measures",
    description: "Fetch alert_status and quality_gate_details from SonarQube Cloud (GET /api/measures/component, read-only).",
    inputSchema: measuresInputSchema,
    annotations: {
      title: "SonarQube Quality Gate Measures (Read-Only)",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Strictly read-only GET request avoiding deprecated qualitygates/project_status."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "nightwatch-stage2-sonarqube"
      }
    },
    async execute(input) {
      const args = input as JsonObject;
      const projectKey = String(args.projectKey ?? client.projectKey);
      const branch = typeof args.branch === "string" && args.branch.trim() ? args.branch.trim() : undefined;
      const pullRequest = typeof args.pullRequest === "string" && args.pullRequest.trim() ? args.pullRequest.trim() : undefined;
      const result = await client.fetchQualityGateMeasures({
        projectKey,
        ...(branch !== undefined ? { branch } : {}),
        ...(pullRequest !== undefined ? { pullRequest } : {})
      });
      return toJsonObject(result);
    }
  });

  const assembleTool = tool({
    name: "sonarqube_report_assemble",
    description: "Assemble the redacted read-only SonarQube Cloud report with automatic fixes disabled.",
    inputSchema: assembleInputSchema,
    annotations: {
      title: "Assemble SonarQube Report",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Pure deterministic report assembly."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "nightwatch-stage2-sonarqube"
      }
    },
    execute(input) {
      const raw = input as {
        projectKey: string;
        apiBaseUrl: string;
        issues: JsonValue;
        qualityGate: JsonValue;
      };
      const report = assembleSonarQubeReport(
        String(raw.projectKey),
        String(raw.apiBaseUrl),
        raw.issues as unknown as SonarQubeIssuesResult,
        raw.qualityGate as unknown as SonarQubeQualityGateResult
      );
      return toJsonObject(report);
    }
  });

  return [
    issuesSearchTool as unknown as ToolDefinition,
    qualityGateTool as unknown as ToolDefinition,
    assembleTool as unknown as ToolDefinition
  ];
}
