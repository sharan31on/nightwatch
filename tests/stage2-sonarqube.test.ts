import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  FileWorkflowRunStore,
  workflowRunBreakpointPause,
  workflowRunEvidence
} from "@future-agi/omega-core";
import {
  loadSonarQubeConfigFromEnv,
  normalizeSonarQubeApiBaseUrl,
  SonarQubeClient,
  SonarQubeError
} from "../omega/sonarqube-client.js";
import { createSonarQubeTools } from "../omega/sonarqube-tools.js";
import {
  resumeSonarQubeAudit,
  runSonarQubeAudit
} from "../omega/sonarqube-workflow.js";
import { NightWatchRunStore } from "../omega/store.js";

const FAKE_TOKEN = "mock-sonar-test-token-do-not-use-998877";
const PROJECT_KEY = "sharan31on_nightwatch-sample-app";

function withTempDir(prefix: string, fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  return fn(dir).finally(() => {
    rmSync(dir, { recursive: true, force: true });
  });
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      ...headers
    }
  });
}

describe("Stage 2 SonarQube Cloud config & token safety", () => {
  it("loads SONARQUBE_* env vars with safe defaults and normalizes base URL", () => {
    const cfg = loadSonarQubeConfigFromEnv({});
    assert.equal(cfg.token, undefined);
    assert.equal(cfg.projectKey, PROJECT_KEY);
    assert.equal(cfg.apiBaseUrl, "https://sonarcloud.io/api");
    assert.equal(cfg.timeoutMs, 15_000);
    assert.equal(cfg.maxRetries, 2);
    assert.equal(cfg.pageSize, 100);

    assert.equal(normalizeSonarQubeApiBaseUrl("https://sonarcloud.io/"), "https://sonarcloud.io/api");
    assert.equal(normalizeSonarQubeApiBaseUrl("https://sonarcloud.io/api/"), "https://sonarcloud.io/api");
  });

  it("rejects non-HTTPS URLs, embedded credentials, and deprecated qualitygates/project_status", () => {
    assert.throws(() => normalizeSonarQubeApiBaseUrl("http://sonarcloud.io/api"), SonarQubeError);
    assert.throws(() => normalizeSonarQubeApiBaseUrl("https://user:pass@sonarcloud.io/api"), SonarQubeError);
    assert.throws(
      () => normalizeSonarQubeApiBaseUrl("https://sonarcloud.io/api/qualitygates/project_status"),
      SonarQubeError
    );
  });

  it("returns honest not_connected state without making network calls when SONARQUBE_TOKEN is missing", async () => {
    let called = false;
    const client = new SonarQubeClient({
      token: "",
      projectKey: PROJECT_KEY,
      fetchImpl: async () => {
        called = true;
        throw new Error("should not call fetch");
      }
    });

    const issues = await client.searchOpenIssues();
    const qg = await client.fetchQualityGateMeasures();

    assert.equal(called, false);
    assert.equal(issues.status, "not_connected");
    assert.equal(issues.errorCode, "missing_token");
    assert.equal(issues.findings.length, 0);
    assert.equal(qg.status, "not_connected");
    assert.equal(qg.errorCode, "missing_token");
    assert.equal(qg.alertStatus, null);
    assert.equal(qg.qualityGateDetails, null);
  });

  it("never serializes token on client instance or error output", async () => {
    const client = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      maxRetries: 0,
      fetchImpl: async () =>
        jsonResponse({ errors: [{ msg: `Rejected credential ${FAKE_TOKEN}` }] }, 401)
    });

    assert.ok(!JSON.stringify(client).includes(FAKE_TOKEN));

    const res = await client.searchOpenIssues();
    assert.equal(res.status, "failed");
    assert.equal(res.errorCode, "unauthorized");
    assert.ok(!JSON.stringify(res).includes(FAKE_TOKEN));
  });
});

describe("Stage 2 SonarQube Cloud client (mocked fetch)", () => {
  it("paginates GET /api/issues/search with verified params and Bearer auth", async () => {
    const recorded: Array<{ url: string; method: string; auth: string | null; redirect: RequestRedirect | undefined }> = [];

    const client = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      pageSize: 2,
      maxPages: 5,
      fetchImpl: async (input, init) => {
        const urlStr = String(input);
        const headers = new Headers(init?.headers);
        recorded.push({
          url: urlStr,
          method: init?.method ?? "GET",
          auth: headers.get("authorization"),
          redirect: init?.redirect
        });
        const parsed = new URL(urlStr);
        const p = Number(parsed.searchParams.get("p"));
        if (p === 1) {
          return jsonResponse({
            paging: { pageIndex: 1, pageSize: 2, total: 3 },
            issues: [
              {
                key: "iss-1",
                rule: "javascript:S4790",
                component: `${PROJECT_KEY}:src/user-service.js`,
                project: PROJECT_KEY,
                message: "Weak hash algorithm.",
                line: 26,
                severity: "CRITICAL",
                type: "VULNERABILITY",
                issueStatus: "OPEN",
                impacts: [{ softwareQuality: "SECURITY", severity: "HIGH" }]
              },
              {
                key: "iss-2",
                rule: "javascript:S2245",
                component: `${PROJECT_KEY}:src/user-service.js`,
                project: PROJECT_KEY,
                message: "Weak PRNG.",
                line: 34,
                severity: "MAJOR",
                type: "SECURITY_HOTSPOT",
                issueStatus: "CONFIRMED",
                impacts: [{ softwareQuality: "SECURITY", severity: "MEDIUM" }]
              }
            ],
            components: [
              { key: `${PROJECT_KEY}:src/user-service.js`, path: "src/user-service.js" }
            ]
          });
        }
        return jsonResponse({
          paging: { pageIndex: 2, pageSize: 2, total: 3 },
          issues: [
            {
              key: "iss-3",
              rule: "javascript:S1481",
              component: `${PROJECT_KEY}:src/validation.js`,
              project: PROJECT_KEY,
              message: "Unused variable.",
              line: 42,
              severity: "MINOR",
              type: "CODE_SMELL",
              issueStatus: "OPEN"
            }
          ]
        });
      }
    });

    const result = await client.searchOpenIssues();
    assert.equal(result.status, "succeeded");
    assert.equal(result.totalReported, 3);
    assert.equal(result.fetchedCount, 3);
    assert.equal(result.pagesFetched, 2);
    assert.equal(result.truncated, false);
    assert.equal(result.findings[0].filePath, "src/user-service.js");
    assert.equal(result.findings[2].filePath, "src/validation.js");

    assert.equal(recorded.length, 2);
    for (const call of recorded) {
      assert.equal(call.method, "GET");
      assert.equal(call.auth, `Bearer ${FAKE_TOKEN}`);
      assert.equal(call.redirect, "error");
      const u = new URL(call.url);
      assert.equal(u.pathname, "/api/issues/search");
      assert.equal(u.searchParams.get("componentKeys"), PROJECT_KEY);
      assert.equal(u.searchParams.get("issueStatuses"), "OPEN,CONFIRMED");
      assert.equal(u.searchParams.get("ps"), "2");
      assert.ok(!u.pathname.includes("qualitygates/project_status"));
    }
    assert.ok(!JSON.stringify(result).includes(FAKE_TOKEN));
  });

  it("reports truncation honestly when maxPages caps pagination", async () => {
    const client = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      pageSize: 1,
      maxPages: 2,
      fetchImpl: async () =>
        jsonResponse({
          paging: { pageIndex: 1, pageSize: 1, total: 5 },
          issues: [
            {
              key: "iss-page",
              rule: "javascript:S1440",
              component: `${PROJECT_KEY}:src/user-service.js`,
              project: PROJECT_KEY,
              message: "Use ===.",
              issueStatus: "OPEN"
            }
          ]
        })
    });

    const result = await client.searchOpenIssues();
    assert.equal(result.status, "succeeded");
    assert.equal(result.pagesFetched, 2);
    assert.equal(result.fetchedCount, 2);
    assert.equal(result.totalReported, 5);
    assert.equal(result.truncated, true);
    assert.ok(result.truncationReason?.includes("maxPages=2"));
  });

  it("parses alert_status and quality_gate_details from GET /api/measures/component", async () => {
    let seenUrl = "";
    const client = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      fetchImpl: async (input) => {
        seenUrl = String(input);
        return jsonResponse({
          component: {
            key: PROJECT_KEY,
            name: "nightwatch-sample-app",
            qualifier: "TRK",
            measures: [
              { metric: "alert_status", value: "ERROR" },
              {
                metric: "quality_gate_details",
                value: JSON.stringify({
                  level: "ERROR",
                  ignoredConditions: false,
                  conditions: [
                    {
                      metric: "new_security_rating",
                      op: "GT",
                      period: 1,
                      error: "1",
                      actual: "3",
                      level: "ERROR"
                    },
                    {
                      metric: "new_duplicated_lines_density",
                      op: "GT",
                      period: 1,
                      error: "3",
                      actual: "0.0",
                      level: "OK"
                    }
                  ]
                })
              }
            ]
          }
        });
      }
    });

    const qg = await client.fetchQualityGateMeasures();
    assert.equal(qg.status, "succeeded");
    assert.equal(qg.alertStatus, "ERROR");
    assert.equal(qg.qualityGateDetails?.conditions.length, 2);
    assert.equal(qg.qualityGateDetails?.conditions[0].metric, "new_security_rating");

    const parsed = new URL(seenUrl);
    assert.equal(parsed.pathname, "/api/measures/component");
    assert.equal(parsed.searchParams.get("component"), PROJECT_KEY);
    assert.equal(parsed.searchParams.get("metricKeys"), "alert_status,quality_gate_details");
    assert.ok(!seenUrl.includes("qualitygates/project_status"));
  });

  it("handles malformed quality_gate_details JSON cleanly", async () => {
    const client = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      fetchImpl: async () =>
        jsonResponse({
          component: {
            key: PROJECT_KEY,
            name: "nightwatch-sample-app",
            qualifier: "TRK",
            measures: [
              { metric: "alert_status", value: "OK" },
              { metric: "quality_gate_details", value: "{not-json" }
            ]
          }
        })
    });

    const qg = await client.fetchQualityGateMeasures();
    assert.equal(qg.status, "failed");
    assert.equal(qg.errorCode, "invalid_quality_gate_json");
    assert.equal(qg.alertStatus, "OK");
    assert.equal(qg.qualityGateDetails, null);
  });

  it("retries 429 rate limits honoring Retry-After and maps exhausted retries", async () => {
    const delays: number[] = [];
    let calls = 0;

    const recoveringClient = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      maxRetries: 2,
      sleepImpl: async (ms) => {
        delays.push(ms);
      },
      fetchImpl: async () => {
        calls += 1;
        if (calls === 1) {
          return jsonResponse({ errors: [{ msg: "Too many requests" }] }, 429, { "retry-after": "1" });
        }
        return jsonResponse({ paging: { pageIndex: 1, pageSize: 100, total: 0 }, issues: [] });
      }
    });

    const okRes = await recoveringClient.searchOpenIssues();
    assert.equal(okRes.status, "succeeded");
    assert.equal(calls, 2);
    assert.deepEqual(delays, [1000]);
    assert.equal(okRes.receipts[0].rateLimited, true);
    assert.equal(okRes.receipts[0].attempts, 2);

    let exhaustedCalls = 0;
    const failingClient = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      maxRetries: 1,
      sleepImpl: async () => {},
      fetchImpl: async () => {
        exhaustedCalls += 1;
        return jsonResponse({ errors: [{ msg: "Rate limit exceeded" }] }, 429, { "retry-after": "0" });
      }
    });

    const failRes = await failingClient.searchOpenIssues();
    assert.equal(failRes.status, "failed");
    assert.equal(failRes.errorCode, "rate_limited");
    assert.equal(exhaustedCalls, 2);
  });

  it("handles request timeouts via AbortController and blocks redirects", async () => {
    const timeoutClient = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      timeoutMs: 25,
      maxRetries: 0,
      fetchImpl: async (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const abortErr = new Error("The operation was aborted.");
            abortErr.name = "AbortError";
            reject(abortErr);
          });
        })
    });

    const timeoutRes = await timeoutClient.fetchQualityGateMeasures();
    assert.equal(timeoutRes.status, "failed");
    assert.equal(timeoutRes.errorCode, "timeout");
    assert.equal(timeoutRes.receipt?.timedOut, true);

    const redirectClient = new SonarQubeClient({
      token: FAKE_TOKEN,
      projectKey: PROJECT_KEY,
      maxRetries: 0,
      fetchImpl: async () => new Response("", { status: 302, headers: { location: "https://evil.example" } })
    });

    const redirectRes = await redirectClient.fetchQualityGateMeasures();
    assert.equal(redirectRes.status, "failed");
    assert.equal(redirectRes.errorCode, "redirect_blocked");
  });
});

describe("Stage 2 SonarQube Cloud Omega workflow & checkpointing", () => {
  it("registers only read-only tools", () => {
    const tools = createSonarQubeTools(new SonarQubeClient({ token: "" }));
    assert.equal(tools.length, 3);
    for (const t of tools) {
      assert.equal(t.annotations?.readOnly, true);
      assert.equal(t.annotations?.destructive, false);
    }
  });

  it("runs the full Omega workflow, persists checkpoints, redacts token, and supports pause/resume", async () => {
    await withTempDir("nw-sonar-wf-", async (baseDir) => {
      const storePath = path.join(baseDir, "state", "workflow-runs.json");
      const runsDir = path.join(baseDir, "runs");
      const requestedPaths: string[] = [];

      const mockClient = new SonarQubeClient({
        token: FAKE_TOKEN,
        projectKey: PROJECT_KEY,
        fetchImpl: async (input, init) => {
          assert.equal(init?.method ?? "GET", "GET");
          const parsed = new URL(String(input));
          requestedPaths.push(parsed.pathname);
          assert.ok(!parsed.pathname.includes("qualitygates/project_status"));

          if (parsed.pathname === "/api/issues/search") {
            return jsonResponse({
              paging: { pageIndex: 1, pageSize: 100, total: 1 },
              issues: [
                {
                  key: "iss-wf-1",
                  rule: "javascript:S4790",
                  component: `${PROJECT_KEY}:src/user-service.js`,
                  project: PROJECT_KEY,
                  message: "Use a stronger hash.",
                  line: 26,
                  severity: "CRITICAL",
                  type: "VULNERABILITY",
                  issueStatus: "OPEN",
                  impacts: [{ softwareQuality: "SECURITY", severity: "HIGH" }]
                }
              ]
            });
          }

          return jsonResponse({
            component: {
              key: PROJECT_KEY,
              name: "nightwatch-sample-app",
              qualifier: "TRK",
              measures: [
                { metric: "alert_status", value: "ERROR" },
                {
                  metric: "quality_gate_details",
                  value: JSON.stringify({
                    level: "ERROR",
                    conditions: [
                      { metric: "new_security_rating", op: "GT", error: "1", actual: "3", level: "ERROR" }
                    ]
                  })
                }
              ]
            }
          });
        }
      });

      // 1. Full workflow run + disk persistence + evidence check.
      const full = await runSonarQubeAudit({
        client: mockClient,
        storePath,
        runsDir
      });

      assert.equal(full.record.status, "succeeded");
      assert.ok(full.report);
      assert.equal(full.report.overallStatus, "completed");
      assert.equal(full.report.readOnly, true);
      assert.equal(full.report.issuesModified, false);
      assert.equal(full.report.remediation.enabled, false);
      assert.equal(full.report.summary.openIssueCount, 1);
      assert.equal(full.report.summary.alertStatus, "ERROR");
      assert.equal(full.report.summary.failingConditionCount, 1);
      assert.ok(full.evidenceFilePath);

      const reloaded = await new FileWorkflowRunStore(storePath).get(full.record.id);
      assert.ok(reloaded);
      assert.ok(reloaded.run.checkpoints.length >= 3);
      assert.equal(workflowRunEvidence(reloaded).id, full.record.id);

      const evidenceText = readFileSync(full.evidenceFilePath!, "utf8");
      const storeText = readFileSync(storePath, "utf8");
      assert.ok(!evidenceText.includes(FAKE_TOKEN));
      assert.ok(!storeText.includes(FAKE_TOKEN));

      // 2. Breakpoint pause after issues search + resume without rerunning completed node.
      const finishedFirst: string[] = [];
      const paused = await runSonarQubeAudit({
        client: mockClient,
        storePath,
        runsDir,
        writeEvidenceFile: false,
        breakpoints: { after: ["sonarqube_issues_search"] },
        onEvent(event) {
          if (event.kind === "workflow.step.finished" && event.nodeId) {
            finishedFirst.push(event.nodeId);
          }
        }
      });

      assert.equal(paused.record.status, "waiting");
      assert.ok(workflowRunBreakpointPause(paused.run)?.after.includes("sonarqube_issues_search"));
      assert.ok(finishedFirst.includes("sonarqube_issues_search"));
      assert.ok(!finishedFirst.includes("sonarqube_quality_gate_measures"));

      const storeCheck = new NightWatchRunStore(storePath);
      const { checkpoint } = await storeCheck.getResumableCheckpoint(paused.record.id, "latest");
      assert.ok(checkpoint.completedNodeIds.includes("sonarqube_issues_search"));

      const finishedResume: string[] = [];
      const resumed = await resumeSonarQubeAudit({
        runId: paused.record.id,
        client: mockClient,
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
      assert.ok(!finishedResume.includes("sonarqube_issues_search"));
      assert.ok(finishedResume.includes("sonarqube_quality_gate_measures"));
      assert.ok(finishedResume.includes("sonarqube_report_assemble"));
      assert.ok(requestedPaths.every((p) => !p.includes("qualitygates/project_status")));
    });
  });
});
