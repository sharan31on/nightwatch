import type {
  SonarQubeAlertStatus,
  SonarQubeAuditReport,
  SonarQubeFinding,
  SonarQubeQualityGateResult
} from "./sonarqube-types.js";
import type {
  ProjectRiskLevel,
  ProjectRiskSummary,
  QualityGateVerdict,
  RecommendedNextAction,
  RiskAnalystErrorCode,
  RiskFindingAssessment,
  RiskImpactArea,
  RiskPriority
} from "./risk-types.js";

const VALID_PRIORITIES = new Set<RiskPriority>(["critical", "high", "medium", "low"]);
const VALID_ACTIONS = new Set<RecommendedNextAction>([
  "prioritize_for_remediation",
  "manual_security_review",
  "schedule_refactor",
  "monitor",
  "verify_false_positive"
]);
/** Metadata-only Stage 3 excludes `verify_false_positive` unless explicit evidence exists. */
const METADATA_ONLY_ALLOWED_ACTIONS = new Set<RecommendedNextAction>([
  "prioritize_for_remediation",
  "manual_security_review",
  "schedule_refactor",
  "monitor"
]);
const VALID_PROJECT_RISK_LEVELS = new Set<ProjectRiskLevel>(["critical", "high", "medium", "low", "none"]);

const MAX_REASONING_CHARS = 1200;
const MAX_SUMMARY_CHARS = 1600;
const MAX_ACTION_RATIONALE_CHARS = 600;
const MIN_DESCRIPTIVE_CHARS = 12;
const DURATION_ONLY_PATTERN = /^\d+\s*(s|sec|secs|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days)$/i;
const SINGLE_TOKEN_PATTERN = /^[a-z0-9_:-]+$/i;
const QUALITY_SEVERITY_TOKEN_PATTERN = /\b(SECURITY|RELIABILITY|MAINTAINABILITY)\s*:\s*(BLOCKER|CRITICAL|HIGH|MAJOR|MEDIUM|MINOR|LOW|INFO)\b/gi;
const LEGACY_MAJOR_INFLATION_PATTERNS: readonly RegExp[] = [
  /\blegacy\s+severity\b[^.;\n]{0,120}\b(?:more severe|higher(?: impact| severity)?|greater(?: impact| severity)?|potentially critical|critical (?:issue|impact|severity|vulnerability))\b/i,
  /\bmajor\b[^.;\n]{0,60}\b(?:more severe|higher than medium|greater than medium|suggests?\s+(?:a\s+)?more severe|indicat(?:es?|ing)\s+(?:a\s+)?potentially critical)\b/i
];
const UNSUPPORTED_SEVERITY_CLAIM_PATTERNS: readonly RegExp[] = [
  /\b(high|critical|blocker)[\s-]+impact\b/i,
  /\b(?:current\s+)?severity\s+(?:is\s+)?(?:set to|rated|classified as|at)?\s*(high|critical|blocker)\b/i
];
const CRITICAL_IMPACT_CLAIM_PATTERN = /\bcritical[\s-]+impact\b/gi;
const CRITICAL_FINDING_LABEL_PATTERN = /\bcritical\s+(?:vulnerability|issue|nature)\b/gi;
const LEGACY_SEVERITY_QUALIFIER_PATTERN = /\blegacy(?:\s+severity|\s+label|\s+classification)?\b/i;
const EXPLICIT_SECURITY_JUSTIFICATION_PATTERN =
  /\b(redos|denial[\s-]+of[\s-]+service|dos|attacker|attack\s+vector|malicious\s+input|untrusted\s+input|injection|xss|csrf|ssrf|privilege\s+escalation|auth(?:entication|orization)|credential|secret|token|cryptograph|exploit(?:able|ation)?)\b/i;
const NUMBER_WORD_MAP: Readonly<Record<string, number>> = {
  zero: 0,
  no: 0,
  one: 1,
  two: 2,
  three: 3,
  four: 4,
  five: 5,
  six: 6,
  seven: 7,
  eight: 8,
  nine: 9,
  ten: 10,
  eleven: 11,
  twelve: 12
};
const COUNT_TOKEN_SOURCE = "(\\d+|zero|no|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)";
const FINDING_TYPE_COUNT_PATTERN = new RegExp(
  `\\b${COUNT_TOKEN_SOURCE}\\s+(?:open\\s+)?(vulnerabilit(?:y|ys|ies)|code[\\s_-]+smells?|bugs?|security[\\s_-]+hotspots?)\\b`,
  "gi"
);
const VULN_IMPACT_COUNT_AFTER_PATTERN = new RegExp(
  `\\b${COUNT_TOKEN_SOURCE}\\s+(?:of\\s+the\\s+)?vulnerabilit(?:y|ys|ies)\\s+(?:(?:(?:are|is|were|was)\\s+)?(?:(?:rated|classified|marked)\\s+)?(?:as\\s+)?|(?:with|having)\\s+(?:(?:a|an|the)\\s+)?)?(high|medium|low)[\\s-]+impact(?:\\s+severity)?\\b`,
  "gi"
);
const VULN_IMPACT_COUNT_BEFORE_PATTERN = new RegExp(
  `\\b${COUNT_TOKEN_SOURCE}\\s+(high|medium|low)[\\s-]+impact(?:\\s+severity)?\\s+vulnerabilit(?:y|ys|ies)\\b`,
  "gi"
);
const CODE_SMELL_IMPACT_COUNT_AFTER_PATTERN = new RegExp(
  `\\b${COUNT_TOKEN_SOURCE}\\s+(?:of\\s+the\\s+)?code[\\s_-]+smells?\\s+(?:(?:(?:are|is|were|was)\\s+)?(?:(?:rated|classified|marked)\\s+)?(?:as\\s+)?|(?:with|having)\\s+(?:(?:a|an|the)\\s+)?)?(high|medium|low)[\\s-]+impact(?:\\s+severity)?\\b`,
  "gi"
);
const CODE_SMELL_IMPACT_COUNT_BEFORE_PATTERN = new RegExp(
  `\\b${COUNT_TOKEN_SOURCE}\\s+(high|medium|low)[\\s-]+impact(?:\\s+severity)?\\s+code[\\s_-]+smells?\\b`,
  "gi"
);
const TOTAL_FINDING_COUNT_PATTERN = new RegExp(
  `\\b${COUNT_TOKEN_SOURCE}\\s+(?:total\\s+)?(?:open\\s+)?findings?\\s+(?:were|was|are|is)?\\s*(?:identified|reported|found|detected|in\\s+total)\\b`,
  "gi"
);
const COUNT_GUARD_BEFORE_PATTERN =
  /\b(at\s+least|more\s+than|fewer\s+than|less\s+than|up\s+to|top|remaining|other|first|second|third|each|every)\s*$/i;
const CONFIRMED_EXPLOITABILITY_PATTERNS: readonly RegExp[] = [
  /\b(confirmed|proven|definitely|actively)\s+(?:to be\s+)?(?:exploitable|exploited|vulnerable)\b/i,
  /\b(proves?|confirms?)\s+(?:that\s+)?(?:this|the\s+(?:finding|issue|code|vulnerability))\s+is\s+(?:exploitable|vulnerable|used\s+in\s+a\s+sensitive\s+context)\b/i
];
const SENSITIVE_CONTEXT_CLAIM_PATTERN = /\bin\s+a\s+sensitive\s+context\b/gi;
const HEDGING_BEFORE_MATCH_PATTERN =
  /\b(if|whether|when|verify|check|ensure|could|may|might|not|no|never|unknown|unclear|confirm|assess|determine|possible|possibly|potential|potentially|unless|without)\b/i;
const TREND_CLAIM_PATTERNS: readonly RegExp[] = [
  /\b(?:has|have|had)\s+(?:\w+\s+){0,2}(?:increased|decreased|worsened|improved|regressed|degraded|spiked|dropped|risen|fallen|grown)\b/gi,
  /\b(?:increased|decreased|worsened|improved|regressed|spiked)\s+(?:significantly|sharply|dramatically|steadily|rapidly|since|compared|from)\b/gi,
  /\b(?:further\s+increases?|upward\s+trend|downward\s+trend|over\s+time|since\s+(?:the\s+)?(?:last|previous)\s+(?:scan|run|build|analysis|commit)|compared\s+to\s+(?:the\s+)?(?:last|previous|earlier|baseline)|regression\s+(?:from|since))\b/gi
];
const TREND_GUARD_BEFORE_MATCH_PATTERN =
  /\b(whether|if|cannot|can't|unable to|without knowing|no historical)\b/i;

export class RiskSchemaError extends Error {
  readonly code: RiskAnalystErrorCode;

  constructor(code: RiskAnalystErrorCode, message: string) {
    super(message);
    this.name = "RiskSchemaError";
    this.code = code;
  }
}

/**
 * Only advisory assessment fields are requested from the model.
 * `findingKey` and `impactArea` are intentionally excluded and supplied deterministically
 * from authoritative Stage 2 SonarQube metadata in trusted application code.
 */
const ALLOWED_ASSESSMENT_FIELDS = new Set([
  "priority",
  "reasoning",
  "confidence",
  "recommendedNextAction",
  "actionRationale"
]);

/**
 * JSON Schema passed directly to Ollama's native `format` parameter for constrained decoding
 * on per-finding risk assessments. Excludes `findingKey`, `impactArea`, and `verify_false_positive`.
 */
export const FINDING_ASSESSMENT_JSON_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: [
    "priority",
    "reasoning",
    "confidence",
    "recommendedNextAction",
    "actionRationale"
  ],
  properties: {
    priority: { type: "string", enum: ["critical", "high", "medium", "low"] },
    reasoning: { type: "string", minLength: MIN_DESCRIPTIVE_CHARS },
    confidence: { type: "number", minimum: 0, maximum: 1 },
    recommendedNextAction: {
      type: "string",
      enum: [
        "prioritize_for_remediation",
        "manual_security_review",
        "schedule_refactor",
        "monitor"
      ]
    },
    actionRationale: { type: "string", minLength: MIN_DESCRIPTIVE_CHARS }
  }
} as const;

/**
 * JSON Schema passed directly to Ollama's native `format` parameter for constrained decoding
 * on the project-level risk summary.
 */
export const PROJECT_SUMMARY_JSON_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: [
    "overallRiskLevel",
    "qualityGateAssessment",
    "summary",
    "topPriorityFindingKeys",
    "recommendedFocus"
  ],
  properties: {
    overallRiskLevel: { type: "string", enum: ["critical", "high", "medium", "low", "none"] },
    qualityGateAssessment: { type: "string", minLength: MIN_DESCRIPTIVE_CHARS },
    summary: { type: "string", minLength: MIN_DESCRIPTIVE_CHARS },
    topPriorityFindingKeys: {
      type: "array",
      items: { type: "string" }
    },
    recommendedFocus: { type: "string", minLength: MIN_DESCRIPTIVE_CHARS }
  }
} as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertMeaningfulText(
  value: unknown,
  fieldName: string,
  maxChars: number
): string {
  if (typeof value !== "string") {
    throw new RiskSchemaError("schema_validation_failed", `Field "${fieldName}" must be a string.`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new RiskSchemaError("schema_validation_failed", `Field "${fieldName}" must not be empty.`);
  }
  if (DURATION_ONLY_PATTERN.test(trimmed)) {
    throw new RiskSchemaError(
      "schema_validation_failed",
      `Field "${fieldName}" must be a descriptive explanation, not a bare duration ("${trimmed}").`
    );
  }
  if (trimmed.length < MIN_DESCRIPTIVE_CHARS || SINGLE_TOKEN_PATTERN.test(trimmed)) {
    throw new RiskSchemaError(
      "schema_validation_failed",
      `Field "${fieldName}" is too terse or a single token ("${trimmed}").`
    );
  }
  return trimmed.length > maxChars ? `${trimmed.slice(0, maxChars - 3)}...` : trimmed;
}

/**
 * Deterministically maps authoritative SonarQube `alertStatus` into a machine-readable verdict.
 * The AI model never determines whether the Quality Gate passed or failed.
 */
export function deriveQualityGateVerdict(alertStatus: SonarQubeAlertStatus | null | undefined): QualityGateVerdict {
  if (alertStatus === "ERROR") return "FAILED";
  if (alertStatus === "OK") return "PASSED";
  if (alertStatus === "WARN") return "WARNING";
  return "UNKNOWN";
}

/**
 * Deterministically derives `impactArea` strictly from authoritative SonarQube software qualities
 * (falling back to finding `type` only when `impacts` is empty).
 */
export function deriveAuthoritativeImpactArea(finding: SonarQubeFinding): RiskImpactArea {
  const qualities = new Set<string>();
  for (const impact of finding.impacts ?? []) {
    const q = impact.softwareQuality?.trim().toUpperCase();
    if (q === "SECURITY" || q === "RELIABILITY" || q === "MAINTAINABILITY") {
      qualities.add(q);
    }
  }

  if (qualities.size > 1) return "multiple";
  if (qualities.has("SECURITY")) return "security";
  if (qualities.has("RELIABILITY")) return "reliability";
  if (qualities.has("MAINTAINABILITY")) return "maintainability";

  const type = finding.type?.trim().toUpperCase();
  if (type === "VULNERABILITY" || type === "SECURITY_HOTSPOT") return "security";
  if (type === "BUG") return "reliability";
  return "maintainability";
}

function getHighestImpactSeverity(finding: SonarQubeFinding): "HIGH" | "MEDIUM" | "LOW" | null {
  let rank = 0;
  for (const impact of finding.impacts ?? []) {
    const sev = impact.severity?.trim().toUpperCase();
    if (sev === "HIGH" || sev === "BLOCKER") rank = Math.max(rank, 3);
    else if (sev === "MEDIUM") rank = Math.max(rank, 2);
    else if (sev === "LOW" || sev === "INFO") rank = Math.max(rank, 1);
  }
  if (rank === 3) return "HIGH";
  if (rank === 2) return "MEDIUM";
  if (rank === 1) return "LOW";
  return null;
}

export interface AuthoritativeFindingCounts {
  readonly total: number;
  readonly byType: {
    readonly VULNERABILITY: number;
    readonly CODE_SMELL: number;
    readonly BUG: number;
    readonly SECURITY_HOTSPOT: number;
    readonly OTHER: number;
  };
  readonly byHighestImpactSeverity: {
    readonly HIGH: number;
    readonly MEDIUM: number;
    readonly LOW: number;
  };
  readonly vulnerabilitiesByHighestImpactSeverity: {
    readonly HIGH: number;
    readonly MEDIUM: number;
    readonly LOW: number;
  };
  readonly codeSmellsByHighestImpactSeverity: {
    readonly HIGH: number;
    readonly MEDIUM: number;
    readonly LOW: number;
  };
}

/**
 * Deterministically computes authoritative finding counts from original Stage 2 findings
 * so the local AI model never has to count findings itself.
 */
export function computeAuthoritativeFindingCounts(
  findings: readonly SonarQubeFinding[]
): AuthoritativeFindingCounts {
  const byType = {
    VULNERABILITY: 0,
    CODE_SMELL: 0,
    BUG: 0,
    SECURITY_HOTSPOT: 0,
    OTHER: 0
  };
  const byHighestImpactSeverity = {
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0
  };
  const vulnerabilitiesByHighestImpactSeverity = {
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0
  };
  const codeSmellsByHighestImpactSeverity = {
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0
  };

  for (const finding of findings) {
    const type = finding.type?.trim().toUpperCase();
    if (type === "VULNERABILITY") byType.VULNERABILITY += 1;
    else if (type === "CODE_SMELL") byType.CODE_SMELL += 1;
    else if (type === "BUG") byType.BUG += 1;
    else if (type === "SECURITY_HOTSPOT") byType.SECURITY_HOTSPOT += 1;
    else byType.OTHER += 1;

    const highestImpact = getHighestImpactSeverity(finding);
    if (highestImpact) {
      byHighestImpactSeverity[highestImpact] += 1;
      if (type === "VULNERABILITY") {
        vulnerabilitiesByHighestImpactSeverity[highestImpact] += 1;
      } else if (type === "CODE_SMELL") {
        codeSmellsByHighestImpactSeverity[highestImpact] += 1;
      }
    }
  }

  return {
    total: findings.length,
    byType,
    byHighestImpactSeverity,
    vulnerabilitiesByHighestImpactSeverity,
    codeSmellsByHighestImpactSeverity
  };
}

function parseCountToken(raw: string): number | null {
  const lower = raw.toLowerCase();
  if (/^\d+$/.test(lower)) return Number.parseInt(lower, 10);
  return Object.hasOwn(NUMBER_WORD_MAP, lower) ? NUMBER_WORD_MAP[lower] : null;
}

/**
 * Rejects `manual_security_review` on non-security findings (e.g. RELIABILITY/MAINTAINABILITY CODE_SMELL)
 * unless the rationale contains explicit security-risk justification.
 */
function assertRecommendedActionConsistent(
  action: RecommendedNextAction,
  finding: SonarQubeFinding,
  impactArea: RiskImpactArea,
  reasoning: string,
  actionRationale: string
): void {
  if (action !== "manual_security_review") return;

  const type = finding.type?.trim().toUpperCase();
  const hasSecurityImpact = (finding.impacts ?? []).some(
    (impact) => impact.softwareQuality?.trim().toUpperCase() === "SECURITY"
  );
  const isSecurityFinding =
    impactArea === "security" ||
    hasSecurityImpact ||
    type === "VULNERABILITY" ||
    type === "SECURITY_HOTSPOT";

  if (isSecurityFinding) return;

  const combinedRationale = `${reasoning} ${actionRationale}`;
  if (!EXPLICIT_SECURITY_JUSTIFICATION_PATTERN.test(combinedRationale)) {
    throw new RiskSchemaError(
      "reasoning_metadata_contradiction",
      `Recommended action "manual_security_review" is inconsistent with authoritative ${finding.type} / ${impactArea} finding ${finding.rule} without explicit security-risk justification. Use "schedule_refactor", "prioritize_for_remediation", or "monitor".`
    );
  }
}

/**
 * Rejects clear downgrades of high/critical findings and clear inflation of medium/low findings
 * to `critical` without silently rewriting the model's proposed priority.
 */
function assertPriorityCalibrated(finding: SonarQubeFinding, priority: RiskPriority): void {
  const highestImpact = getHighestImpactSeverity(finding);
  const legacySev = finding.legacySeverity?.trim().toUpperCase() ?? null;
  const isHighOrCritical =
    highestImpact === "HIGH" || legacySev === "BLOCKER" || legacySev === "CRITICAL";
  const isMediumOrLower =
    !isHighOrCritical &&
    (highestImpact === "MEDIUM" ||
      highestImpact === "LOW" ||
      legacySev === "MAJOR" ||
      legacySev === "MINOR" ||
      legacySev === "INFO");

  if (isHighOrCritical && (priority === "low" || priority === "medium")) {
    throw new RiskSchemaError(
      "priority_calibration_violation",
      `Advisory priority "${priority}" downgrades authoritative ${legacySev ?? highestImpact} finding ${finding.rule}. Expected "high" or "critical".`
    );
  }

  if (isMediumOrLower && priority === "critical") {
    throw new RiskSchemaError(
      "priority_calibration_violation",
      `Advisory priority "critical" inflates authoritative ${highestImpact ?? legacySev ?? "MEDIUM/LOW"} finding ${finding.rule} without severe authoritative classification.`
    );
  }
}

/**
 * Checks advisory finding prose (`reasoning` and `actionRationale`) against authoritative
 * SonarQube metadata without silently rewriting model text.
 */
function assertProseConsistentWithFinding(
  prose: string,
  fieldName: "reasoning" | "actionRationale",
  finding: SonarQubeFinding,
  advisoryPriority: RiskPriority
): void {
  const allowedImpactPairs = new Set<string>();
  for (const impact of finding.impacts ?? []) {
    const q = impact.softwareQuality?.trim().toUpperCase();
    const s = impact.severity?.trim().toUpperCase();
    if (q && s) {
      allowedImpactPairs.add(`${q}:${s}`);
    }
  }
  const expectedSummary =
    allowedImpactPairs.size > 0 ? [...allowedImpactPairs].sort().join(", ") : "none";

  // 1. Reject any explicit QUALITY:SEVERITY token that contradicts authoritative impacts.
  QUALITY_SEVERITY_TOKEN_PATTERN.lastIndex = 0;
  let tokenMatch: RegExpExecArray | null;
  while ((tokenMatch = QUALITY_SEVERITY_TOKEN_PATTERN.exec(prose)) !== null) {
    const pair = `${tokenMatch[1].toUpperCase()}:${tokenMatch[2].toUpperCase()}`;
    if (!allowedImpactPairs.has(pair)) {
      throw new RiskSchemaError(
        "reasoning_metadata_contradiction",
        `Field "${fieldName}" cites ${pair}, which contradicts authoritative SonarQube impacts (${expectedSummary}) for ${finding.rule}.`
      );
    }
  }

  // 2. Reject claims that legacy MAJOR implies HIGH/CRITICAL or higher severity than MEDIUM.
  const legacySev = finding.legacySeverity?.trim().toUpperCase() ?? null;
  if (legacySev === "MAJOR") {
    for (const pattern of LEGACY_MAJOR_INFLATION_PATTERNS) {
      const match = pattern.exec(prose);
      if (match) {
        throw new RiskSchemaError(
          "reasoning_metadata_contradiction",
          `Field "${fieldName}" misrepresents authoritative legacySeverity "MAJOR" as higher or critical severity ("${match[0]}") for ${finding.rule}; in SonarQube, MAJOR corresponds to MEDIUM impact.`
        );
      }
    }
  }

  // 3. Reject explicit high/critical/blocker severity claims on MEDIUM/LOW-only findings.
  const highestImpact = getHighestImpactSeverity(finding);
  const isHighOrCritical =
    highestImpact === "HIGH" || legacySev === "BLOCKER" || legacySev === "CRITICAL";
  const hasCriticalImpact = (finding.impacts ?? []).some((impact) => {
    const s = impact.severity?.trim().toUpperCase();
    return s === "BLOCKER" || s === "CRITICAL";
  });

  if (!isHighOrCritical && (highestImpact === "MEDIUM" || highestImpact === "LOW")) {
    for (const pattern of UNSUPPORTED_SEVERITY_CLAIM_PATTERNS) {
      const match = pattern.exec(prose);
      if (match) {
        const prefix = prose.slice(Math.max(0, match.index - 24), match.index);
        if (!/\b(not|no|never|without|nor|unlike)\b/i.test(prefix)) {
          throw new RiskSchemaError(
            "reasoning_metadata_contradiction",
            `Field "${fieldName}" claims authoritative ${match[0]} for ${finding.rule}, contradicting authoritative impacts (${expectedSummary}) and legacySeverity (${legacySev ?? "none"}).`
          );
        }
      }
    }
  }

  // 3b. Even when legacySeverity is CRITICAL (e.g. S4790), reject claiming "critical-impact"
  // when authoritative modern impact severity is not CRITICAL/BLOCKER.
  if (!hasCriticalImpact) {
    CRITICAL_IMPACT_CLAIM_PATTERN.lastIndex = 0;
    let impactMatch: RegExpExecArray | null;
    while ((impactMatch = CRITICAL_IMPACT_CLAIM_PATTERN.exec(prose)) !== null) {
      const prefix = prose.slice(Math.max(0, impactMatch.index - 24), impactMatch.index);
      if (!/\b(not|no|never|without|nor|unlike)\b/i.test(prefix)) {
        throw new RiskSchemaError(
          "reasoning_metadata_contradiction",
          `Field "${fieldName}" claims "${impactMatch[0]}" for ${finding.rule}, contradicting authoritative modern impacts (${expectedSummary}); legacySeverity (${legacySev ?? "none"}) is distinct from impact severity.`
        );
      }
    }
  }

  // 3c. When advisory priority is not "critical" and modern impact is not CRITICAL/BLOCKER,
  // reject unqualified labels like "critical vulnerability", "critical issue", or "critical nature"
  // unless explicitly qualified as legacy severity.
  if (!hasCriticalImpact && advisoryPriority !== "critical") {
    CRITICAL_FINDING_LABEL_PATTERN.lastIndex = 0;
    let labelMatch: RegExpExecArray | null;
    while ((labelMatch = CRITICAL_FINDING_LABEL_PATTERN.exec(prose)) !== null) {
      const negationPrefix = prose.slice(Math.max(0, labelMatch.index - 24), labelMatch.index);
      if (/\b(not|no|never|without|nor|unlike)\b/i.test(negationPrefix)) {
        continue;
      }
      const sentenceStart = Math.max(
        prose.lastIndexOf(".", labelMatch.index),
        prose.lastIndexOf(";", labelMatch.index),
        prose.lastIndexOf("\n", labelMatch.index)
      ) + 1;
      const qualifierWindow = prose.slice(Math.max(sentenceStart, labelMatch.index - 60), labelMatch.index);
      if (!LEGACY_SEVERITY_QUALIFIER_PATTERN.test(qualifierWindow)) {
        throw new RiskSchemaError(
          "reasoning_metadata_contradiction",
          `Field "${fieldName}" uses unqualified "${labelMatch[0]}" for ${finding.rule} with advisory priority "${advisoryPriority}" and authoritative impacts (${expectedSummary}). Distinguish legacySeverity (${legacySev ?? "none"}) from modern impact severity.`
        );
      }
    }
  }

  // 4. Reject irrelevant "sensitive context" language on non-security findings (no authoritative
  // SECURITY impact, not VULNERABILITY/SECURITY_HOTSPOT, and rule message does not mention it).
  const hasSecurityImpact = (finding.impacts ?? []).some(
    (impact) => impact.softwareQuality?.trim().toUpperCase() === "SECURITY"
  );
  const findingType = finding.type?.trim().toUpperCase();
  const isSecurityFinding =
    hasSecurityImpact ||
    findingType === "VULNERABILITY" ||
    findingType === "SECURITY_HOTSPOT";
  const ruleMentionsSensitiveContext = /\bsensitive[\s-]+context\b/i.test(finding.message ?? "");

  if (!isSecurityFinding && !ruleMentionsSensitiveContext && /\bsensitive[\s-]+context\b/i.test(prose)) {
    throw new RiskSchemaError(
      "reasoning_metadata_contradiction",
      `Field "${fieldName}" includes irrelevant "sensitive context" language for non-security ${finding.type} finding ${finding.rule} (no authoritative SECURITY impact).`
    );
  }

  // 5. For conditional SonarQube rules (e.g. "Make sure ..."), reject unhedged claims of
  // confirmed exploitability or confirmed sensitive-context usage without source code context.
  const isConditionalRule = /^\s*make sure\b/i.test(finding.message ?? "");
  if (isConditionalRule) {
    for (const pattern of CONFIRMED_EXPLOITABILITY_PATTERNS) {
      const match = pattern.exec(prose);
      if (match) {
        const prefix = prose.slice(Math.max(0, match.index - 24), match.index);
        if (!/\b(not|no|never|cannot|can't|unconfirmed)\b/i.test(prefix)) {
          throw new RiskSchemaError(
            "reasoning_metadata_contradiction",
            `Field "${fieldName}" treats conditional rule ${finding.rule} as confirmed exploitability ("${match[0]}") without source-code context.`
          );
        }
      }
    }

    SENSITIVE_CONTEXT_CLAIM_PATTERN.lastIndex = 0;
    let ctxMatch: RegExpExecArray | null;
    while ((ctxMatch = SENSITIVE_CONTEXT_CLAIM_PATTERN.exec(prose)) !== null) {
      const sentenceStart = Math.max(
        prose.lastIndexOf(".", ctxMatch.index),
        prose.lastIndexOf(";", ctxMatch.index),
        prose.lastIndexOf("\n", ctxMatch.index)
      ) + 1;
      const before = prose.slice(Math.max(sentenceStart, ctxMatch.index - 90), ctxMatch.index);
      if (!HEDGING_BEFORE_MATCH_PATTERN.test(before)) {
        throw new RiskSchemaError(
          "reasoning_metadata_contradiction",
          `Field "${fieldName}" asserts finding ${finding.rule} is used "in a sensitive context" without hedging or source-code context.`
        );
      }
    }
  }
}

export interface ValidateFindingAssessmentOptions {
  readonly hasExplicitFalsePositiveEvidence?: boolean;
}

export interface ValidatedStage2Report {
  readonly sourceStage2RunId?: string;
  readonly report: SonarQubeAuditReport;
  readonly findings: readonly SonarQubeFinding[];
  readonly qualityGate: SonarQubeQualityGateResult;
}

/**
 * Accepts either a wrapped `runs/*.json` evidence envelope (`{ runId, report: { ... } }`)
 * or a raw Stage 2 `SonarQubeAuditReport` object.
 */
export function validateStage2ReportInput(rawInput: unknown): ValidatedStage2Report {
  if (!isPlainObject(rawInput)) {
    throw new RiskSchemaError("invalid_stage2_input", "Stage 2 input must be a JSON object.");
  }

  let candidate: unknown = rawInput;
  let sourceStage2RunId: string | undefined;

  if (rawInput.schemaVersion === "nightwatch.run-evidence/v1" && isPlainObject(rawInput.report)) {
    candidate = rawInput.report;
    if (typeof rawInput.runId === "string" && rawInput.runId.trim().length > 0) {
      sourceStage2RunId = rawInput.runId.trim();
    }
  }

  if (!isPlainObject(candidate)) {
    throw new RiskSchemaError("invalid_stage2_input", "Missing Stage 2 report payload.");
  }

  if (candidate.schemaVersion !== "nightwatch.stage2-sonarqube/v1") {
    throw new RiskSchemaError(
      "invalid_stage2_input",
      `Unsupported schemaVersion "${String(candidate.schemaVersion)}"; expected "nightwatch.stage2-sonarqube/v1".`
    );
  }

  if (typeof candidate.projectKey !== "string" || candidate.projectKey.trim().length === 0) {
    throw new RiskSchemaError("invalid_stage2_input", "Stage 2 report is missing a valid projectKey.");
  }

  if (!isPlainObject(candidate.issues) || !Array.isArray(candidate.issues.findings)) {
    throw new RiskSchemaError("invalid_stage2_input", "Stage 2 report is missing issues.findings array.");
  }

  if (!isPlainObject(candidate.qualityGate)) {
    throw new RiskSchemaError("invalid_stage2_input", "Stage 2 report is missing qualityGate object.");
  }

  const findings: SonarQubeFinding[] = [];
  const seenKeys = new Set<string>();
  for (const item of candidate.issues.findings) {
    if (!isPlainObject(item) || typeof item.key !== "string" || !item.key.trim()) {
      throw new RiskSchemaError("invalid_stage2_input", "Every finding in issues.findings must have a non-empty key.");
    }
    if (typeof item.rule !== "string" || typeof item.message !== "string") {
      throw new RiskSchemaError("invalid_stage2_input", `Finding ${item.key} is missing rule or message.`);
    }
    if (seenKeys.has(item.key)) {
      throw new RiskSchemaError("duplicate_finding_id", `Duplicate finding key in Stage 2 input: ${item.key}`);
    }
    seenKeys.add(item.key);
    findings.push(JSON.parse(JSON.stringify(item)) as SonarQubeFinding);
  }

  const qualityGate = JSON.parse(JSON.stringify(candidate.qualityGate)) as SonarQubeQualityGateResult;
  const report = JSON.parse(JSON.stringify(candidate)) as SonarQubeAuditReport;

  return {
    ...(sourceStage2RunId !== undefined ? { sourceStage2RunId } : {}),
    report,
    findings,
    qualityGate
  };
}

function parseModelJsonObject(rawText: string): Record<string, unknown> {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new RiskSchemaError("malformed_model_output", "Model returned an empty response.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new RiskSchemaError("malformed_model_output", "Model response is not valid JSON.");
  }

  if (!isPlainObject(parsed)) {
    throw new RiskSchemaError("schema_validation_failed", "Model response JSON must be an object.");
  }
  return parsed;
}

/**
 * Strictly validates a single finding's advisory AI output (no `findingKey`, no `impactArea`).
 * Rejects unexpected fields, unsupported `verify_false_positive` recommendations, bare echoes,
 * and priority calibration violations without silently rewriting model output.
 * After validation succeeds, trusted application code attaches authoritative metadata.
 */
export function validateFindingAssessment(
  rawText: string,
  authoritativeFinding: SonarQubeFinding,
  options: ValidateFindingAssessmentOptions = {}
): RiskFindingAssessment {
  const canonicalKey = authoritativeFinding.key.trim();
  if (!canonicalKey) {
    throw new RiskSchemaError("invalid_stage2_input", "Authoritative finding key must be a non-empty string.");
  }

  const obj = parseModelJsonObject(rawText);

  const unexpectedKeys = Object.keys(obj).filter((key) => !ALLOWED_ASSESSMENT_FIELDS.has(key));
  if (unexpectedKeys.length > 0) {
    const code: RiskAnalystErrorCode = unexpectedKeys.includes("impactArea")
      ? "impact_area_mismatch"
      : "schema_validation_failed";
    throw new RiskSchemaError(
      code,
      `Model returned unexpected field(s) not allowed by assessment schema: ${unexpectedKeys.sort().join(", ")}.`
    );
  }

  if (typeof obj.priority !== "string" || !VALID_PRIORITIES.has(obj.priority as RiskPriority)) {
    throw new RiskSchemaError("schema_validation_failed", `Invalid priority value: ${String(obj.priority)}`);
  }

  const priority = obj.priority as RiskPriority;
  assertPriorityCalibrated(authoritativeFinding, priority);

  if (
    typeof obj.confidence !== "number" ||
    !Number.isFinite(obj.confidence) ||
    obj.confidence < 0 ||
    obj.confidence > 1
  ) {
    throw new RiskSchemaError(
      "schema_validation_failed",
      `Field "confidence" must be a finite number between 0 and 1 (got ${String(obj.confidence)}).`
    );
  }

  if (obj.confidence === 1) {
    throw new RiskSchemaError(
      "schema_validation_failed",
      `Field "confidence" must be strictly less than 1 for metadata-only analysis (got 1). Source-code context is unavailable, so 100% certainty is not supported.`
    );
  }

  if (
    typeof obj.recommendedNextAction !== "string" ||
    !VALID_ACTIONS.has(obj.recommendedNextAction as RecommendedNextAction)
  ) {
    throw new RiskSchemaError(
      "schema_validation_failed",
      `Invalid recommendedNextAction value: ${String(obj.recommendedNextAction)}`
    );
  }

  const action = obj.recommendedNextAction as RecommendedNextAction;
  if (action === "verify_false_positive" && !options.hasExplicitFalsePositiveEvidence) {
    throw new RiskSchemaError(
      "unsupported_false_positive_recommendation",
      "Recommended action \"verify_false_positive\" is forbidden without explicit false-positive evidence."
    );
  }
  if (!options.hasExplicitFalsePositiveEvidence && !METADATA_ONLY_ALLOWED_ACTIONS.has(action)) {
    throw new RiskSchemaError(
      "schema_validation_failed",
      `Unsupported action "${action}" for metadata-only Stage 3 analysis.`
    );
  }

  const reasoning = assertMeaningfulText(obj.reasoning, "reasoning", MAX_REASONING_CHARS);
  assertProseConsistentWithFinding(reasoning, "reasoning", authoritativeFinding, priority);

  const actionRationale = assertMeaningfulText(obj.actionRationale, "actionRationale", MAX_ACTION_RATIONALE_CHARS);
  assertProseConsistentWithFinding(actionRationale, "actionRationale", authoritativeFinding, priority);

  const impactArea = deriveAuthoritativeImpactArea(authoritativeFinding);
  assertRecommendedActionConsistent(action, authoritativeFinding, impactArea, reasoning, actionRationale);

  return {
    classification: "advisory_recommendation",
    authoritative: false,
    findingKey: canonicalKey,
    authoritativeLegacySeverity: authoritativeFinding.legacySeverity,
    authoritativeImpacts: authoritativeFinding.impacts,
    impactArea,
    priority,
    reasoning,
    confidence: Number(obj.confidence.toFixed(4)),
    recommendedNextAction: action,
    actionRationale
  };
}

/**
 * Verifies exact 1-to-1 correspondence between original finding keys and assessed keys
 * (no duplicates, no unknown/invented keys, reports missing keys explicitly).
 */
export function auditAssessmentKeyIntegrity(
  originalKeys: readonly string[],
  assessments: readonly RiskFindingAssessment[]
): {
  readonly duplicateKeys: readonly string[];
  readonly unknownKeys: readonly string[];
  readonly missingKeys: readonly string[];
} {
  const expected = new Set(originalKeys);
  const seen = new Set<string>();
  const duplicates: string[] = [];
  const unknown: string[] = [];

  for (const a of assessments) {
    if (!expected.has(a.findingKey)) {
      unknown.push(a.findingKey);
    }
    if (seen.has(a.findingKey)) {
      duplicates.push(a.findingKey);
    } else {
      seen.add(a.findingKey);
    }
  }

  const missing = originalKeys.filter((k) => !seen.has(k));
  return {
    duplicateKeys: duplicates,
    unknownKeys: unknown,
    missingKeys: missing
  };
}

function assertQualityGateProseConsistent(
  prose: string,
  alertStatus: SonarQubeAlertStatus | null | undefined,
  fieldName: "qualityGateAssessment" | "summary" | "recommendedFocus",
  requireFailureAcknowledgement: boolean
): void {
  const lower = prose.toLowerCase();
  if (alertStatus === "ERROR") {
    const contradictsError =
      /\b(succeeded|passed|passing|green|all conditions? (?:met|passed))\b/.test(lower) &&
      !/\b(not|did not|didn't|never|fail(?:ed|ing|s)?)\s+(?:\w+\s+){0,2}(succeeded|passed|passing|met)\b/.test(lower);
    if (contradictsError) {
      throw new RiskSchemaError(
        "quality_gate_status_mismatch",
        `Project ${fieldName} contradicts authoritative alertStatus "ERROR": "${prose}"`
      );
    }
    if (requireFailureAcknowledgement) {
      const acknowledgesFailure = /\b(error|fail|failed|failing|failure|blocked|violat|breach|not pass)\b/.test(lower);
      if (!acknowledgesFailure) {
        throw new RiskSchemaError(
          "quality_gate_status_mismatch",
          `Project ${fieldName} must reflect authoritative alertStatus "ERROR" / verdict "FAILED".`
        );
      }
    }
  } else if (alertStatus === "OK") {
    const contradictsOk =
      /\b(quality gate (?:failed|is in error|errored)|verdict is failed)\b/.test(lower) &&
      !/\b(not|no|did not|didn't|never)\b/.test(lower);
    if (contradictsOk) {
      throw new RiskSchemaError(
        "quality_gate_status_mismatch",
        `Project ${fieldName} contradicts authoritative alertStatus "OK": "${prose}"`
      );
    }
  }
}

/**
 * Rejects unsupported historical trend claims because Stage 2 provides only a single-point snapshot.
 */
function assertNoUnsupportedTrendClaim(
  prose: string,
  fieldName: "qualityGateAssessment" | "summary" | "recommendedFocus"
): void {
  for (const pattern of TREND_CLAIM_PATTERNS) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(prose)) !== null) {
      const before = prose.slice(Math.max(0, match.index - 28), match.index);
      if (!TREND_GUARD_BEFORE_MATCH_PATTERN.test(before)) {
        throw new RiskSchemaError(
          "unsupported_trend_claim",
          `Project ${fieldName} makes an unsupported historical trend claim ("${match[0]}"). Stage 2 provides only a single-point snapshot with no baseline history.`
        );
      }
    }
  }
}

/**
 * Validates any explicit finding-type or impact-subset counts in project summary prose
 * against authoritative SonarQube finding counts without silently rewriting model text.
 */
function assertFindingCountsConsistent(
  prose: string,
  fieldName: "qualityGateAssessment" | "summary" | "recommendedFocus",
  counts: AuthoritativeFindingCounts
): void {
  // Track spans already validated as impact-subset counts so Step 2 does not re-check
  // a phrase like "1 VULNERABILITY" inside "1 VULNERABILITY with a HIGH impact severity"
  // against the total VULNERABILITY count.
  const impactCountSpans: Array<{ start: number; end: number }> = [];

  // 1. Validate explicit vulnerability impact-subset counts (e.g., "two of the vulnerabilities rated as HIGH impact").
  for (const pattern of [VULN_IMPACT_COUNT_AFTER_PATTERN, VULN_IMPACT_COUNT_BEFORE_PATTERN]) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(prose)) !== null) {
      const before = prose.slice(Math.max(0, match.index - 24), match.index);
      if (COUNT_GUARD_BEFORE_PATTERN.test(before)) continue;
      const cited = parseCountToken(match[1]);
      const sev = match[2].toUpperCase() as "HIGH" | "MEDIUM" | "LOW";
      if (cited === null) continue;
      const expected = counts.vulnerabilitiesByHighestImpactSeverity[sev];
      if (cited !== expected) {
        throw new RiskSchemaError(
          "reasoning_metadata_contradiction",
          `Project ${fieldName} states "${match[0]}" (${cited}), contradicting authoritative count of ${expected} ${sev}-impact vulnerability finding(s).`
        );
      }
      impactCountSpans.push({ start: match.index, end: match.index + match[0].length });
    }
  }

  // 1b. Validate explicit CODE_SMELL impact-subset counts (e.g., "1 CODE_SMELL with a HIGH impact severity").
  for (const pattern of [CODE_SMELL_IMPACT_COUNT_AFTER_PATTERN, CODE_SMELL_IMPACT_COUNT_BEFORE_PATTERN]) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(prose)) !== null) {
      const before = prose.slice(Math.max(0, match.index - 24), match.index);
      if (COUNT_GUARD_BEFORE_PATTERN.test(before)) continue;
      const cited = parseCountToken(match[1]);
      const sev = match[2].toUpperCase() as "HIGH" | "MEDIUM" | "LOW";
      if (cited === null) continue;
      const expected = counts.codeSmellsByHighestImpactSeverity[sev];
      if (cited !== expected) {
        throw new RiskSchemaError(
          "reasoning_metadata_contradiction",
          `Project ${fieldName} states "${match[0]}" (${cited}), contradicting authoritative count of ${expected} ${sev}-impact CODE_SMELL finding(s).`
        );
      }
      impactCountSpans.push({ start: match.index, end: match.index + match[0].length });
    }
  }

  // 2. Validate explicit finding-type counts (e.g., "Three vulnerabilities and one code smell").
  FINDING_TYPE_COUNT_PATTERN.lastIndex = 0;
  let typeMatch: RegExpExecArray | null;
  while ((typeMatch = FINDING_TYPE_COUNT_PATTERN.exec(prose)) !== null) {
    const matchStart = typeMatch.index;
    const matchEnd = typeMatch.index + typeMatch[0].length;
    if (impactCountSpans.some((span) => matchStart >= span.start && matchEnd <= span.end)) {
      continue;
    }
    const before = prose.slice(Math.max(0, typeMatch.index - 24), typeMatch.index);
    if (COUNT_GUARD_BEFORE_PATTERN.test(before)) continue;
    const cited = parseCountToken(typeMatch[1]);
    if (cited === null) continue;
    const noun = typeMatch[2].toLowerCase().replace(/\s+/g, " ");
    let expected: number;
    let label: string;
    if (noun.startsWith("vulnerabilit")) {
      expected = counts.byType.VULNERABILITY;
      label = "VULNERABILITY";
    } else if (noun.startsWith("code")) {
      expected = counts.byType.CODE_SMELL;
      label = "CODE_SMELL";
    } else if (noun.startsWith("bug")) {
      expected = counts.byType.BUG;
      label = "BUG";
    } else {
      expected = counts.byType.SECURITY_HOTSPOT;
      label = "SECURITY_HOTSPOT";
    }
    if (cited !== expected) {
      throw new RiskSchemaError(
        "reasoning_metadata_contradiction",
        `Project ${fieldName} states "${typeMatch[0]}" (${cited}), contradicting authoritative ${label} count (${expected}).`
      );
    }
  }

  // 3. Validate explicit total finding counts (e.g., "four findings were identified").
  TOTAL_FINDING_COUNT_PATTERN.lastIndex = 0;
  let totalMatch: RegExpExecArray | null;
  while ((totalMatch = TOTAL_FINDING_COUNT_PATTERN.exec(prose)) !== null) {
    const before = prose.slice(Math.max(0, totalMatch.index - 24), totalMatch.index);
    if (COUNT_GUARD_BEFORE_PATTERN.test(before)) continue;
    const cited = parseCountToken(totalMatch[1]);
    if (cited === null) continue;
    if (cited !== counts.total) {
      throw new RiskSchemaError(
        "reasoning_metadata_contradiction",
        `Project ${fieldName} states "${totalMatch[0]}" (${cited}), contradicting authoritative total finding count (${counts.total}).`
      );
    }
  }
}

/**
 * Strictly validates the advisory project-level summary, forbids invented finding keys,
 * enforces Quality Gate prose consistency, validates authoritative finding counts,
 * and attaches deterministic `qualityGateVerdict`.
 */
export function validateProjectRiskSummary(
  rawText: string,
  validFindingKeys: readonly string[],
  authoritativeAlertStatus: SonarQubeAlertStatus | null = null,
  authoritativeFindings?: readonly SonarQubeFinding[]
): ProjectRiskSummary {
  const obj = parseModelJsonObject(rawText);

  if (
    typeof obj.overallRiskLevel !== "string" ||
    !VALID_PROJECT_RISK_LEVELS.has(obj.overallRiskLevel as ProjectRiskLevel)
  ) {
    throw new RiskSchemaError(
      "schema_validation_failed",
      `Invalid overallRiskLevel value: ${String(obj.overallRiskLevel)}`
    );
  }

  if (!Array.isArray(obj.topPriorityFindingKeys)) {
    throw new RiskSchemaError(
      "schema_validation_failed",
      `Field "topPriorityFindingKeys" must be an array of strings.`
    );
  }

  const allowed = new Set(validFindingKeys);
  const seen = new Set<string>();
  const topPriorityFindingKeys: string[] = [];
  for (const item of obj.topPriorityFindingKeys) {
    if (typeof item !== "string" || !item.trim()) {
      throw new RiskSchemaError(
        "schema_validation_failed",
        `Every entry in "topPriorityFindingKeys" must be a non-empty string.`
      );
    }
    const key = item.trim();
    if (!allowed.has(key)) {
      throw new RiskSchemaError(
        "unknown_finding_id",
        `Project summary cited unknown or invented finding key "${key}".`
      );
    }
    if (seen.has(key)) {
      throw new RiskSchemaError(
        "duplicate_finding_id",
        `Project summary duplicated finding key "${key}".`
      );
    }
    seen.add(key);
    topPriorityFindingKeys.push(key);
  }

  const authoritativeCounts = authoritativeFindings
    ? computeAuthoritativeFindingCounts(authoritativeFindings)
    : null;

  const qualityGateAssessment = assertMeaningfulText(
    obj.qualityGateAssessment,
    "qualityGateAssessment",
    MAX_REASONING_CHARS
  );
  assertQualityGateProseConsistent(qualityGateAssessment, authoritativeAlertStatus, "qualityGateAssessment", true);
  assertNoUnsupportedTrendClaim(qualityGateAssessment, "qualityGateAssessment");
  if (authoritativeCounts) {
    assertFindingCountsConsistent(qualityGateAssessment, "qualityGateAssessment", authoritativeCounts);
  }

  const summary = assertMeaningfulText(obj.summary, "summary", MAX_SUMMARY_CHARS);
  assertQualityGateProseConsistent(summary, authoritativeAlertStatus, "summary", false);
  assertNoUnsupportedTrendClaim(summary, "summary");
  if (authoritativeCounts) {
    assertFindingCountsConsistent(summary, "summary", authoritativeCounts);
  }

  const recommendedFocus = assertMeaningfulText(
    obj.recommendedFocus,
    "recommendedFocus",
    MAX_ACTION_RATIONALE_CHARS
  );
  assertQualityGateProseConsistent(recommendedFocus, authoritativeAlertStatus, "recommendedFocus", false);
  assertNoUnsupportedTrendClaim(recommendedFocus, "recommendedFocus");
  if (authoritativeCounts) {
    assertFindingCountsConsistent(recommendedFocus, "recommendedFocus", authoritativeCounts);
  }

  return {
    classification: "advisory_recommendation",
    authoritative: false,
    qualityGateVerdict: deriveQualityGateVerdict(authoritativeAlertStatus),
    qualityGateAlertStatus: authoritativeAlertStatus,
    overallRiskLevel: obj.overallRiskLevel as ProjectRiskLevel,
    qualityGateAssessment,
    summary,
    topPriorityFindingKeys,
    recommendedFocus
  };
}
