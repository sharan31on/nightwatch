import { redactText } from "./security.js";
import {
  DEFAULT_OLLAMA_MODEL,
  DEFAULT_OLLAMA_TIMEOUT_MS,
  DEFAULT_OLLAMA_URL,
  type OllamaCallReceipt,
  type RiskAnalystErrorCode
} from "./risk-types.js";

const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

export class OllamaClientError extends Error {
  readonly code: RiskAnalystErrorCode;
  readonly statusCode: number | null;

  constructor(code: RiskAnalystErrorCode, message: string, statusCode: number | null = null) {
    super(message);
    this.name = "OllamaClientError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface OllamaEnvConfig {
  readonly baseUrl: string;
  readonly model: string;
  readonly timeoutMs: number;
}

export interface OllamaClientOptions {
  readonly baseUrl?: string;
  readonly model?: string;
  readonly timeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

export interface OllamaChatRequest {
  readonly operation: "analyze_finding" | "summarize_project";
  readonly findingKey?: string;
  readonly systemPrompt: string;
  readonly userPrompt: string;
  readonly formatSchema: Readonly<Record<string, unknown>>;
}

export interface OllamaChatResponse {
  readonly content: string;
  readonly receipt: OllamaCallReceipt;
}

/**
 * Strictly restricts Ollama URLs to loopback addresses only so no findings or metadata
 * can ever be sent to a remote or paid API endpoint.
 */
export function normalizeLocalOllamaUrl(rawUrl: string | undefined): string {
  const candidate = (rawUrl ?? "").trim() || DEFAULT_OLLAMA_URL;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new OllamaClientError("invalid_config", `Invalid OLLAMA_URL: ${candidate}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new OllamaClientError("invalid_config", `OLLAMA_URL must use http:// or https:// (got ${parsed.protocol}).`);
  }
  if (parsed.username || parsed.password) {
    throw new OllamaClientError("invalid_config", "OLLAMA_URL must not contain embedded credentials.");
  }
  if (!LOOPBACK_HOSTNAMES.has(parsed.hostname.toLowerCase())) {
    throw new OllamaClientError(
      "remote_ollama_forbidden",
      `OLLAMA_URL must point to a local loopback host (127.0.0.1, localhost, ::1); refused "${parsed.hostname}".`
    );
  }

  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

export function loadOllamaConfigFromEnv(env: NodeJS.ProcessEnv = process.env): OllamaEnvConfig {
  const baseUrl = normalizeLocalOllamaUrl(env.OLLAMA_URL);
  const model = env.OLLAMA_MODEL?.trim() || DEFAULT_OLLAMA_MODEL;
  const rawTimeout = env.OLLAMA_TIMEOUT_MS?.trim();
  let timeoutMs = DEFAULT_OLLAMA_TIMEOUT_MS;
  if (rawTimeout) {
    const parsed = Number(rawTimeout);
    if (!Number.isInteger(parsed) || parsed < 1000 || parsed > 300_000) {
      throw new OllamaClientError(
        "invalid_config",
        "OLLAMA_TIMEOUT_MS must be an integer between 1000 and 300000."
      );
    }
    timeoutMs = parsed;
  }

  return { baseUrl, model, timeoutMs };
}

/**
 * Local-only Ollama `/api/chat` client using native Node.js fetch and JSON Schema constrained output.
 */
export class OllamaClient {
  readonly baseUrl: string;
  readonly model: string;
  readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: OllamaClientOptions = {}) {
    const envCfg = loadOllamaConfigFromEnv(
      options.baseUrl !== undefined || options.model !== undefined || options.timeoutMs !== undefined
        ? {
            ...process.env,
            ...(options.baseUrl !== undefined ? { OLLAMA_URL: options.baseUrl } : {}),
            ...(options.model !== undefined ? { OLLAMA_MODEL: options.model } : {}),
            ...(options.timeoutMs !== undefined ? { OLLAMA_TIMEOUT_MS: String(options.timeoutMs) } : {})
          }
        : process.env
    );

    this.baseUrl = envCfg.baseUrl;
    this.model = envCfg.model;
    this.timeoutMs = envCfg.timeoutMs;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  async chatJson(request: OllamaChatRequest): Promise<OllamaChatResponse> {
    const endpoint = `${this.baseUrl}/api/chat`;
    const startedMs = Date.now();
    const startedAt = new Date(startedMs).toISOString();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json"
        },
        redirect: "error",
        signal: controller.signal,
        body: JSON.stringify({
          model: this.model,
          stream: false,
          format: request.formatSchema,
          options: {
            temperature: 0
          },
          messages: [
            { role: "system", content: request.systemPrompt },
            { role: "user", content: request.userPrompt }
          ]
        })
      });

      clearTimeout(timer);

      if (response.status >= 300 && response.status < 400) {
        throw new OllamaClientError("redirect_blocked", "Blocked unexpected redirect from local Ollama endpoint.", response.status);
      }

      const bodyText = await response.text();
      const endedMs = Date.now();
      const endedAt = new Date(endedMs).toISOString();

      if (!response.ok) {
        let errDetail = `Ollama returned HTTP ${response.status}.`;
        try {
          const parsedErr = JSON.parse(bodyText) as { error?: unknown };
          if (typeof parsedErr?.error === "string" && parsedErr.error.trim()) {
            errDetail = redactText(parsedErr.error.trim());
          }
        } catch {
          // Keep generic HTTP error detail.
        }
        const code: RiskAnalystErrorCode = response.status === 404 ? "model_not_found" : "http_error";
        throw new OllamaClientError(code, errDetail, response.status);
      }

      let parsed: {
        message?: { content?: unknown };
        prompt_eval_count?: unknown;
        eval_count?: unknown;
      };
      try {
        parsed = JSON.parse(bodyText) as typeof parsed;
      } catch {
        throw new OllamaClientError("malformed_model_output", "Ollama returned invalid JSON envelope.", response.status);
      }

      const content = parsed?.message?.content;
      if (typeof content !== "string") {
        throw new OllamaClientError(
          "malformed_model_output",
          "Ollama response is missing message.content string.",
          response.status
        );
      }

      const receipt: OllamaCallReceipt = {
        operation: request.operation,
        ...(request.findingKey !== undefined ? { findingKey: request.findingKey } : {}),
        model: this.model,
        endpoint,
        startedAt,
        endedAt,
        durationMs: endedMs - startedMs,
        statusCode: response.status,
        ...(typeof parsed.prompt_eval_count === "number" ? { promptEvalCount: parsed.prompt_eval_count } : {}),
        ...(typeof parsed.eval_count === "number" ? { evalCount: parsed.eval_count } : {}),
        timedOut: false
      };

      return { content, receipt };
    } catch (err) {
      clearTimeout(timer);
      if (err instanceof OllamaClientError) {
        throw err;
      }

      const rawErr = err as { name?: string; message?: string; code?: string; cause?: { code?: string; message?: string } };
      if (controller.signal.aborted || rawErr?.name === "AbortError") {
        throw new OllamaClientError(
          "timeout",
          `Local Ollama request timed out after ${this.timeoutMs}ms.`
        );
      }
      if (/redirect/i.test(rawErr?.message ?? "")) {
        throw new OllamaClientError(
          "redirect_blocked",
          "Blocked unexpected redirect from local Ollama endpoint."
        );
      }
      const causeCode = rawErr?.cause?.code ?? rawErr?.code;
      if (causeCode === "ECONNREFUSED" || /fetch failed/i.test(rawErr?.message ?? "")) {
        throw new OllamaClientError(
          "ollama_unavailable",
          `Local Ollama server is unreachable at ${this.baseUrl}. Ensure ollama serve is running.`
        );
      }
      throw new OllamaClientError(
        "network_error",
        redactText(rawErr?.message ?? "Local Ollama network request failed.")
      );
    }
  }
}
