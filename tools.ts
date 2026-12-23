import { jsonObjectSchema, tool } from "@future-agi/omega-core";

const readInput = jsonObjectSchema(
  { path: "string" },
  { description: "A file path relative to the Omega workspace root." }
);

const listInput = jsonObjectSchema(
  { path: "string" },
  { description: "A directory path relative to the Omega workspace root." }
);

const writeInput = jsonObjectSchema(
  { path: "string", content: "string" },
  { description: "A workspace-relative file path and UTF-8 content." }
);

const execInput = jsonObjectSchema(
  {
    command: "string",
    args: { type: "array", items: "string" }
  },
  {
    required: ["command"],
    description: "A restricted, non-shell inspection or test command."
  }
);

const approvalInput = jsonObjectSchema(
  { reason: "string", scope: "string" },
  {
    required: ["reason"],
    description: "Describe an action that needs human review."
  }
);

function requiredString(input: Record<string, unknown>, key: string): string {
  const value = input[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`Missing or invalid "${key}".`);
  }
  return value;
}

function approvalAnnotations(title: string) {
  return {
    title,
    readOnly: false,
    destructive: false,
    idempotent: false,
    risk: "medium" as const,
    approval: {
      mode: "always" as const,
      reason: "This operation requires human approval."
    },
    evidence: {
      required: true,
      kinds: ["argument_keys", "content_preview"] as
        ("argument_keys" | "content_preview")[],
      maxPreviewChars: 1200
    },
    provenance: {
      kind: "local" as const,
      source: "NightWatch sandbox"
    }
  };
}

function readAnnotations(title: string) {
  return {
    title,
    readOnly: true,
    destructive: false,
    idempotent: true,
    risk: "low" as const,
    approval: {
      mode: "never" as const,
      reason: "This operation only reads the configured workspace."
    },
    evidence: {
      required: true,
      kinds: ["argument_keys", "content_preview"] as
        ("argument_keys" | "content_preview")[],
      maxPreviewChars: 1200
    },
    provenance: {
      kind: "local" as const,
      source: "NightWatch sandbox"
    }
  };
}

export const scaffoldTools = [
  tool({
    name: "terminal_read",
    description: "Read a UTF-8 file inside the confined Omega workspace.",
    inputSchema: readInput,
    annotations: readAnnotations("Read Workspace File"),
    async execute(input, context) {
      const path = requiredString(input, "path");
      const content = await context.sandbox.readFile(path);

      return {
        tool: "terminal_read",
        status: "success",
        path,
        content,
        characters: content.length
      };
    }
  }),

  tool({
    name: "terminal_list",
    description: "List entries in a directory inside the Omega workspace.",
    inputSchema: listInput,
    annotations: readAnnotations("List Workspace Directory"),
    async execute(input, context) {
      const path = requiredString(input, "path");
      const entries = await context.sandbox.listFiles(path);

      return {
        tool: "terminal_list",
        status: "success",
        path,
        entries,
        count: entries.length
      };
    }
  }),

  tool({
    name: "terminal_write",
    description: "Write a UTF-8 file inside the confined Omega workspace. Requires approval.",
    inputSchema: writeInput,
    annotations: approvalAnnotations("Write Workspace File"),
    async execute(input, context) {
      const path = requiredString(input, "path");
      const content = requiredString(input, "content");

      await context.sandbox.writeFile(path, content);

      return {
        tool: "terminal_write",
        status: "success",
        path,
        charactersWritten: content.length,
        location: "confined Omega workspace"
      };
    }
  }),

  tool({
    name: "terminal_exec",
    description:
      "Run a restricted inspection or test command directly in the Omega workspace. No shell expansion or arbitrary scripts. Requires approval.",
    inputSchema: execInput,
    annotations: approvalAnnotations("Run Restricted Workspace Command"),
    async execute(input, context) {
      const command = requiredString(input, "command");
      const rawArgs = input.args ?? [];

      if (!Array.isArray(rawArgs) || !rawArgs.every((arg) => typeof arg === "string")) {
        throw new Error('"args" must be an array of strings.');
      }

      const args = rawArgs as string[];

      const allowedGitCommands = new Set(["status", "diff", "log", "show"]);
      const allowedNpmCommands = new Set([
        "test",
        "run typecheck",
        "run check:scaffold",
        "run audit"
      ]);

      let permitted = false;

      if (command === "git" && args.length > 0) {
        permitted = allowedGitCommands.has(args[0]);
      }

      if (command === "npm") {
        const normalized = args.join(" ");
        permitted = allowedNpmCommands.has(normalized);
      }

      if (!permitted) {
        throw new Error(
          "Command refused. Allowed: git status/diff/log/show and npm test/typecheck/check:scaffold/audit."
        );
      }

      const result = await context.sandbox.run({
        command,
        args,
        timeoutMs: 120000,
        maxOutputBytes: 12000
      });

      return {
        tool: "terminal_exec",
        status: result.exitCode === 0 ? "success" : "failed",
        command,
        args,
        exitCode: result.exitCode,
        stdout: result.stdout,
        stderr: result.stderr,
        timedOut: result.timedOut,
        truncated: result.truncated ?? false
      };
    }
  }),

  tool({
    name: "approval_request",
    description:
      "Describe an action requiring human review. Returns a review record only; it does not trigger an external approval system.",
    inputSchema: approvalInput,
    annotations: readAnnotations("Prepare Human Review Request"),
    async execute(input) {
      const reason = requiredString(input, "reason");
      const scope =
        typeof input.scope === "string" ? input.scope : "Not specified";

      return {
        tool: "approval_request",
        status: "human_review_required",
        reason,
        scope,
        message:
          "No external approval was created. A human must review and authorize this action separately."
      };
    }
  })
];
