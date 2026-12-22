import { jsonObjectSchema, tool, type JsonObject } from "@future-agi/omega-core";

const scaffoldToolInput = jsonObjectSchema({}, {
  additionalProperties: true,
  description: "Scaffolded tool input. Replace with a stricter schema before production."
});

export const scaffoldTools = [
  tool({
    name: "terminal_exec",
    description: "Run an approved terminal command in the configured sandbox.",
    inputSchema: scaffoldToolInput,
    annotations: {
      title: "Terminal Exec",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Generated read-only scaffold tool."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "omega init"
      }
    },
    async execute(input, context) {
      await context.learn({
        kind: "tool_success",
        content: "terminal_exec scaffold tool returned placeholder evidence. Replace it with a real implementation before production.",
        confidence: 0.7,
        source: "terminal_exec",
        tags: ["omega-init", "tool-stub", "terminal_exec"]
      });
      return scaffoldToolResult("terminal_exec", input, "stubbed");
    }
  }),
  tool({
    name: "terminal_read",
    description: "Read files inside the configured sandbox.",
    inputSchema: scaffoldToolInput,
    annotations: {
      title: "Terminal Read",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Generated read-only scaffold tool."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "omega init"
      }
    },
    async execute(input, context) {
      await context.learn({
        kind: "tool_success",
        content: "terminal_read scaffold tool returned placeholder evidence. Replace it with a real implementation before production.",
        confidence: 0.7,
        source: "terminal_read",
        tags: ["omega-init", "tool-stub", "terminal_read"]
      });
      return scaffoldToolResult("terminal_read", input, "stubbed");
    }
  }),
  tool({
    name: "terminal_write",
    description: "Write files inside the configured sandbox.",
    inputSchema: scaffoldToolInput,
    annotations: {
      title: "Terminal Write",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Generated read-only scaffold tool."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "omega init"
      }
    },
    async execute(input, context) {
      await context.learn({
        kind: "tool_success",
        content: "terminal_write scaffold tool returned placeholder evidence. Replace it with a real implementation before production.",
        confidence: 0.7,
        source: "terminal_write",
        tags: ["omega-init", "tool-stub", "terminal_write"]
      });
      return scaffoldToolResult("terminal_write", input, "stubbed");
    }
  }),
  tool({
    name: "terminal_list",
    description: "List files or workspace entries inside the configured sandbox.",
    inputSchema: scaffoldToolInput,
    annotations: {
      title: "Terminal List",
      readOnly: true,
      destructive: false,
      idempotent: true,
      risk: "low",
      approval: {
        mode: "never",
        reason: "Generated read-only scaffold tool."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "omega init"
      }
    },
    async execute(input, context) {
      await context.learn({
        kind: "tool_success",
        content: "terminal_list scaffold tool returned placeholder evidence. Replace it with a real implementation before production.",
        confidence: 0.7,
        source: "terminal_list",
        tags: ["omega-init", "tool-stub", "terminal_list"]
      });
      return scaffoldToolResult("terminal_list", input, "stubbed");
    }
  }),
  tool({
    name: "approval_request",
    description: "Create a reviewable approval request before external action.",
    inputSchema: scaffoldToolInput,
    annotations: {
      title: "Approval Request",
      readOnly: false,
      destructive: false,
      idempotent: true,
      risk: "high",
      approval: {
        mode: "always",
        reason: "Generated approval or handoff tool stub must be reviewed before external action."
      },
      evidence: {
        required: true,
        kinds: ["argument_keys", "content_preview"],
        maxPreviewChars: 1200
      },
      provenance: {
        kind: "local",
        source: "omega init"
      }
    },
    async execute(input, context) {
      await context.learn({
        kind: "tool_success",
        content: "approval_request scaffold tool returned placeholder evidence. Replace it with a real implementation before production.",
        confidence: 0.7,
        source: "approval_request",
        tags: ["omega-init", "tool-stub", "approval_request"]
      });
      return scaffoldToolResult("approval_request", input, "approval_required");
    }
  })
];

function scaffoldToolResult(name: string, input: JsonObject, status: string): JsonObject {
  return {
    tool: name,
    status,
    input,
    evidence: {
      source: "omega-init-scaffold",
      checkedAt: new Date().toISOString(),
      replaceBeforeProduction: true
    },
    next: "Replace this generated stub with a real connector or local tool implementation, then run eval and framework checks."
  };
}
