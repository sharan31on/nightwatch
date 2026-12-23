import {
  AgentWorkflowRunner,
  OllamaChatProvider,
  OmegaRuntime,
  ProviderRegistry,
  SkillRegistry,
  ToolRegistry,
  parseAgentWorkflow,
  type AgentSpec
} from "@future-agi/omega-core";

import agentJson from "./omega.agent.json" with { type: "json" };
import workflowJson from "./omega.workflow.json" with { type: "json" };
import { scaffoldTools } from "./tools.js";
import { scaffoldSkills } from "./skills.js";

const agent = agentJson as AgentSpec;
const workflow = parseAgentWorkflow(workflowJson);

const providers = new ProviderRegistry().register(
  new OllamaChatProvider({ model: "llama3.2:3b" })
);

const tools = new ToolRegistry();
for (const item of scaffoldTools) tools.register(item);

const skills = new SkillRegistry();
for (const item of scaffoldSkills) skills.register(item);

const runtime = new OmegaRuntime({ providers, tools, skills });

const runner = new AgentWorkflowRunner({
  runtime,
  agents: [agent]
});

const result = await runner.run(workflow, {
  input: "Inspect sample-app. List its files, read its README, and report any code-quality or security risks. Do not modify files.",
  sessionId: `nightwatch-${Date.now()}`,
  userId: "nightwatch-runner",
  workspaceId: "nightwatch-workspace"
});

console.log("NIGHTWATCH WORKFLOW RESULT");
console.log(JSON.stringify(result, null, 2));
