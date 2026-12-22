import { defineSkill } from "@future-agi/omega-core";

// Generated skill manifests for every skill `omega.agent.json` declares. A SkillManifest is
// declarative, so these are real skills: they contribute prompt guidance and memory seeds. Replace
// the instructions with reviewed policy before release.
export const scaffoldSkills = [
  defineSkill({
    name: "repo-inspection",
    version: "0.0.0-omega-init",
    description: "Generated scaffold skill for repo-inspection. Replace with a reviewed manifest before release.",
    instructions: "Treat \"repo-inspection\" as capability intent generated from the project brief, not as reviewed policy. When the task calls for repo inspection, plan the step explicitly, use only the tools this agent declares, and cite the evidence each returns. Replace this generated manifest with a reviewed one before release.",
    metadata: { source: "omega init", preview: true }
  }),
  defineSkill({
    name: "test-driven-debugging",
    version: "0.0.0-omega-init",
    description: "Generated scaffold skill for test-driven-debugging. Replace with a reviewed manifest before release.",
    instructions: "Treat \"test-driven-debugging\" as capability intent generated from the project brief, not as reviewed policy. When the task calls for test driven debugging, plan the step explicitly, use only the tools this agent declares, and cite the evidence each returns. Replace this generated manifest with a reviewed one before release.",
    metadata: { source: "omega init", preview: true }
  }),
  defineSkill({
    name: "approval-aware-execution",
    version: "0.0.0-omega-init",
    description: "Generated scaffold skill for approval-aware-execution. Replace with a reviewed manifest before release.",
    instructions: "Treat \"approval-aware-execution\" as capability intent generated from the project brief, not as reviewed policy. When the task calls for approval aware execution, plan the step explicitly, use only the tools this agent declares, and cite the evidence each returns. Replace this generated manifest with a reviewed one before release.",
    metadata: { source: "omega init", preview: true }
  })
];
