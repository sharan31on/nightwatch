import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import path from "node:path";

export interface InitTempGitRepoOptions {
  readonly readmeContent?: string;
  readonly indexContent?: string;
  readonly commitMessage?: string;
  readonly extraFiles?: Readonly<Record<string, string>>;
  readonly originUrl?: string;
  readonly untrackedFiles?: Readonly<Record<string, string>>;
}

export function initTempGitRepo(repoDir: string, options: InitTempGitRepoOptions = {}): void {
  const git = (args: string[]) =>
    execFileSync("git", args, {
      cwd: repoDir,
      stdio: "pipe",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "Test User",
        GIT_AUTHOR_EMAIL: "test@example.com",
        GIT_COMMITTER_NAME: "Test User",
        GIT_COMMITTER_EMAIL: "test@example.com"
      }
    });

  git(["init", "-b", "main"]);
  writeFileSync(path.join(repoDir, "README.md"), options.readmeContent ?? "# Sample Target\n", "utf8");
  writeFileSync(path.join(repoDir, "index.js"), options.indexContent ?? "console.log('ok');\n", "utf8");
  for (const [relPath, content] of Object.entries(options.extraFiles ?? {})) {
    writeFileSync(path.join(repoDir, relPath), content, "utf8");
  }
  git(["add", "."]);
  git(["commit", "-m", options.commitMessage ?? "initial commit"]);
  if (options.originUrl) {
    git(["remote", "add", "origin", options.originUrl]);
  }
  for (const [relPath, content] of Object.entries(options.untrackedFiles ?? {})) {
    writeFileSync(path.join(repoDir, relPath), content, "utf8");
  }
}
