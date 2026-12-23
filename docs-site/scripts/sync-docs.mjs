#!/usr/bin/env node
// Copy selected docs from the repo's docs/ folder into docs-site/docs/reference/
// so the website and GitHub show the same text. Links to files that are not
// part of the website are rewritten to point at GitHub. Runs before every build.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repo = path.resolve(site, "..");
const out = path.join(site, "docs/reference");
const GH = "https://github.com/Armur-Ai/Trishul/blob/main/";

// source (relative to repo) -> [slug, sidebar title, meta description]
const DOCS = {
  "docs/agents.md": ["agents", "Agent setup in depth", "Configure Trishul's real-time security guard for Claude Code, OpenAI Codex and OpenCode: hooks, MCP server, block vs. warn, project-level setup."],
  "docs/vibe-top-10.md": ["vibe-top-10", "Vibe Top 10", "The ten security mistakes AI coding tools make most often, and the Trishul analyzers that detect each one."],
  "docs/agent-security.md": ["agent-security", "AI agent supply-chain security", "How Trishul detects prompt injection, poisoned agent instructions, risky MCP servers and install hooks in untrusted pull requests."],
  "docs/EXPLOITABILITY.md": ["exploitability", "Exploitability engine", "Trishul's exploitability checks: proving whether a vulnerable dependency or misconfiguration is actually exploitable in your code."],
  "docs/ci/github-actions.md": ["github-actions", "GitHub Action", "Reference for the Trishul GitHub Action: inputs, fork pull requests, SARIF upload, baselines and limitations."],
  "docs/configuration/trishul-yml.md": ["trishul-yml", ".trishul.yml configuration", "All .trishul.yml options for Trishul: severity thresholds, ignores, agent hook settings."],
  "docs/cli-reference/commands.md": ["cli-commands", "CLI commands", "Reference for every trishul CLI command."],
  "docs/authoring-an-analyzer.md": ["authoring-an-analyzer", "Write an analyzer", "How to add your own read-only detector to Trishul."],
};

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });
const slugFor = Object.fromEntries(Object.entries(DOCS).map(([src, [slug]]) => [path.resolve(repo, src), slug]));

let pos = 1;
for (const [src, [slug, title, description]] of Object.entries(DOCS)) {
  const abs = path.resolve(repo, src);
  let body = fs.readFileSync(abs, "utf8");
  // Rewrite relative links: to a synced doc -> its website page; else -> GitHub.
  body = body.replace(/\]\((?!https?:|mailto:|#)([^)\s]+)\)/g, (m, target) => {
    const [file, anchor] = target.split("#");
    const resolved = path.resolve(path.dirname(abs), file);
    const hash = anchor ? "#" + anchor : "";
    if (slugFor[resolved]) return `](/docs/reference/${slugFor[resolved]}/${hash})`;
    const rel = path.relative(repo, resolved).split(path.sep).join("/");
    const isDir = fs.existsSync(resolved) && fs.statSync(resolved).isDirectory();
    return `](${GH.replace("/blob/", isDir ? "/tree/" : "/blob/")}${rel}${hash})`;
  });
  const fm = [
    "---",
    `slug: /reference/${slug}/`,
    `sidebar_label: ${JSON.stringify(title)}`,
    `sidebar_position: ${pos++}`,
    `description: ${JSON.stringify(description)}`,
    `custom_edit_url: ${GH.replace("/blob/", "/edit/")}${src}`,
    "---",
    "",
  ].join("\n");
  fs.writeFileSync(path.join(out, `${slug}.md`), fm + body);
}
console.log(`synced ${Object.keys(DOCS).length} docs into docs/reference/`);
