import React from "react";
import Link from "@docusaurus/Link";
import Layout from "@theme/Layout";
import CodeBlock from "@theme/CodeBlock";
import useBaseUrl from "@docusaurus/useBaseUrl";
import styles from "./index.module.css";

const INSTALL =
  'curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$HOME/.local/bin" sh';

const AGENTS = [
  { title: "Claude Code", to: "/docs/claude-code-security-scanner/", cmd: "trishul init claude", text: "Hooks scan every Write and Edit. Claude gets new issues as feedback and fixes them in the same turn." },
  { title: "OpenAI Codex", to: "/docs/codex-security-scanner/", cmd: "trishul init codex", text: "Every apply_patch is scanned, and only what the patch introduced is reported back to Codex." },
  { title: "OpenCode", to: "/docs/opencode-security-scanner/", cmd: "trishul init opencode", text: "A plugin appends new vulnerabilities to the tool result the model reads." },
  { title: "GitHub pull requests", to: "/docs/github-pull-request-security-scan/", cmd: "trishul init github --pr", text: "One comment per PR with only the issues it adds. Works on PRs from forks." },
];

const FINDS = [
  { title: "Mistakes AI tools repeat", to: "/docs/ai-generated-code-security/", text: "Secrets in the browser, open Supabase tables, missing auth checks, unverified webhooks, unsafe LLM calls: the Vibe Top 10." },
  { title: "AI agent & MCP attacks", to: "/docs/mcp-security-scanner/", text: "Poisoned CLAUDE.md and .cursorrules, prompt injection, risky MCP servers and install hooks, joined into attack chains." },
  { title: "SAST, SCA, secrets, IaC", to: "/docs/open-source-vulnerability-scanner/", text: "Injection, vulnerable dependencies that are actually exploitable, hardcoded keys, Terraform and Docker misconfigurations." },
];

const SAMPLE = `Trishul: this edit introduced 1 security issue at or above "high".

  [CRITICAL] EXPLOIT-NODE-CMDI-001  app.js:5
    why: OS command injection — request input reaches child_process

The edit was saved. Fix it now with a follow-up edit, or, if it is a false positive,
add a reviewed inline suppression (e.g. trishul-ignore[RULE-ID]: reason).`;

export default function Home() {
  return (
    <Layout
      title="Open-source security scanner for AI-generated code"
      description="Trishul scans every file Claude Code, Codex and OpenCode write and feeds new vulnerabilities back so the agent fixes them. It also reviews GitHub pull requests, including forks. Free, open source, runs locally."
    >
      <header className={styles.hero}>
        <h1>The security scanner for code your AI agent writes</h1>
        <p className={styles.lead}>
          Trishul checks every file Claude Code, Codex and OpenCode touch. When an edit adds a vulnerability, the agent hears about it instantly and fixes it in the same turn. Free, open source, and nothing leaves your machine.
        </p>
        <div className={styles.buttons}>
          <Link className="button button--primary button--lg" to="/docs/">Get started in 2 minutes</Link>
          <Link className="button button--secondary button--lg" href="https://github.com/Armur-Ai/Trishul">Star on GitHub</Link>
        </div>
        <div className={styles.install}>
          <CodeBlock language="bash">{INSTALL}</CodeBlock>
        </div>
        <div className={styles.pills}>
          <span className={styles.pill}>⚡ Real-time guard</span>
          <span className={styles.pill}>🧰 MCP tools</span>
          <span className={styles.pill}>🔍 PR reviews, forks included</span>
          <span className={styles.pill}>🔒 100% local</span>
          <span className={styles.pill}>MIT licensed</span>
        </div>
        <img className={styles.heroImg} src={useBaseUrl("/img/trishul-social.jpg")} alt="Trishul: a local-first, open-source security scanner for AI-generated code" />
      </header>

      <main>
        <section className={styles.section}>
          <h2>Plug it into the tools you already use</h2>
          <div className={styles.grid}>
            {AGENTS.map((a) => (
              <Link key={a.title} className={styles.card} to={a.to}>
                <h3>{a.title}</h3>
                <p>{a.text}</p>
                <p><code>{a.cmd}</code></p>
              </Link>
            ))}
          </div>
        </section>

        <section className={styles.section}>
          <h2>What your agent sees the moment it writes a vulnerability</h2>
          <div className={styles.demo}>
            <CodeBlock language="text">{SAMPLE}</CodeBlock>
          </div>
        </section>

        <section className={styles.section}>
          <h2>What Trishul finds</h2>
          <div className={styles.grid}>
            {FINDS.map((f) => (
              <Link key={f.title} className={styles.card} to={f.to}>
                <h3>{f.title}</h3>
                <p>{f.text}</p>
              </Link>
            ))}
          </div>
        </section>

        <section className={styles.section} style={{ textAlign: "center" }}>
          <h2>Ready?</h2>
          <Link className="button button--primary button--lg" to="/docs/">Install Trishul</Link>
        </section>
      </main>
    </Layout>
  );
}
