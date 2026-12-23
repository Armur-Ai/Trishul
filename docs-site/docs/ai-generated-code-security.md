---
title: "Find vulnerabilities in AI-generated code"
sidebar_label: "AI-generated code"
description: "The security mistakes AI coding tools make over and over (secrets in the browser, open Supabase tables, missing auth checks, unverified webhooks, unsafe LLM calls) and how Trishul detects each one."
keywords: [ai generated code security, vibe coding security, vibe coded app vulnerabilities, ai code vulnerabilities, supabase rls scanner, llm prompt injection code, cursor security, copilot code security]
---

# Find vulnerabilities in AI-generated code

AI coding tools produce code that runs and demos well, but they repeat the same security mistakes across thousands of apps. Trishul was built around those patterns. It calls them the **Vibe Top 10**:

| | Mistake | What it looks like | Trishul detects |
|---|---|---|---|
| V01 | Secrets shipped to the browser | A service key behind `NEXT_PUBLIC_`, API keys in the client bundle | Client-secret analyzer (values are redacted in reports) |
| V02 | Missing authorization | API routes and server actions with no session check; IDOR | Route-authorization analyzer for Next.js, Express, FastAPI and Flask |
| V03 | Open data layer | Supabase tables without row-level security; Firebase rules of `if true` | Supabase RLS and Firebase rules analyzers |
| V04 | Hallucinated or risky dependencies | Packages that don't exist, unpinned versions, non-registry sources | Dependency-provenance analyzer |
| V05 | Injection | SQL, shell and XSS built by concatenating user input | Exploitability checks across Node, Python, Go, Java, PHP, Ruby and C# |
| V06 | Placeholder security | `JWT_SECRET = "secret"`, default credentials, wildcard CORS, TLS verification off | Placeholder-security analyzer |
| V07 | Unverified webhooks | A Stripe webhook that never checks the signature; prices trusted from the request | Webhook analyzer (Stripe, Svix, Clerk, GitHub, Shopify, PayPal) |
| V08 | Missing abuse controls | No rate limit on login or LLM endpoints; unbounded uploads | Abuse-controls analyzer |
| V09 | Unsafe LLM integration | User input in system prompts; model output passed to `eval` or SQL | Unsafe-LLM analyzer |
| V10 | Poisoned agent context | Hidden instructions in `CLAUDE.md` or `.cursorrules`; unpinned MCP servers | [AI agent supply-chain checks](/docs/mcp-security-scanner/) |

[The full Vibe Top 10 reference](/docs/reference/vibe-top-10/) lists every rule ID and how each one keeps false positives down.

## Beyond "a vulnerable version is present"

Dependency scanners tell you a vulnerable version exists. Trishul's **exploitability engine** checks whether it can actually be used against you here: a vulnerable Laravel plus `APP_DEBUG=true` in `.env`, Spring Actuator exposing every endpoint, Flask running with `debug=True`, `yaml.load()` without a safe loader, JWT signature checks turned off. Each finding states the exact condition that makes it exploitable. [Read how it works](/docs/reference/exploitability/).

## Scan your app now

```bash
curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$HOME/.local/bin" sh
cd your-app
trishul-ci --min-severity low .
```

Better still, catch these as they're written: connect Trishul to [Claude Code](/docs/claude-code-security-scanner/), [Codex](/docs/codex-security-scanner/) or [OpenCode](/docs/opencode-security-scanner/), and add it to your [pull requests](/docs/github-pull-request-security-scan/).
