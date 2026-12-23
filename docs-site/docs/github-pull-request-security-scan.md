---
title: "Scan GitHub pull requests for vulnerabilities"
sidebar_label: "GitHub pull requests"
description: "A free GitHub Action that scans every pull request for security issues, including PRs from forks, and comments only on the vulnerabilities each PR introduces. SARIF upload to GitHub code scanning included."
keywords: [github action security scan, pull request security review, scan pull requests for vulnerabilities, github code scanning action, sarif github action, open source pr security, fork pull request security]
---

# Scan GitHub pull requests for vulnerabilities

The Trishul GitHub Action reviews every pull request for security issues and posts **one comment listing only what that PR introduces**. Existing issues in your codebase don't show up as noise. It works on pull requests from forks, which matters if you maintain an open-source project.

## Set it up

From inside your repository:

```bash
trishul init github --pr
```

This adds two workflow files and opens a pull request with them. Merge it and you're done.

Or add the workflow by hand as `.github/workflows/trishul.yml`:

```yaml
name: Trishul
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  pull-requests: write    # one PR comment, edited in place
  security-events: write  # SARIF upload to GitHub code scanning
jobs:
  trishul:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Armur-Ai/Trishul@v0.2.0
```

A typical scan takes a few seconds.

## What it checks

- **Code vulnerabilities** common in AI-written code: injection, missing authorization, unverified webhooks, unsafe LLM calls ([full list](/docs/ai-generated-code-security/))
- **Leaked secrets**, including keys shipped to the browser
- **Misconfigured infrastructure**: Terraform, Dockerfiles, GitHub Actions workflows, Supabase and Firebase rules
- **AI agent supply-chain attacks**: poisoned `CLAUDE.md` or `.cursorrules`, risky MCP servers, malicious install hooks ([details](/docs/mcp-security-scanner/))

## Pull requests from forks

GitHub gives workflows triggered by fork PRs a read-only token, so most scanners can't comment on them. Trishul handles this safely:

1. The scan writes its report to the job summary, visible on the PR's **Checks** tab, and saves the comment as a short-lived artifact.
2. A second workflow, `trishul-comment.yml`, runs in your repository's own context and posts the comment. It never checks out or runs the contributor's code.

`trishul init github` installs both workflows.

For a **private** repository, also turn on *Settings → Actions → Run workflows from fork pull requests*.

## Block merges on serious issues

The check never fails by default. To block a merge when a PR adds a high or critical issue:

```yaml
      - uses: Armur-Ai/Trishul@v0.2.0
        with:
          fail-on: high
```

Then mark the Trishul check as required in your branch protection rules.

## Accept existing findings

Run `trishul-ci --write-baseline` once and commit `.trishul-baseline.json`. Findings in the baseline are never reported again.

[GitHub Action reference](/docs/reference/github-actions/) · [GitLab, CircleCI and Jenkins](/docs/ci-security-scanning/)
