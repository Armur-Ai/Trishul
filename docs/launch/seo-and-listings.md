# SEO and listings: getting Trishul found

What's done in the repo, and what needs a human (because it posts under your name or needs your login).

## Done

- **Website:** https://armur-ai.github.io/Trishul/ (Docusaurus in `docs-site/`, deployed by `.github/workflows/website.yml` on every push to `main` that touches `docs-site/` or `docs/`).
  - One page per search intent: Claude Code, Codex, OpenCode, GitHub PRs, GitLab/CircleCI/Jenkins, AI-generated code, MCP/agent security, SAST/SCA/secrets/IaC, FAQ.
  - Every page has its own title, meta description, keywords and canonical URL.
  - `SoftwareApplication` structured data on every page, `FAQPage` structured data on the FAQ.
  - `sitemap.xml`, `robots.txt`, `llms.txt` (for AI search tools), 1280×640 social card.
  - Reference pages are synced from `docs/` at build time, so there's one source of truth.
- **Repository:** description, 20 topics and the website as homepage.
- **README:** website badge and link, FAQ section, keyword-rich intro.
- **Package metadata:** npm keywords/homepage, PyPI homepage, MCP registry `server.json`, Smithery, Homebrew homepage now point to the website (they pointed at trishul.dev, which is an unrelated business).
- **Action:** Marketplace description rewritten for search ("Scan pull requests for vulnerabilities, leaked secrets and AI agent attacks…").

## Needs you (about 30 minutes total)

1. **Social preview image** (2 min): GitHub → Trishul → Settings → General → Social preview → upload `assets/social-preview.png`. This is the card shown when the repo link is shared on X, LinkedIn, Slack and Discord. GitHub has no API for it.
2. **Google Search Console** (5 min): add the property `https://armur-ai.github.io/Trishul/`, verify with the HTML-tag method (add the tag to `headTags` in `docs-site/docusaurus.config.js`), then submit `https://armur-ai.github.io/Trishul/sitemap.xml`. Do the same in Bing Webmaster Tools (it can import from Search Console).
3. **GitHub Marketplace** (5 min): on the next release, tick "Publish this Action to the GitHub Marketplace" and pick the categories *Security* and *Code quality*. The listing ranks in GitHub search for "security scan".
4. **MCP directories:** publish `server.json` to the official MCP Registry (`mcp-publisher publish`, signs in with GitHub), then list on Smithery (`packaging/mcp-registry/smithery.yaml`), Glama, PulseMCP and mcp.so.
5. **Awesome lists:** open one PR each, with a one-line entry. Check each list's contributing rules first; some only accept tools with a minimum number of stars.
   - `punkpeye/awesome-mcp-servers` (Security section): `Trishul - Local security scanner for AI-generated code: SAST, secrets, IaC and AI agent / MCP supply-chain checks, as MCP tools.`
   - `hesreallyhim/awesome-claude-code` (Hooks): `Trishul - Hooks that scan every file Claude Code writes and feed new vulnerabilities back so Claude fixes them in the same turn.`
   - `analysis-tools-dev/static-analysis` (multi-language / security)
   - `devsecops/awesome-devsecops`
6. **Launch posts:** draft copy below. Post when you can answer comments for a few hours.

## Post drafts

**Show HN:** Show HN: Trishul – a security scanner that runs inside Claude Code, Codex and OpenCode

> AI agents write a lot of our code now, and they repeat the same security mistakes: keys in the browser bundle, Supabase tables without RLS, routes with no auth check, shell commands built from user input. Trishul hooks into the agent so every file it writes is scanned, and anything new and serious goes straight back to the model, which fixes it in the same turn. It also reviews PRs (including from forks) and looks for attacks aimed at the agent itself: poisoned CLAUDE.md files, risky MCP servers, install hooks. Open source (MIT), Go, runs locally. https://github.com/Armur-Ai/Trishul

**Reddit** (r/ClaudeAI, r/ChatGPTCoding, r/netsec for the agent-attack angle, r/devops for the CI angle): lead with the 20-second demo GIF (`demo/agent-security.gif`) and the one-line install, and link the matching website page rather than the repo root.

## Keep it going

- Every new feature gets a website page named after what people search for ("X for Y"), not after the feature.
- Release notes: start each with one plain sentence about what users can now do; GitHub release pages rank well.
- Ask users who star or comment for a line in their README (`[![Trishul](…badge…)]`); backlinks from real repos are the strongest signal.
