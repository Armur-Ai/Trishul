// @ts-check
// Trishul website: https://armur-ai.github.io/Trishul/
// Built from this folder plus the repo's docs/ (synced by scripts/sync-docs.mjs
// before every build), deployed to GitHub Pages by .github/workflows/website.yml.

import { themes as prismThemes } from "prism-react-renderer";

const SITE_URL = "https://armur-ai.github.io";
const BASE_URL = "/Trishul/";
const REPO = "https://github.com/Armur-Ai/Trishul";

const DESCRIPTION =
  "Trishul is a free, open-source security scanner for AI-generated code. It checks every file Claude Code, Codex and OpenCode write, reviews GitHub pull requests (including forks) for vulnerabilities, and finds leaked secrets, vulnerable dependencies, insecure IaC and AI agent supply-chain attacks. Runs locally.";

// Structured data so search engines understand what Trishul is.
const jsonLd = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "Trishul",
  alternateName: "Trishul security scanner",
  description: DESCRIPTION,
  applicationCategory: "DeveloperApplication",
  applicationSubCategory: "Security scanner",
  operatingSystem: "macOS, Linux, Windows",
  url: SITE_URL + BASE_URL,
  downloadUrl: REPO + "/releases/latest",
  softwareHelp: SITE_URL + BASE_URL + "docs/",
  codeRepository: REPO,
  license: "https://opensource.org/licenses/MIT",
  isAccessibleForFree: true,
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
  author: { "@type": "Organization", name: "Armur AI", url: "https://www.armur.ai" },
  keywords:
    "code scanning, vulnerability scanner, SAST, SCA, secret scanning, IaC scanning, AI code security, Claude Code security, Codex security, OpenCode security, MCP security, GitHub Action security scan, pull request security review",
};

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: "Trishul",
  tagline: "Open-source security scanner for AI-generated code",
  favicon: "img/favicon.svg",

  url: SITE_URL,
  baseUrl: BASE_URL,
  trailingSlash: true,
  organizationName: "Armur-Ai",
  projectName: "Trishul",

  onBrokenLinks: "throw",
  onBrokenAnchors: "warn",

  markdown: {
    // Synced repo docs are plain Markdown; don't parse them as MDX.
    format: "detect",
  },
  onBrokenMarkdownLinks: "throw",

  i18n: { defaultLocale: "en", locales: ["en"] },

  headTags: [
    {
      tagName: "script",
      attributes: { type: "application/ld+json" },
      innerHTML: JSON.stringify(jsonLd),
    },
  ],

  presets: [
    [
      "classic",
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          sidebarPath: "./sidebars.js",
          editUrl: REPO + "/tree/main/docs-site/",
          showLastUpdateTime: false,
        },
        blog: false,
        theme: { customCss: "./src/css/custom.css" },
        sitemap: { changefreq: "weekly", priority: 0.6, filename: "sitemap.xml" },
      }),
    ],
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      image: "img/trishul-social.png",
      metadata: [
        { name: "description", content: DESCRIPTION },
        {
          name: "keywords",
          content:
            "security scanner, code scanning, vulnerability scanner, SAST, SCA, secret scanning, AI generated code security, vibe coding security, Claude Code security, Codex hooks, OpenCode plugin, MCP security, GitHub Action security, pull request security scan, open source",
        },
        { name: "twitter:card", content: "summary_large_image" },
        { property: "og:type", content: "website" },
        { property: "og:site_name", content: "Trishul" },
      ],
      navbar: {
        title: "Trishul",
        logo: { alt: "Trishul trident logo", src: "img/logo.svg" },
        items: [
          { type: "doc", docId: "getting-started", position: "left", label: "Get started" },
          { type: "docSidebar", sidebarId: "docs", position: "left", label: "Docs" },
          { to: "/docs/faq/", label: "FAQ", position: "left" },
          { href: REPO + "/releases/latest", label: "Download", position: "right" },
          { href: REPO, label: "GitHub", position: "right" },
        ],
      },
      footer: {
        style: "dark",
        links: [
          {
            title: "Use Trishul with",
            items: [
              { label: "Claude Code", to: "/docs/claude-code-security-scanner/" },
              { label: "OpenAI Codex", to: "/docs/codex-security-scanner/" },
              { label: "OpenCode", to: "/docs/opencode-security-scanner/" },
              { label: "GitHub pull requests", to: "/docs/github-pull-request-security-scan/" },
              { label: "GitLab, CircleCI, Jenkins", to: "/docs/ci-security-scanning/" },
            ],
          },
          {
            title: "What it finds",
            items: [
              { label: "AI-generated code vulnerabilities", to: "/docs/ai-generated-code-security/" },
              { label: "AI agent & MCP supply-chain attacks", to: "/docs/mcp-security-scanner/" },
              { label: "SAST, SCA, secrets & IaC", to: "/docs/open-source-vulnerability-scanner/" },
              { label: "Vibe Top 10", to: "/docs/reference/vibe-top-10/" },
            ],
          },
          {
            title: "Project",
            items: [
              { label: "GitHub", href: REPO },
              { label: "Releases", href: REPO + "/releases" },
              { label: "npm: @armurai/trishul", href: "https://www.npmjs.com/package/@armurai/trishul" },
              { label: "Changelog", href: REPO + "/blob/main/CHANGELOG.md" },
              { label: "Discord", href: "https://discord.gg/PEycrqvd" },
            ],
          },
        ],
        copyright: `Trishul is open source under the MIT license. Built by <a href="https://www.armur.ai">Armur AI</a>.`,
      },
      colorMode: { defaultMode: "dark", respectPrefersColorScheme: true },
      prism: {
        theme: prismThemes.github,
        darkTheme: prismThemes.dracula,
        additionalLanguages: ["bash", "yaml", "json", "toml", "groovy"],
      },
    }),
};

export default config;
