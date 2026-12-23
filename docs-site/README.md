# Trishul website

Source for https://armur-ai.github.io/Trishul/ (Docusaurus).

- Hand-written pages: `docs/`. Reference pages are copied from the repo's `../docs/` by `scripts/sync-docs.mjs` before every build (don't edit `docs/reference/`).
- `npm ci && npm start` for a live preview; `npm run build` to check for broken links.
- Deployed by `.github/workflows/website.yml` on every push to `main` touching `docs-site/` or `docs/`.
