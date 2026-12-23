# GitLab CI: scan merge requests with Trishul

`trishul-ci` is a single binary that scans a checkout. It needs no server or other tools and never runs your code. With `--base` set to the target branch it reports **only the issues the change introduces**.

More CI systems: [all CI recipes](https://armur-ai.github.io/Trishul/docs/ci-security-scanning/) · On GitHub, use the [GitHub Action](github-actions.md).

```yaml
trishul:
  stage: test
  image: alpine:3.20
  variables:
    GIT_DEPTH: 0                  # full history, so trishul-ci can find the merge base
  before_script:
    - apk add --no-cache curl git
    - curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR=/usr/local/bin sh
  script:
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - trishul-ci --base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" --sarif trishul.sarif --fail-on high .
  artifacts:
    when: always
    paths: [trishul.sarif]
  rules:
    - if: $CI_MERGE_REQUEST_IID
```

## Useful flags

| Flag | What it does |
|---|---|
| `--base <ref>` | Only report findings introduced since the merge base with `<ref>` |
| `--fail-on high` | Exit 1 when new findings at or above this severity exist |
| `--sarif file` / `--json file` | Write a SARIF 2.1.0 or JSON report |
| `--markdown file` | Write a summary you can post as a merge request comment |
| `--min-severity` | Hide findings below this severity (default `medium`) |
| `--write-baseline` | Accept all current findings into `.trishul-baseline.json` |

Without `--base`, `trishul-ci` reports every finding in the directory.
