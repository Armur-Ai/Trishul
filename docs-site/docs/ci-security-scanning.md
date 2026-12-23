---
title: "Security scanning in GitLab CI, CircleCI and Jenkins"
sidebar_label: "GitLab, CircleCI, Jenkins"
description: "Add open-source security scanning to GitLab CI merge requests, CircleCI and Jenkins with trishul-ci. Reports only new vulnerabilities, writes SARIF, and can fail the build on high-severity issues."
keywords: [gitlab security scanning, gitlab sast open source, circleci security scan, jenkins security scan, sarif ci, ci vulnerability scanner]
---

# Security scanning in GitLab CI, CircleCI and Jenkins

`trishul-ci` is a single binary that scans a checkout and needs no server or other tools. In any CI system you:

1. install it with the install script,
2. run it with `--base` set to the target branch, so it reports **only issues the change introduces**,
3. optionally write SARIF or JSON, and fail the build with `--fail-on`.

On GitHub, use the [GitHub Action](/docs/github-pull-request-security-scan/) instead.

## GitLab CI (merge requests)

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

## CircleCI

```yaml
version: 2.1
jobs:
  trishul:
    docker:
      - image: cimg/base:stable
    steps:
      - checkout
      - run:
          name: Install Trishul
          command: curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$HOME/bin" sh
      - run:
          name: Scan for new security issues
          command: $HOME/bin/trishul-ci --base origin/main --sarif trishul.sarif --fail-on high .
      - store_artifacts:
          path: trishul.sarif
workflows:
  security:
    jobs: [trishul]
```

## Jenkins

```groovy
pipeline {
  agent any
  stages {
    stage('Trishul') {
      steps {
        sh 'curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$WORKSPACE/.bin" sh'
        sh '"$WORKSPACE/.bin/trishul-ci" --base origin/main --sarif trishul.sarif --fail-on high .'
      }
      post {
        always { archiveArtifacts artifacts: 'trishul.sarif', allowEmptyArchive: true }
      }
    }
  }
}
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
