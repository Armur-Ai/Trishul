#!/usr/bin/env bash
# Posts the Trishul comment saved by a fork PR's scan (artifact
# "trishul-pr-comment"). Runs in a workflow_run context with a write token, so
# everything from the artifact is treated as untrusted DATA: the PR number comes
# from the GitHub API (matched on the run's head SHA), the body must carry the
# Trishul marker and is size-capped, and nothing from it is ever executed.
set -euo pipefail
: "${REPO:?}" "${RUN_ID:?}" "${HEAD_SHA:?}" "${EVENT:=}"

if [[ "$EVENT" != "pull_request" ]]; then
  echo "Not a pull_request run; nothing to post."; exit 0
fi

dir="$RUNNER_TEMP/trishul-fork-comment"; rm -rf "$dir"; mkdir -p "$dir"
if ! gh run download "$RUN_ID" -R "$REPO" -n trishul-pr-comment -D "$dir" 2>/dev/null; then
  echo "No Trishul comment artifact on run $RUN_ID (not a fork PR, or the scan didn't run)."; exit 0
fi

# Resolve the PR from the API, never from the artifact.
pr=$(gh api "repos/$REPO/pulls?state=open&per_page=100&head=${HEAD_OWNER:-}:${HEAD_BRANCH:-}" \
      --jq ".[] | select(.head.sha == \"$HEAD_SHA\") | .number" 2>/dev/null | head -n1 || true)
if [[ -z "$pr" ]]; then
  pr=$(gh pr list -R "$REPO" --state open --search "$HEAD_SHA" --json number,headRefOid \
        --jq ".[] | select(.headRefOid == \"$HEAD_SHA\") | .number" 2>/dev/null | head -n1 || true)
fi
if ! [[ "$pr" =~ ^[0-9]+$ ]]; then
  echo "Could not find an open PR for $HEAD_SHA; skipping."; exit 0
fi

count=$(head -c 16 "$dir/new-count" 2>/dev/null | tr -cd '0-9'); count=${count:-0}
mode=$(head -c 16 "$dir/mode" 2>/dev/null | tr -cd 'a-z'); [[ "$mode" == "always" ]] || mode=auto

body="$dir/comment.md"
if [[ ! -s "$body" ]]; then
  [[ "$count" == "0" ]] || { echo "Artifact has findings but no body; skipping."; exit 0; }
  printf '<!-- trishul-pr-gate -->\n### Trishul: no new security issues\n' > "$body"
fi
if [[ "$(head -c 24 "$body")" != "<!-- trishul-pr-gate -->" ]]; then
  echo "::warning::Comment artifact lacks the Trishul marker; refusing to post it."; exit 0
fi
if (( $(wc -c < "$body") > 60000 )); then
  head -c 60000 "$body" > "$body.cut"; printf '\n\n_(truncated)_\n' >> "$body.cut"; mv "$body.cut" "$body"
fi

PR_NUMBER="$pr" BODY_FILE="$body" NEW_COUNT="$count" MODE="$mode" bash "$COMMENT_SH"
