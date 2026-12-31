#!/usr/bin/env bash
# One-time bootstrap after the first two checks pass on main.
set -euo pipefail
repo=hmoobvaj-m/unifi-automation
api="repos/$repo"
stop() { echo "$*" >&2; exit 1; }
[[ "$(gh api "$api" --jq '[.id,.visibility,.permissions.admin] | @tsv')" == $'1519105152\tpublic\ttrue' ]] ||
    stop "Expected admin access to the public repository."
[[ "$(gh api "$api/branches/main" --jq .protected)" == false ]] ||
    stop "Existing protection detected. Review it instead of replacing it."
sha="$(gh api "$api/commits/main" --jq .sha)"
for check in 'Python quality' 'Secret scan'; do
    result="$(gh api "$api/commits/$sha/check-runs" --jq \
        ".check_runs[] | select(.app.slug == \"github-actions\" and .name == \"$check\") | .conclusion")"
    [[ "$result" == success ]] || stop "$check has not passed on main. Retry after CI finishes."
done

gh api -X PATCH "$api" --input - --silent <<'JSON'
{
  "security_and_analysis": {
    "secret_scanning": {"status": "enabled"},
    "secret_scanning_push_protection": {"status": "enabled"}
  }
}
JSON
gh api -X PUT "$api/vulnerability-alerts" --silent
gh api -X PUT "$api/branches/main/protection" --input - --silent <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": ["Python quality", "Secret scan"]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {"required_approving_review_count": 0},
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
gh api "$api" --jq '.security_and_analysis | {secret_scanning,secret_scanning_push_protection}'
gh api "$api/branches/main/protection" --jq '{checks:.required_status_checks.contexts, admins:.enforce_admins.enabled, approvals:.required_pull_request_reviews.required_approving_review_count}'
