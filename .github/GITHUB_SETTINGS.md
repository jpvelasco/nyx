# GitHub Repository Settings

These settings are configured outside the repo (GitHub UI or API) and cannot
be enforced by files in the codebase. Re-apply these when setting up a fork
or new instance.

> **Public repos:** all settings below can be applied via `gh api`.
> **GitHub Free private repos:** native rulesets and classic protection require
> a paid plan; the UI cannot bypass the restriction. Fundamentum ships an
> Actions guard for PR discipline, which cannot enforce required checks before
> merge and fails open on API errors. Private secret scanning, push protection,
> and CodeQL require the applicable paid security features and permissions.

---

## Cloud-ID gate enrollment

Review and merge `.github/pii-allowlist.txt` from `fundamentum pii-bootstrap`
before requiring `pii-gate`. Apply ships `.github/workflows/pii-gate.yml` and
`.github/scripts/pii-gate.go` for every CI pack, including `none`. Merge both
assets, then re-apply (or use `--only protect-main`) to enroll the check after
the committed default tree scans clean. A committed valid policy signals
operator review; it cannot prove a human reviewed it. The allowlist remains
operator-owned, and explicit `--require-checks` overrides the defaults.
Do not add a required context before these assets are live.

nyx requires the GitHub Actions `pii-gate` check. The helper accepts exact
exceptions in `.github/pii-allowlist.txt`. Its reviewed SHA-256 is recorded in
`.github/fundamentum-overrides.txt`. Fundamentum 0.10.0 compares both gate
assets with its templates when reporting rollout readiness.

## Apply via `gh api` (replace `OWNER/REPO`)

Prefer `fundamentum apply OWNER/REPO --dry-run`, then apply the reviewed plan.
These manual examples assume the features are available on your plan. The branch
ruleset example uses team-style CODEOWNERS review; solo operators should disable
that requirement and stale-review dismissal. Ruleset POSTs create new rulesets;
use reconciliation or update existing rulesets rather than creating duplicates.

```bash
# General settings
gh api repos/OWNER/REPO \
  --method PATCH \
  --field delete_branch_on_merge=true \
  --field default_branch=main

# Dependabot
gh api repos/OWNER/REPO/vulnerability-alerts --method PUT
gh api repos/OWNER/REPO/automated-security-fixes --method PUT

# Secret scanning + push protection
gh api repos/OWNER/REPO \
  --method PATCH \
  --header "Content-Type: application/json" \
  --input - <<'EOF'
{
  "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" }
  }
}
EOF

# CodeQL — advanced workflow OR default setup, never both
# If this repo scans via .github/workflows/codeql.yml (the shipped advanced
# workflow), keep default setup DISABLED — GitHub refuses to run both for the
# same languages and the committed workflow's uploads fail with "CodeQL
# analyses from advanced configurations cannot be processed when the default
# setup is enabled". If the repo relies on default setup instead, enable it:
gh api repos/OWNER/REPO/code-scanning/default-setup \
  --method PATCH \
  --input - <<'EOF'
{ "state": "configured", "query_suite": "default" }
EOF

# Branch ruleset: protect-main
gh api repos/OWNER/REPO/rulesets \
  --method POST \
  --header "Content-Type: application/json" \
  --input - <<'EOF'
{
  "name": "protect-main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] }
  },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 0,
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": true,
        "require_last_push_approval": false,
        "required_review_thread_resolution": true
      }
    },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": true,
        "do_not_enforce_on_create": false,
        "required_status_checks": []
      }
    }
  ]
}
EOF

# Tag ruleset: protect-version-tags
# The creation rule restricts tag creation to bypass actors (the repo admin
# role), so only admins can cut v* tags — a leaked write token cannot push a
# tag that a release workflow would then build and publish.
gh api repos/OWNER/REPO/rulesets \
  --method POST \
  --header "Content-Type: application/json" \
  --input - <<'EOF'
{
  "name": "protect-version-tags",
  "target": "tag",
  "enforcement": "active",
  "conditions": {
    "ref_name": { "include": ["refs/tags/v*"], "exclude": [] }
  },
  "rules": [
    { "type": "creation" },
    { "type": "deletion" },
    { "type": "non_fast_forward" }
  ],
  "bypass_actors": [
    { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" }
  ]
}
EOF
```

> **Note on the `protect-main` required checks:** when Fundamentum adds one of
> the selected CI pack's default checks (Lint, Test, gosec, Trivy, …) to `protect-main`,
> it pins that check to the GitHub Actions app (`integration_id: 15368`) so
> only a real Actions check run with that exact name satisfies it — a
> third-party app posting an identically-named green check cannot. Checks
> supplied via `--require-checks` stay unpinned even if their names match a
> starter workflow (also with `--ci none`), unless explicitly declared in
> `bot_policy_checks`. The managed `pii-gate` is an exception: once eligible, its
> intended check is pinned to Actions even when explicitly requested. An
> incompatible existing gate pin is rejected for operator review. Ordinary
> reconciliation preserves existing pins. With `--bot-managed`, intended shipped checks and baseline
> policy checks already present are re-pinned if their `integration_id` is missing
> or wrong. Unrelated checks keep their existing pins.

> **Note on required status checks:** the `required_status_checks` array above
> is intentionally empty — GitHub only recognises job names after they've run
> once. After the first CI run, update the ruleset via:
> `PUT /repos/OWNER/REPO/rulesets/{ruleset_id}`

---

## Which checks gate merging

Only the contexts listed in the `protect-main` ruleset's
`required_status_checks` block a merge — by default the CI pack's jobs
(Lint, Test, Build, gosec, Trivy, …) plus `pii-gate` once it is enrolled.
Everything else is informational:

- **Optional uploads** (`Codacy upload`, `Coverage upload`) skip with a notice
  when their token is missing and never fail the default branch for a
  credential or vendor outage.
- **Third-party review bots** (Codacy Static Code Analysis, Octopus Review,
  Codecov) report on PRs but are not required; do not add a bot check to
  `protect-main` — a bot that stalls would hold every merge. A bot check that
  stays `IN_PROGRESS` only leaves the PR `UNSTABLE`, not blocked.
- **Timeouts and cancellations:** every job sets `timeout-minutes` (a job that
  never leaves the queue is not covered by it). CodeQL pull-request runs cancel
  the run they supersede; `ci.yml` runs do not. A job that ends *cancelled with
  zero steps* is a runner capacity failure, not a code failure: re-run just
  that job.

---

## Codacy setup (one-time, outside the repo — public repos only)

> **Public repos only:** Codacy's free Open Source plan covers public repos;
> private repos have no Codacy integration (its files aren't shipped there).
> Skip this section for private repos.

The Codacy integration webhook updates PR checks and the main dashboard.
On pushes to `main` and on the weekly scheduled run, the `codacy-upload` job in
`.github/workflows/ci.yml` uploads the Linux coverage report after the test
matrix passes. The schedule is a safety net: bot auto-merges
(app/github-actions) fire no push workflow, which would otherwise starve
coverage between human merges.

1. **Add the repository to Codacy** (if not already present) so the GitHub
   integration analyzes PRs and posts the `Codacy Static Code Analysis` check.
2. **Repository Settings → Analysis:** leave **cloud analysis** enabled. Do
   NOT enable "Repository analysis on your server" — that requires a CI job to
   upload local results on every commit, and if the job doesn't run on PRs
   (or can't upload), PRs deadlock waiting for a check that never reports.
3. Under **Repository Settings → Coverage**, copy the project token. In GitHub,
   open **Settings → Environments → codacy** and store it as the environment
   secret `CODACY_REPOSITORY_API_TOKEN`. Restrict deployment branches to
   `main`. After the next push to `main`, verify the upload in Codacy's
   **Test your integration** panel.
4. **Code patterns:** enable the tools that fit the repo's stack (e.g. Revive
   for Go) and disable noise (e.g. Trivy/Checkov where the repo has no
   container/IaC files). Tools enabled by an org AI Policy cannot be disabled
   per-repo.

---

## Current settings

These reflect the live `protect-main` and `protect-version-tags` rulesets and
repository toggles (solo profile, 0 required approvals).

### General
- Default branch: `main`
- Auto-delete head branches: enabled
- Merge methods: squash only (merge commits and rebase merges disabled)

### Branch protection (`main`)
- Require PR before merging: yes
- Required approvals: 0
- Allowed merge methods: squash
- Require conversation resolution: yes
- Require branch up to date (strict): yes
- Required checks: Lint, Lint (Windows), gosec, Vulnerability scan, Trivy,
  Build (ubuntu-latest), Build (windows-latest), Test (ubuntu-latest),
  Test (windows-latest), Test (macos-latest), and `pii-gate` (pinned to GitHub Actions)
- Dismiss stale reviews on push: no (solo profile)
- Require review from code owners: no (solo profile)
- Block force pushes: yes
- Allow deletions: no

### Tag protection (`v*`)
- Ruleset name: `protect-version-tags`
- Restrict deletions: yes
- Restrict updates: yes
- Restrict creations: not enabled; the template adds it with an admin bypass
  (releases are cut by pushing a tag, which `release.yml` then builds)

### Security & Analysis
- Secret scanning: enabled
- Push protection: enabled
- CodeQL: enabled — via the committed `.github/workflows/codeql.yml` (advanced), never alongside default setup
- Dependabot alerts: enabled
- Dependabot security updates: enabled

---

## Intentionally **not** required

These run in CI but are not in the ruleset's required checks, so a slow or
unavailable third party cannot deadlock merges:

| Check | Why not in ruleset |
|-------|-------------------|
| **Codacy Static Code Analysis** | Third-party; lag or missed webhooks can hard-block merges. Gated by the repo merge process (0 new issues) rather than by the ruleset. |
| **`codecov/patch`** | Posted by the Codecov GitHub App after CI uploads coverage. Enforced by the `codecov.yml` patch target; App lag or outage must not deadlock merges. |
| Build (macos-latest) | Compile check only; the macOS Test leg is required. |
| CodeQL | The advanced workflow analyzes Go and GitHub Actions. Its results appear in code scanning and on the PR. |

---

## Codecov standard (template reference)

The nyx Test job supplies per-OS coverage and Linux test results. The template also recommends explicit commit, branch, and PR inputs in item 3.

1. **Auth:** **OIDC** only (`permissions.id-token: write` + `use_oidc: true`); no `CODECOV_TOKEN` secret. Skip the upload steps on fork PRs (OIDC tokens are not issued to forked-repo runs). If a token is ever needed instead, drop `use_oidc` — `codecov-action` documents that `use_oidc: true` **ignores** any token. Do not enable both at once.

2. **Action:** `codecov/codecov-action@v7` (pin full SHA) twice:
   - coverage (every matrix leg): `files: ./coverage.out`, `use_pypi: true`, `fail_ci_if_error: false`
   - test analytics (Linux leg): `report_type: test_results`, `files: ./junit.xml`, `use_pypi: true`, `fail_ci_if_error: false`, `if: ${{ !cancelled() }}`

   `fail_ci_if_error: false` keeps Codecov a soft gate, but it also means a rejected upload still shows a green step. Check the step log for `error -` lines (e.g. "This repository is deactivated") rather than trusting the step conclusion.

3. **Identity (required):** always set
   - `override_commit: ${{ github.event.pull_request.head.sha || github.sha }}`
   - `override_branch: ${{ github.head_ref || github.ref_name }}`
   - `override_pr: ${{ github.event.pull_request.number }}`
   Without these, **push-to-main** uploads often omit SHA/branch (empty `CC_SHA` / `CC_BRANCH` in logs) and Codecov never stores a usable **base** report → PRs show "Missing base commit" / "Coverage data is unknown".

4. **Checkout:** `fetch-depth: 0` on the Test job so git history/path mapping is complete.

5. **Do not** use deprecated `codecov/test-results-action`.

6. **Coverage generation:** every OS leg runs `go test -coverprofile=coverage.out -covermode=atomic` and uploads; Codecov merges the legs so platform-specific code paths count. Strip CR from `coverage.out` on Windows or Codecov rejects the report. `gotestsum` produces `junit.xml` on the Linux leg only. Repos without platform-specific code can upload from the Linux leg alone.

7. **PR UI:** `codecov/patch` + `codecov[bot]` come from the Codecov GitHub App after both **base (main)** and **head** have processable reports.

8. **Dashboard:** App installed; after each `main` merge, open `https://app.codecov.io/gh/OWNER/REPO/commit/<main-sha>` and confirm a coverage **%** (not "unknown").
