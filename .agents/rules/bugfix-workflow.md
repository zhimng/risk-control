---
trigger: always_on
description: Bugfix workflow for zhimng/risk-control using GitHub App Bot Issues, fix branches, verified PRs, native owner Approve, and 23:00 CST daily auto-merge.
---

# Bugfix Workflow (`zhimng/risk-control`)

Applies whenever fixing a **bug** in this repository (skip for pure Q&A, read-only investigation, or non-bug feature work unless explicitly requested).

## 1. Deduplicate & Open Issue
1. Before editing code, check open `bug` issues to avoid duplicates:
   ```bash
   ./scripts/gh-bot.sh issue list --state open --label bug
   ```
2. If no matching issue exists, create one as the GitHub App Bot with `--label bug`:
   - Title: concise summary of the bug.
   - Body: **Phenomenon**, **Reproduction Steps / Evidence**, and **Expected Behavior**.

## 2. Document Fix Plan, Branch & Verify Locally
1. Once the root cause is confirmed, comment the **Root Cause & Fix Plan** directly under the Issue:
   ```bash
   ./scripts/gh-bot.sh issue comment <ISSUE_NUMBER> --body "..."
   ```
2. Switch to up-to-date `main` and create an isolated fix branch (never commit bug fixes directly to `main`):
   ```bash
   git checkout main && git pull --ff-only origin main
   git checkout -b fix/issue-<ISSUE_NUMBER>-<short-slug>
   ```
3. Implement the fix on the branch (if any UI layout/copy changes, sync the Stitch design as well).
4. **Verification Gate (Mandatory)**: Run all relevant checks before opening a PR:
   - Go unit tests (`GOCACHE=/tmp/riskctl-gocache go test ./...`) when Go code changes.
   - Strict Swift typecheck (`swiftc -typecheck -warnings-as-errors`) + `SmokeTest.swift` + signed `scripts/build-app.sh` build when macOS code changes.
   - Real behavioral verification on this Mac whenever applicable.

## 3. Open Bot PR & Hand Off for Native Approve
1. Push the fix branch and open a Pull Request into `main` **as the GitHub App Bot** (so the repository owner `zhimng` is not the PR author and can click GitHub's native **Approve** button):
   ```bash
   ./scripts/gh-bot.sh git push -u origin fix/issue-<ISSUE_NUMBER>-<short-slug>
   ./scripts/gh-bot.sh pr create --base main --title "fix(...): ..." --body "Fixes #<ISSUE_NUMBER> ..."
   ```
2. The PR body MUST include:
   - `Fixes #<ISSUE_NUMBER>` (so GitHub automatically marks the Issue Completed upon merge)
   - Root cause & summary of changes
   - Exact verification commands & pass results
3. **Do NOT merge the PR automatically** unless the user explicitly asks to merge immediately.
4. Report the Issue URL, PR URL, and verification summary to the user. Once the user verifies and clicks **Approve** on the PR, `.github/workflows/daily-merge.yml` automatically Squash-Merges it at **23:00 CST** every night, closes the linked Issue, and deletes the remote branch.
5. The auto-merge only accepts an Approve given on the PR's **current head commit** with the `macos-ci` check (`.github/workflows/ci.yml`) passing on it. Any push after the Approve invalidates it: tell the user to review and Approve again.

## Fallback
- If `~/.config/gh-bot/app.pem` is missing or the GitHub App is not yet installed on `zhimng/risk-control`, notify the user immediately with the exact setup error instead of bypassing the workflow silently.
