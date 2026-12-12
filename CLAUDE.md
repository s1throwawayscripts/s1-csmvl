# Mobile Vulnerability Watch — standing instructions

## Notifications (owner preference, set 2026-12-01)
Send a PushNotification at the end of EVERY scheduled run, even when nothing
urgent or nothing at all was found. This overrides the default "stay silent when
the run comes up empty" behaviour.
- Lead sentence: finding count and the single most important item, or
  "No new mobile vulns" when empty.
- Then: notable findings (ID, product, severity), source errors, and the report
  path (or "no report, state only").
- Wrap in <routine_summary> tags.

## Git (owner preference, set 2026-12-12)
`main` is the only branch. Every run must:
- Start from `main`: `git fetch origin main && git checkout -B main origin/main`
  before reading state.json (the session may start on another branch).
- Commit and push only to `main` (`git push origin main`). Do not push the
  session's `claude/*` branch and do not create other branches.
- If the push is rejected, `git pull --rebase origin main` and push again.
