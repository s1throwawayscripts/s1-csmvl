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
