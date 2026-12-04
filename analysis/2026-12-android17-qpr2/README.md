# Android 17 QPR2 security fixes: recovered diffs and first-pass analysis

Source: Android 17 QPR2 security bulletin (2026-12-01), which has no patch links. Fix commits were recovered from AOSP `android17-qpr2-release` by matching the bulletin's bug IDs to `Bug:` lines in commit messages. Where nothing matched, commits were picked from the history of the file NVD names.

Scope: CVE-2026-45530 plus the 55 bulletin CVEs that NVD describes as a "permission bypass".
- 40 confirmed by bug ID
- 8 candidates matched by content
- 8 not recovered

- `index.json`: per CVE, the bug ID, NVD text, diff files and mapping confidence. Corrections from the analysis are listed below.
- `diffs/`: full commit message and patch, one file per CVE and commit.
- `notes/01..05`: per-subsystem analysis. Each CVE gets its entry point, attacker model, reach path (file:line), preconditions, impact, fix assessment, variant leads and verification notes. These are leads for a human to check; no exploit code.

## Mapping corrections from the analysis
- CVE-2026-59038 / -59040: candidates look swapped. f441694 (Bug 517378366, two functions) fits -59040 (bug 517378365). 50f6aac0 fits the -59040 description; 93cedf58 is a poor fit. See notes/02.
- CVE-2026-58932: a better candidate is Wi-Fi 6dd37bda "Fix LOHS BSSID configuration validation bypass" (EXEMPT CVE_FIX), added to diffs/. 9ea6555e is a follow-up fix. See notes/05.
- CVE-2026-58931: d1d31e7 is a weak fit. The described updateInternal sub_id overwrite looks unfixed at QPR2 HEAD. See notes/04.
- CVE-2026-28646: the bulletin's function name doesn't exist in the code; the patch changes `addDeveloperVerificationExperiment`. See notes/01.
- CVE-2026-28628: `load_and_sync` is in GBL (`bootable/libbootloader/gbl/libstorage/src/gpt.rs`), not pvmfw. Not recovered. See notes/01.

## Incomplete or reverted fixes worth checking first
| CVE | Issue | Notes |
|---|---|---|
| 59025 | Telecom ConnectionServiceWrapper: part of the hardening reverted (b1397ae4); addConferenceCall still takes a caller-supplied PhoneAccount unchecked | 04 |
| 59035 | Telecom-side PROCESS_CALLLOG_INFO fix reverted (876aa37c, "causes issues for OEMs") | 03 |
| 59038/-59040 | RemoteViews: RadioGroup sibling listener still fires; regression tests @Ignore'd at HEAD | 02 |
| 58864 | DocumentsUI cross-profile check only when listedDir == null | 03 |
| 58833 | Wi-Fi keystore deletion: only the suggestion path fixed; the saved-config path still copies the caller's flags | 05 |
| 55293 | Wi-Fi Aware: later variant fixes on the same branch (9e1034dc, 1ac78bb4, 78de6cb2) | 05 |
| 55296/58999 | installd: sibling `fixupAppData` keeps the path-based fts chmod/chown walk | 01 |
| 58996 | getPhoneNumber per-user filter is flag- and targetSdk-gated; sibling APIs unfiltered | 04 |
| 59026 | regression introduced by 616cc715741 (Feb 2026) | 01 |

## Not recovered
28592, 28598, 28601 (old bug IDs; history too shallow), 28628 (GBL, not cloned), 58897, 59019 ("multiple locations"), 59037, 59009. Each has a short pointer in the notes.

Caveat: backport status to A14–A16 comes from public Gitiles branches where checked, and is otherwise unknown. Partner security branches weren't visible.
