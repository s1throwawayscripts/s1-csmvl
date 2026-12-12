# Group 03: system apps (DocumentsUI, Settings, SystemUI keyguard, Photopicker, call-log permission)

Analyst notes, initial triage. Code was read from the blobless QPR2 clones. Pre-fix line numbers are `<sha>^` unless noted. Where the parent sits past the shallow boundary (Settings 5ea27c354), I used the fixed file plus the diff hunk. Statements marked *(inference)* are not backed directly by code I read.

| CVE | Component | Entry point | Attacker prereq | Reach conf. | Fix complete? |
|---|---|---|---|---|---|
| CVE-2026-58818 | DocumentsUI picker + `DocumentsContract` | Malicious `DocumentsProvider.createDocument` (also rename/copy/move/trash/restore) returns a URI with a foreign authority. DocumentsUI `PickActivity` (CREATE_DOCUMENT) hands it back to the caller with R/W/persistable grant flags | Installed app that exports a DocumentsProvider and starts the picker. The user saves into the app's root | High | Mostly yes. Minor leads (userinfo stripping, non-DocumentsUI clients) |
| CVE-2026-58819 | DocumentsUI `ArchivesProvider.call` | `content://com.android.documentsui.archives` `call("acquireArchive"/"releaseArchive", <attacker docId>)` | App holding any URI grant under the archives authority (user picked a file inside a zip) | Medium-High | Yes for `call`. Other entry points into the provider are worth a look |
| CVE-2026-58864 | DocumentsUI `FolderLoader` (Search V2) | Picker/Files UI listing a root of a profile that policy says must not be accessed, when `listedDir == null` | App in one profile that starts the picker, plus user interaction. Needs flags `use_search_v2_read_only` and `use_material3` | Medium | Partial. Check only covers `listedDir == null`. Search V2 loaders have no `canInteractWith` |
| CVE-2026-28629 | Settings `BluetoothPairingReceiver` | Exported receiver, action `com.android.settings.action.LAUNCH_BLUETOOTH_PAIRING`, permission `BLUETOOTH_CONNECT` | App with the `BLUETOOTH_CONNECT` runtime permission (Nearby devices) | High | Yes for the receiver. The `BlueToothPairingActivity` (BLUETOOTH_SCAN) route to the same page remains |
| CVE-2026-28670 | Settings `BluetoothDashboardFragment` / `DevicePickerFragment` | `Settings$BluetoothDashboardActivity` (`android.settings.BLUETOOTH_DASHBOARD_SETTINGS`, permission BLUETOOTH_CONNECT) on multi-pane (large-screen) devices | App with BLUETOOTH_CONNECT on a two-pane Settings device | Medium-High | Likely yes. A residual `getInitialCallingPackage` fallback is a lead |
| CVE-2026-49886 | SystemUI bouncer auth pipeline | Physical: bouncer credential entry racing a user switch | Physical access plus knowing *some* user's credential on a multi-user device | Medium | Yes for the listed consumers. Other `selectedUserId`-at-use sites are a lead |
| CVE-2026-55259 | SystemUI `DeviceUnlockedInteractor` (scene container) | Physical: face unlock on user A, then switch to user B from QS on the lock screen | Physical access, multi-user with face enrolled, users using different auth methods | Medium (flag-gated) | Yes. Other replayed StateFlows are a lead |
| CVE-2026-59035 | Telecom `CALLS_ADD_ENTRY` broadcast / `PROCESS_CALLLOG_INFO` | Implicit broadcast `com.android.server.telecom.intent.action.CALLS_ADD_ENTRY` guarded by an **undeclared** permission | Zero-permission app with a runtime-registered receiver *(mechanism inference, see below)* | Medium-High | Yes on QPR2 (framework declaration). Telecom-side fix was **reverted** |
| CVE-2026-59060 (candidate) | Photopicker `EmbeddedService` → `Session.init` | Embedded Photopicker session opened while the keyguard is locked | App able to show UI over the keyguard, plus physical access *(inference)* | Medium | Partial. Check runs only at session creation |

Process note: one `git grep` on the DocumentsUI clone set off git's background auto-pack ("Auto packing the repository in background"). That was not intended. Every command after it ran with `-c gc.auto=0`. No checkout or explicit gc was run.

---

### CVE-2026-58818 — Cross-authority URI returned by provider is granted by DocumentsUI (EoP, High; DocumentsUI + frameworks/base DocumentsContract)

- **Fix mapping:** confirmed (Bug 514734640 in all four commits).
  - frameworks/base `373189efb49e`: `core/java/android/provider/DocumentsContract.java` adds `validateAuthority()` to create/rename/copy/move/trash/restore.
  - DocumentsUI `58a6e3ba6756`: `src/com/android/documentsui/DocumentsAccess.java` and `picker/ActionHandler.java` gain authority checks, plus a unit test.
  - DocumentsUI `6497c0effe24`: follow-up that skips the check for null URIs (NPE fix).
  - DocumentsUI `b1db564c5f25`: follow-up that compares `uri.getHost()` so cross-profile `userId@authority` URIs stop failing.
  - The two follow-ups are functional fixes for regressions caused by `58a6e3ba`. They are not security changes.
- **Root cause:** The provider controls the `EXTRA_URI` it returns from `METHOD_CREATE_DOCUMENT` and the other mutation calls. Nothing checked that it pointed back into the same provider.
  - `DocumentsContract.java@373189efb49e^:1662`: `createDocument` returns `out.getParcelable(EXTRA_URI)` unchecked. Same pattern at `:1728` (rename), `:1777` (copy), `:1805` (move), `:1859` (trash), `:1892` (restore).
  - `DocumentsAccess.java@58a6e3ba^:166-185`: `RuntimeDocumentAccess.createDocument` passes the provider's `createUri` straight back for the current user (`:179-180`).
  - `CreatePickedDocumentTask.java@58a6e3ba^:73-83, 86-88` sends it to `ActionHandler.onPickFinished` (`ActionHandler.java@58a6e3ba^:525`).
  - `onPickFinished` (`:570-615`) puts the URI in the result intent and, for every action except GET_CONTENT/OPEN_TREE/PICK_COPY_DESTINATION (so CREATE_DOCUMENT and OPEN_DOCUMENT), adds `FLAG_GRANT_READ|WRITE|PERSISTABLE_URI_PERMISSION` (`:607-611`). It then calls `setResult(RESULT_OK, …)` (`:613`).
  - DocumentsUI itself holds `MANAGE_DOCUMENTS` (`AndroidManifest.xml@58a6e3ba^:25`, protection `signature|role`, `core/res/AndroidManifest.xml:3713-3714`) and `INTERACT_ACROSS_USERS` (`:33`). The activity-result grant is therefore issued with DocumentsUI's authority over the URI, not the malicious provider's. That is the confused deputy.
- **Entry point(s):**
  - Exported `com.android.documentsui/.picker.PickActivity` (`AndroidManifest.xml@58a6e3ba^:95-126`; a desktop variant at `:128-160` is selected by feature flag). Pre-fix: `android:exported="true"`, **no permission**, `android:visibleToInstantApps="true"`. Intent filters at priority 100: `OPEN_DOCUMENT`, `CREATE_DOCUMENT`, `GET_CONTENT` (DEFAULT+OPENABLE, `*/*`) and `OPEN_DOCUMENT_TREE`.
  - The attacker also exports a `DocumentsProvider` (`android.content.action.DOCUMENTS_PROVIDER`, `MANAGE_DOCUMENTS`-protected as usual), so its root shows in the picker.
- **Attacker model:** An ordinary installed app with no special permissions. It needs user interaction: the user saves (CREATE_DOCUMENT) into a folder of the attacker's root. The commit's own ActionHandler hardening (any picked URI must match the cwd authority) suggests the OPEN/GET_CONTENT picks were treated as reachable too *(inference)*. In those paths, though, picked URIs are built by DocumentsUI from `authority + documentId`, so `createDocument` is the concrete sink.
- **Reach path (pre-fix):**
  1. Caller sends `startActivityForResult(ACTION_CREATE_DOCUMENT)` to `PickActivity`. The user picks the attacker root and taps Save.
  2. `ActionHandler.saveDocument(...)` (`ActionHandler.java:513-527`).
  3. `CreatePickedDocumentTask.run` (`:76`).
  4. `DocumentsAccess.createDocument` (`:166-180`).
  5. `DocumentsContract.createDocument` (`DocumentsContract.java:~1655-1662`) leads to the provider `call(METHOD_CREATE_DOCUMENT)` and the attacker-chosen `EXTRA_URI` comes back.
  6. `CreatePickedDocumentTask.finish` (`:86-88`).
  7. `ActionHandler.onPickFinished` (`:570-613`): grant flags added, then `setResult`.
- **Preconditions / gating:** None beyond the user saving into the attacker's root. `Flag: EXEMPT BUGFIX`. DocumentsUI ships as an updatable (mainline) APK, so there may be a module-update fix path independent of the platform *(inference)*. Back-ports to A14–A16: unknown, not checked.
- **Impact:** The calling app gets a read/write, persistable grant to an attacker-chosen `content://` URI under another authority that DocumentsUI can access.
  - Inference: candidate victims are the `MANAGE_DOCUMENTS`-protected system DocumentsProviders with `grantUriPermissions` (external storage, downloads, media documents), giving persistent access to arbitrary document IDs there.
  - Whether a given provider then serves the document (e.g. Android/data restrictions inside ExternalStorageProvider) must be checked per provider.
  - The framework half also protects other privileged clients that call `DocumentsContract.*Document` and then grant the result.
- **Fix assessment:**
  - Closes the reported sink. The check now lives in three places: framework `validateAuthority`, DocumentsAccess exact-authority compare for the current user, and a cwd-authority gate in `onPickFinished`.
  - Leads:
    - (low) `validateAuthority` compares `getAuthorityWithoutUserId()` on both sides. A provider can still return `<otherUser>@<its own authority>`. DocumentsUI's own check compares `getAuthority()` exactly, so DocumentsUI is not affected. Third-party clients that rely only on the framework check may forward a cross-user URI. Low value, since it is the attacker's own provider.
    - (low-medium) In `onPickFinished` the check is skipped when `cwd == null || cwd.authority == null` (`ActionHandler.java@b1db564c:580-599`). The commit says that is Recents. Worth confirming that no state lets a provider-returned URI reach `onPickFinished` while cwd has a null authority, for example Search V2 multi-root results or the Recents "save" flow (`0bd55e33 "DocsUI Recents: Fix picker for content creation"` exists in the log).
    - (low) Cross-profile create (`DocumentsAccess.java:187-190`) overwrites the returned authority with the parent's, which neutralises the bug on that path. Fine as-is, but the provider-controlled path/docId is still carried through.
    - (low) Other provider-returned objects DocumentsUI acts on: `createWebLinkIntent` (IntentSender), `findDocumentPath` (`DocumentsAccess.java:153-163`, IDs only). These do not look like grant sinks.
- **Verification notes:** Tests named: `CtsProviderTestCases:android.provider.cts.DocumentsContractTest`, `com.android.documentsui.picker.ActionHandlerTest` (`testFinishPicking_BlocksAuthorityMismatch`, `..._AllowsMixedAuthorities_InRecents`), `PickActivityTest`. Post-fix, a mismatched authority makes DocumentsUI return `RESULT_CANCELED`, and the framework throws a `SecurityException`, which `createDocument` catches/logs and turns into null.

### CVE-2026-58819 — ArchivesProvider custom `call` methods reachable cross-app (EoP, High; DocumentsUI)

- **Fix mapping:** confirmed. DocumentsUI `5cc028652cb6`: `src/com/android/documentsui/archives/ArchivesProvider.java` gets a same-UID check in `call()`, plus `tests/functional/.../ArchivesProviderTest.java`.
- **Root cause:**
  - `ArchivesProvider.call()` (`ArchivesProvider.java@5cc02865^:75-88`) dispatches `acquireArchive`/`releaseArchive` with the attacker-supplied `arg` before deferring to `super.call`. It does no caller check.
  - `ContentProvider.Transport.call` does not enforce the provider's read/write permission (`core/java/android/content/ContentProvider.java@373189efb49e^:639-654`: only `validateIncomingAuthority`).
  - `acquireArchive(documentId)` (`:298-313`) parses `documentId` as `<archiveUri>#<mode>#<path>` (`ArchiveId.java:39-53`) with an arbitrary URI and mode. It then creates a `Loader` that opens that URI **as DocumentsUI**:
    - `Loader.java@5cc02865^:82-94`: read mode, `openFileDescriptor(uri,"r")`.
    - `:95-103`: `MODE_WRITE_ONLY`, `openFileDescriptor(uri,"w")` followed by `WriteableArchive`, which writes a zip on close (`WriteableArchive.java:74-80, 293+`).
  - `releaseArchive` (`:316-327`) dereferences `mArchives.get(key)` without a null check, so a crafted call is at least a crash/DoS vector, and it can also release another client's archive.
- **Entry point(s):** Provider `com.android.documentsui.archives`, at `AndroidManifest.xml@5cc02865^:262-271`:
  ```
  <provider android:name=".archives.ArchivesProvider"
      android:authorities="com.android.documentsui.archives"
      android:grantUriPermissions="true"
      android:permission="android.permission.MANAGE_DOCUMENTS"
      android:exported="true">
      <intent-filter><action android:name="android.content.action.DOCUMENTS_PROVIDER"/></intent-filter>
  ```
  The method is `ContentResolver.call(authority, "acquireArchive"|"releaseArchive", arg, extras)`.
- **Attacker model:** An installed app needs to *acquire* the provider. AMS allows that when the caller has `MANAGE_DOCUMENTS` **or** holds any URI grant under the authority (`ContentProviderHelper.java:1682, 1731` → `UriGrantsManagerService.checkAuthorityGrantsLocked:584`). Getting such a grant requires user interaction: the user picks a file shown inside an archive in the picker, and DocumentsUI grants the archives-authority URI. This matches the bulletin's "User interaction is needed".
- **Reach path:**
  1. Attacker app (holding a grant) calls `ContentResolver.call` on the authority.
  2. AMS `getContentProvider`: the authority-grant check passes.
  3. `ContentProvider.Transport.call` (no permission enforcement).
  4. `ArchivesProvider.call` (`:76-85`).
  5. `acquireArchive` (`:298-313`) creates `new Loader(ctx, attackerUri, attackerMode)`.
  6. `Loader.get` on the executor (`:65`, `:82-103`) calls `ContentResolver.openFileDescriptor` with DocumentsUI's identity.
- **Preconditions / gating:** None found (`Flag: EXEMPT BUGFIX`). The `zip_ng_ro` flag was added and removed around this area (`b947e5e4`, reverted by `e442cd43`). Whether ArchivesProvider is still the archive backend when that flag is on was not checked. Older branches: unknown.
- **Impact:**
  - (medium) Confused-deputy file open by DocumentsUI on attacker-chosen URIs. Write mode opens the target with `"w"` (truncation on most providers) and later writes a zip into it. Inference: this means truncating or overwriting documents the attacker cannot write itself, on providers reachable by `MANAGE_DOCUMENTS`.
  - (low-medium) Read mode alone does not obviously leak data. Querying or opening the loaded archive's entries goes through normal `query`/`openFile` permission enforcement and needs a grant on those exact URIs. A human should confirm whether any prefix grant under the archives authority exists (e.g. OPEN_DOCUMENT_TREE inside an archive) that would make the read side matter.
  - Plus DoS through `releaseArchive`.
- **Fix assessment:** The same-UID gate (`Binder.getCallingUid() != Process.myUid()`) closes both custom methods.
  - Leads:
    - (low-medium) `super.call` still handles standard `DocumentsProvider` methods (with its own enforcement). Check that none of `queryChildDocuments`/`openDocument` implicitly acquire a loader for an attacker-controlled `ArchiveId`. They use `getLoaderOrThrow` (`:329-339`), which needs a prior acquire, so this looks fine.
    - (low) Other DocumentsUI-internal providers with custom `call` methods (e.g. the `homescreen_file_operations_contentprovider` provider at `AndroidManifest.xml@58a6e3ba^:60`) deserve the same review.
- **Verification notes:** `atest com.android.documentsui.ArchivesProviderTest` (`testCall_acquireArchive_sameUid_success`, `..._differentUid_throwsSecurityException`). Post-fix, a foreign-UID `call` throws `SecurityException`.

### CVE-2026-58864 — FolderLoader lists a root of a profile the policy forbids (EoP, High; DocumentsUI)

- **Fix mapping:** confirmed. DocumentsUI `27488cbf4697`: `src/com/android/documentsui/loaders/FolderLoader.kt` now takes `State` and checks `canInteractWith` when `listedDir == null`. `AbstractActionHandler.java` passes `mState`. Tests are in `FolderLoaderTest.kt`.
- **Root cause:**
  - In the Search V2 loader, `FolderLoader.loadInBackgroundInternal` (`FolderLoader.kt@27488cbf^:83-104`) falls back to the root document (`:93-94`) when `listedDir` is null. It queries it with no cross-profile permission check.
  - The legacy `DirectoryLoader` checks `mState.canInteractWith(mRoot.userId)` and returns `CrossProfileNoPermissionException` (`DirectoryLoader.java@27488cbf^:160-163`).
  - `State.canInteractWith` (`State.java:120-128`) encodes the cross-profile intent-forwarding / admin policy.
  - Per the commit comment, a null listed dir happens during profile switching. So in the picker, an app in profile A can be shown, and the user can pick from, a root in profile B when policy forbids it.
- **Entry point(s):** `PickActivity` (see the CVE-2026-58818 manifest entry: exported, no permission, OPEN/CREATE/GET_CONTENT/OPEN_TREE). The loader is created in `AbstractActionHandler.LoaderCallbacks.onCreateLoader` (`AbstractActionHandler.java@27488cbf^:1714-1722`).
- **Attacker model:** An app in one profile (e.g. personal) launches the picker. The user switches the profile tab to a profile whose access is disallowed by policy (work profile with cross-profile sharing blocked, or private space per `canForwardToProfileIdMap`). User interaction is needed, as the bulletin says. *(inference: the "attacker" can also be the work-profile side reaching personal data, depending on policy direction)*
- **Reach path:**
  1. Picker profile switch.
  2. `AbstractActionHandler.loadDocumentsForCurrentStack` → `onCreateLoader` (`:1714`) builds `FolderLoader(root, stack.peek()==null, …)`.
  3. `FolderLoader.loadInBackgroundInternal` (`:92-104`) runs `queryLocation(root, childrenUri)` as DocumentsUI with `INTERACT_ACROSS_USERS`.
  4. The listing appears in the UI.
  5. The user picks, and `onPickFinished` grants the URI (cross-profile URI with `userId@`).
- **Preconditions / gating:** `FlagUtils.isSearchV2Enabled()` requires both `use_search_v2_read_only` and `use_material3` (`FlagUtils.kt@27488cbf:91-97`). Both are `is_fixed_read_only` in `flags.aconfig:4-26`. Default values are not in the aconfig file; enablement on shipping QPR2 builds is unknown. A device must have a managed/private profile with restrictive cross-profile policy.
- **Impact:** Bypass of cross-profile data-sharing policy. Listing, and possibly granting, files of a profile the policy isolates.
- **Fix assessment:** **Partial / worth review.**
  - (medium) The new check only runs when `!dirProvided` (`FolderLoader.kt@27488cbf:93-98`). With a non-null `listedDir` belonging to the forbidden profile (restored stack, last-accessed location, `EXTRA_INITIAL_URI`), there is still no `canInteractWith`, unlike legacy `DirectoryLoader`.
  - (medium) Of the V2 loaders (`SearchLoader`, `ContinuousSearchLoader`, `SingleProviderSearchLoader`), none reference `canInteractWith`. `git grep` in `src/.../loaders/` at the fix finds only FolderLoader and TrashFileLoader. Whether `getMatchingRootsBlocking(mState)` / `getSearchLocations` already filter roots by profile was not verified.
  - The commit title "null listedFolder handling" undersells the issue. The bulletin calls it "missing permission check".
- **Verification notes:** `atest DocumentsUIUnitTests`. Specifically `FolderLoaderTest.testCrossProfileAccessDenied` and `testCrossProfileAccessGranted`: with `canShareAcrossProfile=false` and other-user DOWNLOADS, post-fix the result carries `CrossProfileNoPermissionException`.

### CVE-2026-28629 — BluetoothPairingReceiver guarded only by BLUETOOTH_CONNECT (EoP, High; Settings)

- **Fix mapping:** confirmed. Settings `5ea27c354d0e`: `AndroidManifest.xml`, receiver permission `BLUETOOTH_CONNECT` → `BLUETOOTH_PRIVILEGED`. The parent is past the shallow boundary, so the pre-fix state is reconstructed from the diff hunk (`@@ -5410,7 +5410,7 @@`).
- **Root cause:** Exported receiver, pre-fix (`AndroidManifest.xml:5410-5417`):
  ```
  <receiver android:name=".media.BluetoothPairingReceiver"
      android:exported="true"
      android:permission="android.permission.BLUETOOTH_CONNECT">
      <intent-filter><action android:name="com.android.settings.action.LAUNCH_BLUETOOTH_PAIRING"/></intent-filter>
  </receiver>
  ```
  `BluetoothPairingReceiver.onReceive` (`src/com/android/settings/media/BluetoothPairingReceiver.java:35-44`) starts `BluetoothPairingDetail` with `NEW_TASK|CLEAR_TASK` from the Settings process. `BluetoothPairingDetail.updateContent` calls `mAlwaysDiscoverable.start()` (`BluetoothPairingDetail.java:~138-146`), and `AlwaysDiscoverable` sets `SCAN_MODE_CONNECTABLE_DISCOVERABLE` (`AlwaysDiscoverable.java:62-63, 86-87`). The intended senders are SystemUI media output and Settings, both of which hold `BLUETOOTH_PRIVILEGED` (commit message).
- **Entry point(s):** Broadcast to `com.android.settings/.media.BluetoothPairingReceiver`, action `com.android.settings.action.LAUNCH_BLUETOOTH_PAIRING`.
- **Attacker model:** An installed app with the runtime `BLUETOOTH_CONNECT` (Nearby devices) permission. No user interaction is needed, and the broadcast can be sent from the background because Settings, a system app, does the activity start *(inference about BAL)*.
- **Reach path:** `sendBroadcast` → `BluetoothPairingReceiver.onReceive:35-44` → `SubSettingLauncher` → `BluetoothPairingDetail` → `updateContent` → `AlwaysDiscoverable.start()`.
- **Preconditions / gating:** Bluetooth on. `Flag: EXEMPT BUGFIX`. Older branches: unknown.
- **Impact:** The app makes the device Bluetooth-discoverable without the user-consent dialog that `ACTION_REQUEST_DISCOVERABLE` normally requires. It also brings the pairing UI to the foreground from the background.
- **Fix assessment:** Closes the receiver.
  - Lead (medium-low): `Settings$BlueToothPairingActivity` (`AndroidManifest.xml@5ea27c354:1742-1756`) is `exported="true"` with `permission="android.permission.BLUETOOTH_SCAN"` and action `android.settings.BLUETOOTH_PAIRING_SETTINGS`. It hosts the same `BluetoothPairingDetail` fragment, so it also enables AlwaysDiscoverable. That route is a visible, foreground activity launch, which may be by design, but a human should confirm the policy.
- **Verification notes:** Only `m Settings` is listed. Post-fix, a sender without `BLUETOOTH_PRIVILEGED` has its broadcast dropped at delivery.

### CVE-2026-28670 — Bluetooth dashboard trusts "Settings" as caller after multi-pane trampoline (labelled ID in index, EoP per NVD text; High; Settings)

- **Fix mapping:** confirmed. Settings `0ca0778b8921` is the original on main; it also covers the Catalyst `onStart` path. `4ae90e066d90` and `fd7c3b5798b5` are cherry-picks for the pre-Catalyst code, with identical diffs to each other. All three are ancestors of the QPR2 HEAD (merged lines). Files: `src/com/android/settings/connecteddevice/BluetoothDashboardFragment.java`, `src/com/android/settings/bluetooth/DevicePickerFragment.java`, and a new robolectric test.
- **Root cause:**
  - `BluetoothDashboardFragment` decides whether to enable AlwaysDiscoverable from `PasswordUtils.getCallingAppPackageName(activityToken)`:
    - `BluetoothDashboardFragment.java@0ca0778b8^:109-110` → `:123`.
    - Catalyst path: `:134-146`.
    - Trusted when the caller is Settings or SystemUI (`isAlwaysDiscoverable`, `:159-164`).
  - On two-pane devices, `SettingsActivity` sends deep links through `EmbeddedDeepLinkUtils.tryStartMultiPaneDeepLink` (`EmbeddedDeepLinkUtils.kt:38-67`) to `SettingsHomepageActivity.launchDeepLinkIntentToRight` (`SettingsHomepageActivity.java:496-624`). That function re-launches the target from the Settings process (`:619-623`), so the immediate caller seen by the fragment is `com.android.settings` and any external caller is trusted.
  - The same pattern applies in `DevicePickerFragment` (`DevicePickerFragment.java@0ca0778b8^:100-104`). There, `mCallingAppPackageName` is compared with the attacker-supplied `EXTRA_LAUNCH_PACKAGE` (`:79-80`) to decide whether `ACTION_DEVICE_SELECTED` is sent explicitly to `EXTRA_LAUNCH_PACKAGE/EXTRA_LAUNCH_CLASS` (`:226-236`). After the trampoline, an attacker naming `com.android.settings` plus a Settings-internal class would get an explicit broadcast delivered into Settings *(inference; impact not assessed)*.
- **Entry point(s):** `Settings$BluetoothDashboardActivity` (`AndroidManifest.xml@HEAD:6253-6263`): `exported="true"`, `permission="android.permission.BLUETOOTH_CONNECT"`, action `android.settings.BLUETOOTH_DASHBOARD_SETTINGS` (DEFAULT). The secondary entry is `.bluetooth.DevicePickerActivity` (`:952-961`): exported, **no permission**, action `android.bluetooth.devicepicker.action.LAUNCH`.
- **Attacker model:** An installed app with `BLUETOOTH_CONNECT`, on a device where Settings runs two-pane activity embedding (large screen / foldable). No user interaction is needed beyond the activity being shown.
- **Reach path:**
  1. `startActivity(BLUETOOTH_DASHBOARD_SETTINGS)`.
  2. `SettingsActivity.onCreate` → `shouldShowMultiPaneDeepLink` → `tryStartMultiPaneDeepLink` (`SettingsActivity.java:275-276`).
  3. `SettingsHomepageActivity.launchDeepLinkIntentToRight` (`:496-623`) does `startActivity(target)` as Settings.
  4. `BluetoothDashboardFragment.onActivityCreated` (`:109-123`): caller = `com.android.settings`, so `setAlwaysDiscoverable(true)`.
- **Preconditions / gating:** Two-pane Settings (activity embedding enabled). Catalyst vs legacy decides which of `onActivityCreated` (`:106`) or `onStart` (`:133`) is live. The cherry-picks cover legacy only and `0ca0778` covers both.
- **Impact:** BT discoverability without consent (same class as CVE-2026-28629).
- **Fix assessment:** Uses `SettingsActivity.getInitialCallingPackage()` (`SettingsActivity.java@0ca0778b8:476-484`). That returns the real caller unless the caller is Settings, in which case it reads `EXTRA_INITIAL_CALLING_PACKAGE`.
  - `tryStartMultiPaneDeepLink` overwrites that extra with the real caller (`EmbeddedDeepLinkUtils.kt:44-47`), so an attacker cannot inject it through the normal route.
  - Leads:
    - (low) If `getCallingAppPackageName` returns null or empty for the original caller, `getInitialCallingPackage` falls back to `callingPackage` = Settings, which is trusted.
    - (low) `SettingsHomepageActivity` copies all of the trampoline intent's extras into the target (`replaceExtras`, `:598`). Any trampoline entry that does not go through `tryStartMultiPaneDeepLink` would forward a caller-supplied `initial_calling_package`. `DeepLinkHomepageActivity` itself is gated by `LAUNCH_MULTI_PANE_SETTINGS_DEEP_LINK` (`signature|preinstalled`, framework manifest `:8269-8271`), so third-party reach there is unlikely.
    - (medium) Other fragments that trust `getCallingAppPackageName(activityToken)` equal to Settings are a variant class worth grepping (`git grep getCallingAppPackageName -- src`; I aborted this because the blob fetch was slow).
- **Verification notes:** `atest BluetoothDashboardFragmentTest BluetoothDashboardFragmentVulnerabilityTest`. The new test only exercises `isAlwaysDiscoverable` with fixed strings and does not cover the trampoline.

### CVE-2026-49886 — Bouncer success attributed to the *currently selected* user, not the user whose credential was checked (EoP physical, High; SystemUI)

- **Fix mapping:** confirmed. frameworks/base `df421d51e635`, under `packages/SystemUI/src/.../`:
  - `authentication/data/repository/AuthenticationRepository.kt`
  - `authentication/domain/interactor/AuthenticationInteractor.kt`
  - `authentication/shared/model/{AuthenticationResultModel,UserAuthResult}.kt`
  - `bouncer/domain/interactor/BouncerInteractor.kt`
  - `bouncer/ui/viewmodel/BouncerContainerViewModel.kt`
  - `deviceentry/domain/interactor/DeviceUnlockedInteractor.kt`
  - plus fakes and tests.
- **Root cause (race / TOCTOU):**
  - `checkCredential` reads `selectedUserId` when it starts (`AuthenticationRepository.kt@df421d51e635^:401`). The result listeners carry only a Boolean (`AuthenticationInteractor.kt@^:280-294, 315, 436-437`).
  - Consumers re-read the selected user when the result arrives:
    - `BouncerContainerViewModel.kt@^:41-42` calls `notifyKeyguardAuthenticatedPrimaryAuth(selectedUserInteractor.getSelectedUserId())`.
    - `DeviceUnlockedInteractor.kt@^:200` (`onUnlockFromBouncer = onAuthenticationResult.filter { it }`) → `:222` marks the device unlocked with `BouncerInput`.
  - Success reporting (`userPresent`, `reportSuccessfulPasswordAttempt`, lockout) also used the *current* `selectedUserId` (`AuthenticationRepository.kt@^:425-456`).
  - If the selected user changes while the credential check runs on the background dispatcher, a correct credential for user A is reported as a successful primary auth for user B.
- **Entry point(s):** Physical lock-screen bouncer (PIN/pattern/password) combined with a user switch during the check window.
- **Attacker model / scenario (descriptive):** Multi-user device. The attacker has physical access and knows the credential of *one* user (their own secondary user, or similar). They also need a way to change the selected user while that credential is being verified: a user switch started from the lock screen or a concurrent switch. The result is then applied to the newly selected victim user. Work-profile challenge is a different path (not this bouncer) *(inference)*.
- **Reach path:**
  1. Bouncer view-model `authenticate`.
  2. `AuthenticationInteractor.authenticate` (`:253`).
  3. `AuthenticationRepository.checkCredential` (`:401`, user A).
  4. `onEarlyMatched` → `notifyOnAuthResultListeners(true)` (`:284`).
  5. `BouncerContainerViewModel` (`:41-42`, user B) / `DeviceUnlockedInteractor` (`:200, :222`).
  6. Keyguard dismissed / device marked unlocked.
- **Preconditions / gating:**
  - `DeviceUnlockedInteractor` only activates with `SceneContainerFlag` (`DeviceUnlockedInteractor.kt:497`).
  - `BouncerContainerViewModel` is the Compose bouncer container. Which flag combination ships on QPR2 is unknown.
  - Whether the legacy `notifyKeyguardAuthenticatedPrimaryAuth(userId)` consumer (`PrimaryBouncerInteractor.kt:294-296` → repository → `KeyguardSecurityContainerController` finish path) re-validates `targetUserId` against the current user was not traced. That determines exploitability on the non-scene path.
  - Needs multiple users and lock-screen user switching enabled.
- **Impact:** Keyguard bypass into another user's session (physical EoP).
- **Fix assessment:** Carries `userId` from the check through to all listed consumers. `DeviceUnlockedInteractor` additionally filters `userId == selected`. `BouncerContainerViewModel` now dismisses *for the authenticated user*, and relies on downstream logic rejecting a mismatched user.
  - Leads:
    - (medium) Confirm that the legacy keyguard-authenticated consumer rejects `targetUserId != currentUser`.
    - (low-medium) Other `selectedUserId` re-reads after async work in `AuthenticationRepository` (e.g. `getPinLength:411`, `lockoutEndTime:371`) are not security-relevant on their own.
- **Verification notes:** `atest AuthenticationInteractorTest DeviceUnlockedInteractorTest AuthenticationRepositoryTest PasswordBouncerViewModelTest PatternBouncerViewModelTest PinBouncerViewModelTest`. The fake adds `checkCredentialUserIdOverride` to simulate the race. Post-fix, a success for a non-selected user does not produce `BouncerInput` unlock.

### CVE-2026-55259 — Stale biometric unlock state replayed after user switch (EoP physical, High; SystemUI)

- **Fix mapping:** confirmed. frameworks/base `f1a38326f4ef`: `BiometricUnlockModel.kt`, `DeviceUnlockSource.kt`, `DeviceUnlockedInteractor.kt`, `DeviceEntryInteractor.kt`, `KeyguardRepository.kt`, `BiometricUnlockInteractor.kt`, `BiometricUnlockController.java`, `KeyguardBypassController.kt`, `LegacyActivityStarterInternalImpl.kt`, plus many tests.
- **Root cause:**
  - `KeyguardRepository._biometricUnlockState` is a `StateFlow<BiometricUnlockModel(mode, source)>` with no user identity (`KeyguardRepository.kt@^:~556-566`).
  - `DeviceUnlockedInteractor.deviceUnlockSource` maps it to an unlock source (`DeviceUnlockedInteractor.kt@f1a38326f4ef^:215-220`).
  - `onActivated` uses `combine(authenticationMethod, isKeyguardEnabled).collectLatest { … handleLockAndUnlockEvents() }` (`:261-286`). When the auth method changes, for example on switching to a user with a different method (PIN vs pattern, as the commit repro requires), collection restarts. The `StateFlow` then **replays its last value**: user A's `FaceWithoutBypass` / face/fingerprint unlock. `handleUnlockEvents` (`:336-341`) sets `DeviceUnlockStatus(true, …)` for user B.
  - `BiometricUnlockController` did not reset the mode on `onUserSwitching`.
- **Entry point(s):** Physical lock screen: face auth (non-bypass) as user A, then a user switch from Quick Settings while locked.
- **Attacker model / scenario (descriptive):** Multi-user device where both users enrolled face and use different primary auth types. Someone who can pass user A's face auth (user A themselves, or the attacker *is* user A) switches to user B from QS on the lock screen. B is treated as unlocked. Physical access is required.
- **Reach path:**
  1. `BiometricUnlockController.onBiometricUnlocked` → `startWakeAndUnlock(MODE_NONE_UNLOCKED, FACE)` (scene path, diff hunk `@@ -489`).
  2. `BiometricUnlockInteractor.setBiometricUnlockState`.
  3. User switch → `authenticationMethod` emits → `collectLatest` restarts (`DeviceUnlockedInteractor.kt:266, 285`).
  4. `deviceUnlockSource` re-collects `unlockState` (`:216-220`).
  5. `handleUnlockEvents` (`:338-340`).
- **Preconditions / gating:** `SceneContainerFlag` must be enabled (`DeviceUnlockedInteractor.Activator.start`, `:497`). Shipping status on QPR2 is unknown; the issue only exists on scene-container builds. Needs multiple users, face enrolled for both, and differing auth methods.
- **Impact:** Lock-screen bypass into another user's profile.
- **Fix assessment:** `userId` is now part of the model and the unlock source. `DeviceUnlockedInteractor` filters on `selectedUserId == it.userId`, and `resetMode()` runs on `onUserSwitching`.
  - Leads:
    - (medium) The same "StateFlow replay after `collectLatest` restart" pattern may affect other merged sources. `trustInteractor.isTrusted.filter{it}` (`:221`): if `isTrusted` is a user-agnostic StateFlow, a trust-agent "trusted" state from user A could replay for B. Worth checking `TrustRepository` user scoping.
    - (low) `LegacyActivityStarterInternalImpl` passes `userId = -1`. That would be filtered out by the new check if it ever reached the scene path; the comment says it is legacy-only.
- **Verification notes:** `atest BiometricUnlockControllerTest SystemUITests`. `DeviceUnlockedInteractorTest` gained user-switch cases. The repro is described in the commit message (two users, face plus different credentials, QS user switch).

### CVE-2026-59035 — `PROCESS_CALLLOG_INFO` undeclared, so the call-log broadcast is unprotected (ID, High; Telecom / frameworks/base)

- **Fix mapping:** confirmed (Bug 517783644).
  - Telecom `b22faf7ea0c0`: re-declares the permission in `AndroidManifest.xml` and `shim/AndroidManifest.xml`. **Reverted** by `876aa37c` ("This security patch causes issues for OEMs", 2026-07-22; merge `97ef72b8`). It is not in effect at the QPR2 HEAD.
  - frameworks/base `160f091ba15e`: declares `android.permission.PROCESS_CALLLOG_INFO` (`signature|privileged`) in `core/res/AndroidManifest.xml`. Present at HEAD, `core/res/AndroidManifest.xml:1664`.
  - Permission module `2230da117fca`: updates the CTS `PermissionPolicyTest` expected manifest.
- **Root cause:**
  - Telecom `CallLogManager.sendAddCallBroadcast` (`CallLogManager.java@HEAD:720-725`; constants `:119-124`) sends the implicit broadcast `com.android.server.telecom.intent.action.CALLS_ADD_ENTRY` with extras `callType` and `duration`. Its receiverPermission is `android.permission.PROCESS_CALLLOG_INFO`. It is called for every logged call (`:491`).
  - Telecom commit `a5604f73` ("Remove obsolete Telecom permissions from AndroidManifest", 2025-10-29, Bug 451193195) deleted the `<permission>` declarations for `BROADCAST_CALLLOG_INFO` and `PROCESS_CALLLOG_INFO` (previously `signature|system`) while the sender still used the permission. `git tag --contains a5604f73` gives `android-17.0.0_r2` first. **This regression is Android 17–only (high confidence for the Telecom side).**
- **Entry point(s):** A runtime-registered `BroadcastReceiver` for `com.android.server.telecom.intent.action.CALLS_ADD_ENTRY`. The action is a protected broadcast (`core/res/AndroidManifest.xml@HEAD:591`), so only the system can *send* it. Manifest receivers would not get it under implicit-broadcast limits *(inference)*.
- **Attacker model:** Installed app. The commit message says "any third-party app … without requiring any permissions". Mechanism *(inference, medium)*: with the permission undeclared, an app can declare `android.permission.PROCESS_CALLLOG_INFO` itself at a weak protection level and request it, which satisfies the receiver-permission check. A human should confirm whether PackageManager still allows a third-party app to define a permission in the `android.` namespace that the platform does not define. If it does not, the reachable attacker set is narrower than the commit message claims.
- **Reach path:** Call ends → `CallLogManager` logs the call (`:491`) → `sendAddCallBroadcast` (`:720-724`) → `sendBroadcast(intent, PROCESS_CALLLOG_INFO)` → the attacker's receiver.
- **Preconditions / gating:** None beyond the install. Device must make or receive calls (telephony or VoIP through Telecom).
- **Impact:** Information disclosure: a stream of call type (incoming/outgoing/missed/…) and call duration for every call, without `READ_CALL_LOG`. No numbers are included in the extras.
- **Fix assessment:** On QPR2, the framework declaration restores protection. The Telecom-side declaration was reverted to avoid a duplicate-definition conflict.
  - Leads:
    - (medium) Devices that take a **Telecom mainline/APEX update** but not the platform (`core/res`) update stay vulnerable on A17 builds that include `a5604f73`. Conversely, OEMs who cherry-picked `b22faf7e` before the revert now declare the permission twice.
    - (low-medium) `BROADCAST_CALLLOG_INFO` was removed in the same commit. Check whether anything still enforces it (sender-side `uses-permission`) and whether that has a similar gap.
    - (medium) A general variant hunt is worthwhile: other permissions removed by `a5604f73` that are still referenced by send/enforce calls in Telecom.
- **Verification notes:** `atest android.permissionpolicy.cts.PermissionPolicyTest#platformPermissionPolicyIsUnaltered`. The framework commit says "Manually verified that the exploit is patched". Observable: post-fix, `PackageManager.getPermissionInfo("android.permission.PROCESS_CALLLOG_INFO")` resolves to package `android` with `signature|privileged`.

### CVE-2026-59060 (candidate) — Embedded Photopicker session can be opened while the device is locked (ID physical, High; MediaProvider/Photopicker)

- **Fix mapping:** candidate (index confidence: medium). MediaProvider `990b54ea400a`: `photopicker/src/com/android/photopicker/core/embedded/Session.kt` adds a `KeyguardManager.isKeyguardLocked` check in `init`. KDoc changes in `EmbeddedPhotopickerImpl.kt` and `EmbeddedService.kt`, and new cases in `SessionTest.kt`.
  - **Fit judgement:** The NVD text ("In init of Session.kt … logic error … physical information disclosure") matches this commit precisely: it changes `Session.kt`'s `init` and concerns the lock screen. That points to physical access. The commit's `Bug: 555738503` differs from the bulletin's 555183907 (close numbers, so possibly a duplicate or parent bug). No other MediaProvider commit in the clone mentions keyguard/locked for Session. **I assess the mapping as likely correct (medium-high).**
- **Root cause:** `Session.init` (`Session.kt@990b54ea^:260-264` onward; class at `:148-163`) builds the `SurfaceControlViewHost` and ComposeView that render the user's photo library into the client's surface. It never checks keyguard state.
- **Entry point(s):**
  - Exported service in the Photopicker APK (`photopicker/AndroidManifest.xml@990b54ea^:136-141`): `com.android.photopicker.core.embedded.EmbeddedService`, `exported="true"`, no permission, action `com.android.photopicker.core.embedded.EmbeddedService.BIND`.
  - Clients use the public `EmbeddedPhotoPickerProvider.openSession(...)`, which reaches `EmbeddedPhotopickerImpl.openSession` (`EmbeddedPhotopickerImpl.kt:68`, caller uid at `:86`) and then `EmbeddedService.buildSession` (`EmbeddedService.kt:125-137`). The service needs the embedded-photopicker flag (`EmbeddedService.kt:46, 83-88`).
- **Attacker model / scenario (descriptive, inference):** An app that can show an activity over the keyguard (`showWhenLocked`, or a lock-screen-capable surface) and embeds the photopicker. Someone with physical access to the locked device can then browse the owner's photos/videos, and possibly select them, which grants URIs to the app. Physical access is required, matching NVD's "physical".
- **Reach path:** Client `openSession` → `EmbeddedPhotopickerImpl.openSession` (`:68-86`) → `EmbeddedService.buildSession` (`:125-137`) → `Session.<init>` (`:260+`) renders media into the client surface.
- **Preconditions / gating:** Embedded Photopicker enabled (U+, `@RequiresApi(UPSIDE_DOWN_CAKE)`, `Session.kt:147`, plus a feature flag). The device must be locked while a lock-screen-visible client activity exists. Photopicker is a mainline module (MediaProvider), so the fix may ship through module updates.
- **Impact:** Physical information disclosure of the locked user's media.
- **Fix assessment:** **Partial (medium).** The check runs once at session creation. A session opened while unlocked keeps rendering if the device then locks while the client activity stays visible (`showWhenLocked`). I found no keyguard listener in this commit. The TODO references b/558732296. Also check `notifyVisibilityChanged` / `notifyResized` and URI grants on selection while locked.
- **Verification notes:** `atest SessionTest` (`testSession_whenKeyguardLockedOnInit_throwsAndNotifiesError`, `..._handlesRemoteExceptionAndMarksInactive`). Post-fix, `onSessionError(IllegalStateException("Cannot open EmbeddedPhotoPickerSession when device is locked."))` is delivered and no surface is returned.
