# Group 05: connectivity (Wi-Fi, Bluetooth, NFC, IKE/EAP)

These are initial triage notes. Code was read from the blobless QPR2 clones (`platform_packages_modules_{Wifi,Bluetooth,Nfc,IPsec}`, plus targeted reads of `platform_frameworks_base`). Pre-fix line numbers refer to `<sha>^` unless noted. Statements marked *(inference)* are not backed directly by code I read. All four modules are Mainline modules, so the fixes ship to older platforms through module trains unless they are SDK-gated. I did not query Gitiles for backports to A14–A16. The only evidence in the clones is the `udc-dev`/`udc-qpr-dev` merges for the LOHS fix (6dd37bda).

| CVE | Component | Entry point | Attacker prereq | Reach conf. | Fix complete? |
|---|---|---|---|---|---|
| CVE-2026-55291 | Wi-Fi Aware `PairingConfigManager` | `IWifiAwareManager.removePairedDevice(pkg, alias)` and the NAN pairing setup that stores an NPKSA under an app-chosen alias | App with ACCESS_WIFI_STATE + CHANGE_WIFI_STATE (normal). Overwriting another app's entry also needs a peer device to pair with | High (delete) / Medium (overwrite) | Yes. Small migration ambiguity |
| CVE-2026-55293 | Wi-Fi Aware `WifiAwareDataPathStateManager` | `ConnectivityManager.requestNetwork(WifiAwareNetworkSpecifier)` as an OOB or any-peer responder, then a peer's NDP request over the air | App able to attach to Aware (ACCESS/CHANGE_WIFI_STATE), plus a nearby peer initiating an NDP to the victim | Medium | **No.** Follow-ups 9e1034dc / 1ac78bb4 / 78de6cb2 (Aug–Sep) fix sibling cross-UID merging and OOB sessionId spoofing |
| CVE-2026-58849 / -58851 | `WifiServiceImpl` legacy targetSdk exemptions | `IWifiManager.addOrUpdatePasspointConfiguration` (targetSdk<R). For the ID part: `getConfiguredNetworks`, `addOrUpdateNetwork`, `removeNetwork`, `enable/disableNetwork`, `disconnect/reconnect/reassociate` (targetSdk<Q) | Sideloaded app targeting an old SDK (23..29) with CHANGE_WIFI_STATE (+ location for `getConfiguredNetworks`) | High | Yes for the 9 methods. `setWifiEnabled` keeps its <Q path (by design, dialog) |
| CVE-2026-58861 | `WifiServiceImpl.acquireWifiLock` | `IWifiManager.acquireWifiLock(binder, mode, tag, ws, pkg, extras)` with an arbitrary `WorkSource` | App with WAKE_LOCK (normal) | High | Only on SDK ≥ C (Android 17). The Mainline module on A14–A16 keeps the old behaviour |
| CVE-2026-58833 | Wi-Fi enterprise keystore (`WifiKeyStore.removeKeys`) | `WifiManager.addNetworkSuggestions` / `removeNetworkSuggestions` with a forged `WifiEnterpriseConfig` (app-installed flags + chosen CA/client aliases) | App with CHANGE_WIFI_STATE (normal) | High | **Partial.** Only the suggestion path is sanitized. The saved-network path (`WifiConfigManager` → `copyFrom`) still carries caller flags |
| CVE-2026-58932 (candidate) | LOHS / SoftAP config validation | `IWifiManager.startLocalOnlyHotspot(cb, pkg, feat, customConfig{BSSID}, …)` | Foreground app with NEARBY_WIFI_DEVICES | Medium | Candidate 9ea6555e is a **weak fit**. 6dd37bda (same LOHS-BSSID bug family, `EXEMPT CVE_FIX`) fits the NVD text better |
| CVE-2026-58896 | BT SMP P-256 (`p_256_multprecision.cc`) | Over the air: LE Secure Connections *Pairing Public Key* PDU → `ECC_ValidatePoint` / `smp_compute_dhkey` | BLE device in radio range taking part in an LE SC pairing (as initiator or responder). The code is reached before user confirmation | Medium (code reach) / Low (practical key compromise) | Yes |
| CVE-2026-58981 | BT BR/EDR security manager (`btm_sec_auth_timer_timeout`) | Over the air: incoming L2CAP connect to a secured PSM, plus peer-initiated SSP Just Works within the deferred-auth window | BR/EDR device in range, phone connectable, flag `trigger_sec_proc_on_inc_access_req` on, race won | Low-Medium | Yes for the timer path |
| CVE-2026-28661 | BT LE scan `ScanController.onTrackAdvFoundLost` | `BluetoothLeScanner.startScan(filters, settings{CALLBACK_TYPE_FIRST_MATCH/MATCH_LOST}, cb/PendingIntent)` | App with BLUETOOTH_SCAN but no location (or `neverForLocation` for the denylist bypass). Controller must support filter offload / on-found-lost | High (HW-dependent) | Yes for this path. The full-batch path still skips the location denylist (lead) |
| CVE-2026-59030 | NFC `HostEmulationManager` | `INfcCardEmulation.setPreferredService` (CardEmulation API), called twice in quick succession (bind race) | App with NFC (normal) + its own HostApduService + a resumed activity | Medium | Yes (dedupe). The commit message overstates the change |
| CVE-2026-58983 / -58982 (cand.) | IKE/EAP `EapTtlsConfig.isEapOnlySafeMethod` | Over the network: a MITM against an IKEv2 session built with `IKE_OPTION_EAP_ONLY_AUTH` + EAP-TTLS (null or CA trust anchor) | On-path network attacker (Wi-Fi/LAN/ISP). With a null CA, needs any publicly trusted (or user-installed) TLS cert | Medium | Yes. Edge: v1/no-basicConstraints CA treated as a "leaf" |
| CVE-2026-58897 | unknown (no diff) | — | — | — | — |

Process note: one early `git grep` on the Wi-Fi clone set off git's background auto-pack ("Auto packing the repository in background"). This was not intended. Every command after it ran with `-c gc.auto=0 -c maintenance.auto=false`. No checkout or explicit gc was run.

---

## Wi-Fi

### CVE-2026-55291 — Aware pairing credentials not namespaced by package (EoP, High; packages/modules/Wifi)

- **Fix mapping:** 7bcca26746bd. Confirmed (Bug 515051819). Files: `service/java/com/android/server/wifi/aware/PairingConfigManager.java`, `WifiAwareStateManager.java`, and the matching tests.
- **Root cause:** `PairingConfigManager` keeps three maps. `mPerAppPairedAliasMap` (package → aliases) is per-app. `mAliasToNikMap` (alias → peer NIK) and `mAliasToSecurityInfoMap` (alias → NPKSA = NPK, NIKs, AKM, cipher) are keyed **only by the app-supplied alias string**:
  - `PairingConfigManager.java@7bcca^:226-227`: `addPairedDeviceSecurityAssociation(pkg, alias, info)` writes `mAliasToNikMap.put(alias, …)` and `mAliasToSecurityInfoMap.put(alias, info)`. This overwrites any other package's entry with the same alias.
  - `:253-255`: `removePairedDevice(pkg, alias)` removes `alias` from both global maps whether or not `alias` belongs to `pkg`.
  - `:235-243`: `removePackage(pkg)` also removes every alias of the uninstalled package from the global maps, which collaterally drops another app's entry with the same alias.
  - `:211-213`: `getSecurityInfoPairedDevice(alias)` has no package dimension. `:187` `checkMatchAlias` reads the NIK by alias only.
  - Secondary issue (same commit): `PairingSecurityAssociationInfo.toString()` hex-dumps NPK/NIKs (`:101-107`), and `WifiAwareStateManager.java@7bcca^:6061` logs it unconditionally (`Log.v`). Reading those logs needs READ_LOGS/bugreport, so this is a minor ID.
- **Entry point(s):**
  - Delete: `IWifiAwareManager.removePairedDevice(String callingPackage, String alias)`. Service `wifiaware`, `WifiAwareServiceImpl.java@7bcca^:267-275`. It checks `checkPackage(uid, callingPackage)` and `enforceChangePermission()` only.
  - Overwrite: `initiateNanPairingSetupRequest` / `responseNanPairingSetupRequest(…, pairingDeviceAlias, …)` (`WifiAwareServiceImpl.java@7bcca^:762-789, 791-…`). These check ACCESS + CHANGE_WIFI_STATE and client validity. The alias is free text from the app.
- **Attacker model:** an installed app with ACCESS_WIFI_STATE + CHANGE_WIFI_STATE (normal permissions) on a device whose Aware HAL supports pairing (`isAwarePairingSupported`). It has to know or guess the victim's alias (app-chosen string, often a constant *(inference)*). Overwriting also needs a completed NAN pairing, so the attacker controls a peer device. Deleting needs nothing else. No user interaction.
- **Reach path (overwrite → use):** pairing completes → `WifiAwareStateManager.onPairingSecurityAssociationReceivedLocal` (`@7bcca^:6041`) → `:6059` `addPairedDeviceSecurityAssociation(client.getCallingPackage(), info.mAlias, npksa)` → `PairingConfigManager:226-227` (global put). Later the victim app's discovery match → `onMatchLocal` (`:5782`) → `getPairedDeviceAlias(victimPkg, …)` (`:5808`; per-package alias set, but NIK looked up globally at PCM `:187`) → `:5834` `getSecurityInfoPairedDevice(alias)` → `initiateNanPairingVerificationRequest(…, securityInfo.mNpk, …)`. The responder side is the same: `onPairingRequestReceivedLocal` `:5968-5972`.
- **Preconditions / gating:** Aware pairing support in HW/HAL (Android 14+ feature). The victim must use pairing verification with a cached alias. Affected versions: probably every release since NAN pairing landed (U) *(inference)*. Backports: unknown.
- **Impact:**
  - Delete: DoS of another app's persistent paired-device credentials. It forces re-pairing, possibly with user interaction in the victim app.
  - Overwrite: the victim app's "paired device" verification would use the attacker-installed NIK/NPK. The NIK check (`checkMatchAlias`) would then recognise the *attacker's* peer as the victim's previously paired device, and verification would succeed with the attacker's NPK. The result is peer impersonation inside the victim app's Aware session *(inference; the end-to-end flow was not traced through the HAL)*.
  - Logging: NPK exposure to anyone with log access.
- **Fix assessment:** keys become `pkg + ":" + alias` (`getCompositeKey`), and all lookups now pass the package. That closes the root cause. Leads:
  - (low) `migrateLegacyKeysIfNeeded` → `findPackageForAlias` returns the *first* package whose set contains the alias. If two apps used the same alias before the update, the single legacy entry is attributed to one of them (possibly the attacker's), and the other loses it. This is a one-time migration ambiguity.
  - (low) The composite key uses `:` as separator, and package names can't contain `:`, so a collision needs an alias-side trick only. Not exploitable as far as I can see.
  - (low) `removePairedDevicePrivileged` path (NETWORK_SETTINGS) is fine.
- **Verification notes:** `PairingConfigManagerTest#testPackageIsolation` and `#testLegacyKeyMigration`. Observable change: after the fix, `removePairedDevice` from package B no longer removes package A's same-named alias, and `toString()` prints `<redacted>`.

### CVE-2026-55293 — Aware responder pubSubId wildcard lets other apps capture NDP requests (EoP, High; packages/modules/Wifi)

- **Fix mapping:** 9ce407f91b56. Confirmed (Bug 515051667). File: `service/java/com/android/server/wifi/aware/WifiAwareDataPathStateManager.java` (+ test).
- **Root cause:** three issues, all in `WifiAwareDataPathStateManager.java@9ce407f^`:
  1. `:474` `if (requestInfo.pubSubId != 0 && requestInfo.pubSubId != pubSubId) continue;`. A cached responder request with `pubSubId == 0` matches an incoming NDP request for *any* discovery session.
  2. `processNetworkSpecifier` (`:1562`) sets `pubSubId` only for `NETWORK_SPECIFIER_TYPE_IB` (`:1663-1664`). OOB and IB_ANY_PEER responders keep `pubSubId = 0` (`:1566`, stored at `:1713`), so they act as wildcards.
  3. `CanonicalConnectionInfo.matches` (`:1764-1767`) compares `sessionId` only when `securityConfig != null`. Open (unencrypted) requests from different discovery sessions with the same peer MAC are treated as "the same connection" and merged by `getNetworkRequestByCanonicalDescriptor` (`:229-242`, used at `:1064`, which calls `updateToSupportNewRequest`).
- **Entry point(s):**
  - Local: `ConnectivityManager.requestNetwork()` with a `WifiAwareNetworkSpecifier` built through `WifiAwareNetworkSpecifier.Builder` or the OOB `WifiAwareSession.createNetworkSpecifierOpen/Passphrase(role=RESPONDER, peerMac=null)`. This reaches `WifiAwareNetworkFactory.acceptRequest` (`:1052`).
  - Over the air: a peer's NDP request indication → `WifiAwareNativeCallback.eventDataPathRequest` (`WifiAwareNativeCallback.java@9ce407f^:386`) → `WifiAwareStateManager.onDataPathRequestNotification` (`:2298`) → `onDataPathRequestLocal` (`:6243-6245`) → `onDataPathRequest` (`:421`).
- **Attacker model:** an installed app that can attach to Aware. `connect()` needs ACCESS + CHANGE_WIFI_STATE (`WifiAwareServiceImpl.java@7bcca^:349-350`). Location/Nearby is needed only for identity callbacks or discovery. The app registers an OOB/any-peer *responder* network request. A victim app runs an in-band publish session and its peer initiates an NDP. A remote peer is needed, but it is the *victim's* legitimate peer. No user interaction.
- **Reach path:** peer NDP request → `onDataPathRequest(pubSubId=X, mac, ndpId…)` (`:421`) → loop `:462-497`. The attacker's entry (pubSubId 0) passes the `:474` check. A peer-specific OOB entry (attacker sets the peer MAC) wins immediately at `:479-484`, and an any-peer entry is a fallback at `:488-496`. Then `respondToDataPathRequest(true, …, nnri.networkSpecifier…)` at `:528-535` accepts using the **attacker's** specifier, interface and security config.
- **Preconditions / gating:** device with Aware. The victim's peer initiates the NDP (victim is responder/publisher). Ordering in `mNetworkRequestsCache` matters for any-peer matches. Backports: unknown.
- **Impact:** the attacker app's network request is used to answer an NDP meant for another app's session. For open NDPs, the attacker gets a data path (Network object, peer IPv6) to the victim's peer and can talk to it or receive its traffic. For secured NDPs, the attacker's security config is used, so the handshake probably fails, giving DoS of the victim's data path *(inference)*. The canonical-merge bug lets one app's open request piggy-back on another app's existing NDP to the same peer MAC.
- **Fix assessment:** strict `pubSubId` equality, `pubSubId` set from the session for IB_ANY_PEER, and `sessionId` compared for open configs. This is **not complete.** Later commits on the same branch fix closely related issues:
  - `9e1034dc` (Bug 540650747, 2026-08-14) "Isolate Wi-Fi Aware network requests across UIDs". Its message says `CanonicalConnectionInfo` still lacked UID, and OOB specifiers "did not validate sessionId, allowing an unprivileged application to craft an OOB specifier with an arbitrary non-zero sessionId matching another application's active discovery session". So after 9ce407f an attacker could still merge by spoofing `sessionId`. High confidence it is a variant.
  - `1ac78bb4` (Bug 540649934): NetworkCapabilities lose requestorUid on `updateToSupportNewRequest`, letting a third-party app attach to the victim's data path.
  - `78de6cb2` (Bug 540650908, 2026-09-01): the multi-peer Aware network agent kept NOT_RESTRICTED and was not UID-scoped.
  - These are probably future-bulletin CVEs. A human should check whether all of them are in the QPR2 release tag and run the cross-UID scenarios.
- **Verification notes:** `WifiAwareDataPathStateManagerTest#testOobResponderDoesNotMatchInBandRequest` and `#testOpenRespondersDoNotMergeAcrossSessions`. Behaviour change: an OOB responder no longer answers an NDP request carrying a non-zero pubSubId.

### CVE-2026-58849 / CVE-2026-58851 — Legacy targetSdk exemptions in WifiServiceImpl (EoP + ID, High; packages/modules/Wifi)

- **Fix mapping:** 635fd723d177. Confirmed for both (commit carries Bug 515051837 and Bug 515046829). File: `service/java/com/android/server/wifi/WifiServiceImpl.java` (+ test removals).
- **Root cause:** two helpers grant pre-Q/pre-R behaviour based on the caller's declared targetSdk. `WifiServiceImpl.java@635fd72^:1710-1716` `isTargetSdkLessThanQOrPrivileged` and `:1732-1738` `isTargetSdkLessThanROrPrivileged` return true if `isTargetSdkLessThan(packageName, Q|R, uid) && !isGuestUser()`. The package is verified to belong to the UID (`checkPackage`), so this is not package spoofing. The "confused deputy" is that the system service grants deprecated privileged Wi-Fi operations to any app that simply *targets* an old SDK. Such apps are still installable outside Play: A14+ blocks only targetSdk < 23 at install *(platform behaviour, not verified in this tree)*.
  - 58849 (EoP, `addOrUpdatePasspointConfiguration`): `:5833` is the **only** use of the R helper. A legacy app can install a Passpoint profile (FQDN/realm/RCOI + credentials/CA) that auto-joins.
  - 58851 (ID; NVD names `isTargetSdkLessThanROrPrivileged`, but the ID impact clearly matches the Q helper): `getConfiguredNetworks` `:4088-4111`. With location permission (`enforceCanAccessScanResults` at `:4065`), a <Q app receives **all** saved networks (`getSavedNetworks(INVALID_UID)`, MACs masked) instead of only its own. The NVD function name for 58851 is probably imprecise. Both bug IDs sit on the same commit, so the CVE↔function split can't be resolved from code.
  - Same helper, other methods: `disconnect` `:3894`, `reconnect` `:3919`, `reassociate` `:3941`, `addOrUpdateNetwork` `:4744`, `removeNetwork` `:4877`, `enableNetwork` `:4960`, `disableNetwork` `:5027`.
- **Entry point(s):** `IWifiManager` (service `wifi`): `addOrUpdatePasspointConfiguration(config, pkg)`, `getConfiguredNetworks(pkg, feature, callerNetworksOnly=false)`, and the network-management methods above.
- **Attacker model:** a sideloaded app with targetSdk 23..28 (for <Q) or ≤29 (for <R), holding CHANGE_WIFI_STATE (normal; the appop is checked in `enforceChangePermission`). `getConfiguredNetworks` also needs fine/coarse location plus location mode on. Not a guest user. No user interaction.
- **Reach path:** `IWifiManager.Stub` → `WifiServiceImpl.addOrUpdatePasspointConfiguration` (`:5826`) → `:5833` helper → `:5835-5859` (user-restriction checks only) → PasspointManager add. `getConfiguredNetworks`: `:4055` → `:4088` → `:4104-4110` returns every saved config.
- **Preconditions / gating:** none beyond install and targetSdk. Affected: every version with these helpers *(inference)*. Backports: unknown.
- **Impact:**
  - EoP: persistently add, change, remove, enable or disable Wi-Fi networks and Passpoint profiles. That allows steering the device to an attacker AP (network MITM position) or disconnecting it.
  - ID: enumerate all saved SSIDs and enterprise identities, which is a location/history fingerprint.
- **Fix assessment:** both helpers are replaced by `isPrivilegedAdminOrSystem` (privileged/admin/system only). This closes the listed methods. Leads:
  - (medium) `setWifiEnabled` (`@635fd723:1769-1829`) keeps a `isTargetSdkLessThan(Q)` third-party path (with a user-confirmation dialog when `showDialogWhenThirdPartyAppsEnableWifi()`). This looks intentional but is the same class of exemption. Check the overlay default for the dialog.
  - (low) `addOrUpdateNetwork` still has a `<Q` check under `DISALLOW_ADD_WIFI_CONFIG` (`@635fd723:4753`). It is now dead for third-party apps.
  - (low) `WifiPermissionsUtil.checkCallersLocationPermission` still accepts COARSE for <Q (`WifiPermissionsUtil.java:410-416`). This is a weaker permission requirement for scan results, probably intentional.
- **Verification notes:** `atest WifiServiceImplTest`. The commit deletes the "…AllowedForAppsTargetingBelowQSdk" tests. Post-fix, a legacy-target third-party caller gets `false` / `-1` / an empty list with a "not allowed for uid" log.

### CVE-2026-58861 — acquireWifiLock accepts arbitrary WorkSource (EoP, High; packages/modules/Wifi)

- **Fix mapping:** a7a31e1e4813. Confirmed (Bug 515052058). File: `WifiServiceImpl.java` (+ test).
- **Root cause:** `WifiServiceImpl.java@a7a31e1^:6770-6797`. `acquireWifiLock` enforces only `WAKE_LOCK` (`:6781`) and then uses the caller-supplied `ws` whenever it is non-empty (`:6784-6785`). The sibling `updateWifiLockWorkSource` (`:6800-6808`) requires `UPDATE_DEVICE_STATS`. This is a confused deputy: the Wi-Fi service attributes the lock to UIDs chosen by the caller.
- **Entry point(s):** `IWifiManager.acquireWifiLock(IBinder, int lockMode, String tag, WorkSource ws, String pkg, Bundle extras)`. The public `WifiManager.WifiLock.setWorkSource()` + `acquire()` reaches it.
- **Attacker model:** any app with WAKE_LOCK (normal). No user interaction.
- **Reach path:** `acquireWifiLock` (`:6770`) → `validateWorkSource(updatedWs)` (`:6786`) → `WifiLockManager.acquireWifiLock(mode, tag, binder, ws)` (`WifiLockManager.java@a7a31e1^:221`) → `addLock(new WifiLock(…, ws))` (`:232`). Foreground and exemption checks run on the WorkSource UIDs: `isAnyLowLatencyAppExemptedFromForeground` (`:526-534`), `isAppExemptedFromImportance`/`isAppForeground` (`:537-560`), and the UID watch list (`:613-617`). Battery blame goes via `setBlameHiPerfWs` on the WorkSource (release side at `:766`).
- **Preconditions / gating:** none.
- **Impact:**
  - (a) Blame shifting: Wi-Fi high-perf/low-latency power use is charged to a victim UID in batterystats/statsd.
  - (b) Policy bypass: LOW_LATENCY locks are honoured only while the lock's WorkSource app is foreground (or is a CDM automotive/streaming app). A background app can name the current foreground app's or an exempt app's UID and keep low-latency (power-save disabled) mode active *(inference from the WorkSource-UID-based checks)*.
  - (c) Rate-limit/accounting evasion keyed on UID.
  - Impact is modest and largely resource/policy. "EoP" is the bulletin's label.
- **Fix assessment:** the fix applies **only when `Environment.isSdkAtLeastC()`** (Android 17+). On older platforms running the updated Wi-Fi Mainline module, the custom WorkSource is still accepted. Medium confidence that A14–A16 stay affected by design ("to avoid breaking compatibility"). Leads:
  - (low) `WifiScanningServiceImpl.computeWorkSource` (`WifiScanningServiceImpl.java@a7a31e1:811-824`) also trusts `requestedWorkSource`. That API is SystemApi/LOCATION_HARDWARE-gated, so it matters only for privileged callers.
  - (low) Commit 64120176 (Bug 515051406, "Validate the WorkSource fields used by WifiLockManager") is a related crash fix for a malformed WorkSource.
- **Verification notes:** `WifiServiceImplTest#acquireWifiLockWithCustomWorkSourceAndPermissionGranted…` and the denied variant. Post-fix (on C), a non-privileged custom WS is silently replaced by `(callingUid, pkg)` and a debug log is emitted.

### CVE-2026-58833 — App-controlled "app-installed" flags let an app delete Wi-Fi keystore entries (DoS, High; packages/modules/Wifi)

- **Fix mapping:** c1e2c3447f3d. Confirmed (Bug 515047571). Files: `framework/java/android/net/wifi/WifiEnterpriseConfig.java` (new `sanitizeCredentials()`) and `service/.../WifiNetworkSuggestionsManager.java` (call site), plus tests.
- **Root cause:** `WifiEnterpriseConfig` parcels `mIsAppInstalledDeviceKeyAndCert` / `mIsAppInstalledCaCert` (`WifiEnterpriseConfig.java@c1e2c34^:603-604` write, `:657` read). The copy constructor/`copyFrom` preserves them (`:553-555`). These flags tell `WifiKeyStore.removeKeys(config, false)` that the framework owns the aliases and may delete them (`WifiKeyStore.java@c1e2c34^:225-255`): `removeEntryFromKeyStore(clientCertAlias)` and every CA alias. An app can set arbitrary CA/client-cert alias strings and both flags to true without supplying raw certs. Only the KeyChain client alias is validated (`WifiNetworkSuggestionsManager.java@c1e2c34^:1179-1183`).
- **Entry point(s):** `WifiManager.addNetworkSuggestions(List<WifiNetworkSuggestion>)` → `IWifiManager.addNetworkSuggestions`, then `removeNetworkSuggestions` (or app uninstall or suggestion expiry) to trigger deletion.
- **Attacker model:** an installed app with CHANGE_WIFI_STATE (normal). The suggestion must pass `isMandatoryParameterSetForServerCertValidation` (CA alias + domain), which the attacker controls. The attacker needs the victim alias names. The framework derives them deterministically from SSID + key-mgmt (`WifiConfiguration.getKeyIdForCredentials`, `WifiConfiguration.java@c1e2c34^:3761-3790`), so they are guessable *(inference)*. No user interaction is needed for add/remove. Suggestions don't need user approval to be stored.
- **Reach path:** `WifiNetworkSuggestionsManager.add` → `validateNetworkSuggestions` (`:1150-1185`, no flag reset pre-fix) → stored. On removal: `removeNetworkSuggestionCache` (`:1391-1404`) → `:1403` `mWifiKeyStore.removeKeys(enterpriseConfig, false)` → `WifiKeyStore.java:228` / `:242` → `mKeyStore.deleteEntry(alias)` in the Wi-Fi (WIFI_UID) keystore namespace.
- **Preconditions / gating:** the target must have enterprise credentials installed in the Wi-Fi keystore (corporate EAP-TLS / PEAP CA, often installed by Settings or an MDM).
- **Impact:** deletion of other networks' CA certs or client keys/certs in the Wi-Fi keystore. Enterprise Wi-Fi then fails to authenticate (DoS) until an admin re-provisions. With CA removal, some configs might fall back to no server validation and become MITM-able *(inference; unverified, and newer releases reject "no CA" configs)*.
- **Fix assessment:** `sanitizeCredentials()` sets each flag true only if raw certs/keys are present. It is called for all enterprise suggestions (inside the `isEnterprise()` block, after the KeyChain alias check). **The commit message claims "both suggestions and saved configurations", but the diff touches only the suggestion path.** Saved-network path lead (medium):
  - `WifiConfigManager.mergeWithInternalWifiConfiguration` → `enterpriseConfig.copyFromExternal` (`WifiConfigManager.java@c1e2c34^:1454`) → `copyFrom` copies the flags (`WifiEnterpriseConfig.java:553-555`).
  - `removeNetworkInternal` → `removeKeys(…, false)` (`WifiConfigManager.java@c1e2c34^:2235`).
  - After 635fd723, third-party apps can't `addOrUpdateNetwork`, so this is reachable only by privileged, DO/PO, carrier or system callers. Before 635fd723, <Q legacy apps could also use it. Worth checking whether a later commit sanitizes there, or whether `WifiKeyStore.updateNetworkKeys` resets the flags.
- **Verification notes:** `WifiNetworkSuggestionsManagerTest#testAddEnterpriseNetworkSuggestionSanitizesCredentials` and `WifiEnterpriseConfigTest#testSanitizeCredentials`. Post-fix, a stored suggestion with alias-only credentials has both flags false, so removing it leaves keystore entries alone.

### CVE-2026-58932 (candidate) — "Multiple functions of WifiServiceImpl … confused deputy" (EoP, High; packages/modules/Wifi)

- **Fix mapping:** candidate 9ea6555e4228 (low-medium). **My judgement: weak fit.**
  - 9ea6555e carries **Bug 515051745**, not the CVE's 515051305. No commit in the clone mentions 515051305 (`git log --all --grep`).
  - It is a functional follow-up. It wraps `WorkSourceHelper.getRequestorWsPriority()` in `clearCallingIdentity` in `LohsSoftApTracker.start()` and `startForFirstRequestLocked()` (`WifiServiceImpl.java@9ea6555^:3164-3170, 3214-3216`). Commit 8261762a (Bug 515051807, LOHS admission race fix) had moved that evaluation onto the binder thread. There, `ActivityManager.getPackageImportance()` (`WorkSourceHelper.java:173-200`) runs under the caller's identity and can fail or under-report another app's priority. That's an availability/priority bug, not a permission bypass.
  - **A better candidate is 6dd37bda** ("Fix LOHS BSSID configuration validation bypass", same Bug 515051745, `Flag: EXEMPT CVE_FIX`, cherry-picks 416d4020/d0376fd3, merged into `udc-dev`/`udc-qpr-dev`). It touches several WifiServiceImpl functions (`validateSoftApConfiguration`, `startSoftApInternal`, `startTetheredHotspotInternal`, LOHS start) and is a classic confused deputy, which matches the NVD wording. The CVE's bug 515051305 is from the same 51505xxxx Wi-Fi batch. The bulletin may list a duplicate bug ID *(inference)*. The researcher should confirm with the bulletin's patch links if they appear.
- **Root cause (for 6dd37bda):**
  - `WifiServiceImpl.java@6dd37bda^:2409-2418` `startSoftApInternal` reads `Binder.getCallingUid()` and calls `validateSoftApConfiguration(softApConfig)` (`:2197-2205`), which uses `Binder.getCallingPid/Uid()` to decide `privileged` (Settings/SUW/NetworkStack). Only privileged callers may set a custom BSSID (`WifiApConfigStore.validateApWifiConfiguration`).
  - For LOHS, `start()` posts `startForFirstRequestLocked` to the Wi-Fi handler thread (`:3171-3173`), which calls `startSoftApInternal` (`:3211`). On that thread the "calling" identity is system_server, so validation passes for any requester.
- **Entry point(s):** `IWifiManager.startLocalOnlyHotspot(callback, pkg, featureId, customConfig, extras, isCalledFromSystemApi)` (`WifiServiceImpl.java@9ea6555^:3505`).
  - With `customConfig` on B+ from the public API (or via the SystemApi path when targetSdk ≥ T), only NEARBY_WIFI_DEVICES is enforced (`:3516-3554`).
  - The app must be foreground (`:3574-3577`).
- **Attacker model:** a foreground app with NEARBY_WIFI_DEVICES (runtime), targetSdk ≥ T. For the BSSID to survive into the generated config, the config must be "exclusive". With `publicBandsForLohs` on, that needs priority ≥ SYSTEM; otherwise any custom config is exclusive (`:3216-3223`). With the flag on, a third-party BSSID is dropped in `generateLocalOnlyHotspotConfig` (`WifiApConfigStore.java@9ea6555^:576-590`). Reach is therefore flag-dependent. Medium confidence.
- **Reach path:** `startLocalOnlyHotspot` → `LohsSoftApTracker.start` (`:3128`) → post → `startForFirstRequestLocked` (`:3191`) → `generateLocalOnlyHotspotConfig(customConfig, isExclusive)` → `startSoftApInternal` (`:2409`) → `validateSoftApConfiguration` with system identity → pass.
- **Impact:** a third-party app brings up a soft AP with an attacker-chosen BSSID, for example cloning a nearby AP's BSSID (evil-twin aid, tracking/spoofing). Other privileged-only SoftApConfiguration fields gated by the same `privileged` boolean are also bypassed. Check `validateApWifiConfiguration` for the full list (lead, medium).
- **Fix assessment:** 6dd37bda passes the original uid/pid into `validateSoftApConfigurationInternal`. 9ea6555e restores correct priority evaluation after 8261762a. Lead (low-medium): LOHS `uid`/`pid` now come from `request.getWorkSource().getUid(0)` and `request.getPid()`. `checkNetworkSettingsPermission(pid, uid)` with a stale pid (requestor died and pid reused) is a corner case.
- **Verification notes:** 6dd37bda adds `WifiServiceImplTest#testCustomLohs_BssidValidationFailsForUnprivilegedCaller`. 9ea6555e cites CTS `WifiManagerTest#testStartLocalOnlyHotspotWithBssidFailsWithoutPermission`. Post-fix, LOHS with a BSSID from an unprivileged app fails with a generic error.

---

## Bluetooth

### CVE-2026-58896 — P-256 fast reduction borrow bug (EoP, High; NVD 9.8 remote; packages/modules/Bluetooth)

- **Fix mapping:** 6ef8b4bf6a79. Confirmed (Bug 522373484). Files: `system/stack/smp/p_256_multprecision.cc` and the test `system/stack/test/stack_smp_test.cc`.
- **Root cause:** in `multiprecision_fast_mod_P256` (`p_256_multprecision.cc@6ef8b4b^:241`), the NIST P-256 fast reduction accumulates a signed carry `U` per limb. When `U` is negative, the code subtracts `UU = -U` from the next limb. On underflow it set `U = (a[i] < UU)`, a **+1 carry instead of a −1 borrow**, at `:314, :331, :348, :373, :396, :417, :440`. For some inputs the result is off by 2·2^(32k), so the modular product/square is wrong. Every `multiprecision_mersenns_mult_mod`/`squa_mod` (`:157-167`) goes through this function.
- **Which protocol uses it:**
  - The host's SMP implementation of **LE Secure Connections**. `ECC_ValidatePoint` (`p_256_ecc_pp.cc@6ef8b4b^:251-269`) checks y² = x³ − 3x + b with `mersenns_squa/mult_mod`.
  - `ECC_PointMult_Bin_NAF` (`:202`) computes the local public key (`smp_keys.cc@6ef8b4b^:716`) and the **DHKey** (`smp_compute_dhkey`, `:742-754`).
  - BR/EDR SSP P-192/P-256 ECDH runs in the controller, not this code. I found no other host caller in `system/stack` (grep of `ECC_*`). Cross-transport key derivation doesn't use ECDH. So the exposure is LE SC pairing (and LE SC OOB).
- **Entry point(s) (over the air):** the SMP *Pairing Public Key* PDU from the peer → `smp_process_pairing_public_key` (`smp_act.cc@6ef8b4b^:753-789`) → `ECC_ValidatePoint(pt)` (`:780`). The peer key is later used in `smp_compute_dhkey` (`smp_keys.cc:752`).
- **Attacker model / reachability:**
  - *Over the air:* an attacker device within BLE range that is in an LE SC pairing with the phone. Either the phone initiates pairing or connects to the attacker, or the attacker connects to a connectable phone (phone advertising connectably) and requests or causes pairing.
  - The public-key exchange (Phase 2 start) happens **before** the user-confirmation step of Just Works / Numeric Comparison / Passkey, so the validation code runs with no user action beyond whatever started the connection *(inference from the SMP state flow; the consent/IO-cap request handling in btif was not traced)*.
  - Completing a bond normally still needs whatever consent the association model requires.
  - *Local-app reachability:* none directly. An app can only cause pairing attempts (`createBond`, BLUETOOTH_CONNECT), which doesn't control the peer key.
- **Reach path:** L2CAP SMP CID → `smp_data_received` → SMP state machine → `smp_process_pairing_public_key` (`smp_act.cc:753`) → `ECC_ValidatePoint` (`p_256_ecc_pp.cc:251`) → `multiprecision_mersenns_squa_mod` → `multiprecision_fast_mod_P256` (`p_256_multprecision.cc:241`). The DHKey path is `smp_compute_dhkey` (`smp_keys.cc:742`) → `ECC_PointMult_Bin_NAF` → same reduction.
- **Impact (conceptual):**
  - The added unit test is an **off-curve point (lower 128 bits of x zeroed) that the buggy `ECC_ValidatePoint` accepted**. So public-key validation, the defence against invalid-curve attacks (cf. CVE-2018-5383, "fixed-coordinate invalid curve"), can be bypassed for some crafted inputs.
  - With an accepted invalid point, d·Q is computed on a different curve that may have small-order subgroups. A peer (or a MITM between two devices) could then make the DHKey fall into a small predictable set, complete the DHKey-check (Ea/Eb) and pairing, and end up with known LTK material. That means a silent MITM of an LE SC pairing or a spoofed bond, giving access to HID/GATT profiles as a trusted device.
  - Separately, wrong arithmetic on valid inputs could cause sporadic pairing failures (DoS/interop).
  - Caveats: this needs points that pass the *buggy* check **and** lie on a weak curve. The test shows only that one invalid point passes, not that useful weak points exist. Local private keys are fresh per pairing (`smp_create_private_key`, `smp_keys.cc:592-637`), so key-recovery-style invalid-curve attacks across sessions don't apply. One exception: **OOB mode reuses `saved_local_oob_data.private_key_used`** across attempts until the OOB data expires (`smp_keys.cc:597-610`). That is a narrow static-key window to examine.
  - Practical exploitation confidence: low. Code reach: medium.
- **Preconditions / gating:** Bluetooth on. LE SC pairing (default for modern peers). The code appears long-standing (history in this clone starts at a 2024 reformat). Older releases are likely affected *(inference)*. Backports: unknown.
- **Fix assessment:** all seven borrow sites are corrected (`U = 0 - (a[i] < UU)`). Leads:
  - (medium) Differential-test `multiprecision_*` (`sub_mod`, `add_mod`, `lshift_mod`, `mersenns_*`) and `ECC_PointMult_Bin_NAF` against BoringSSL on random and edge inputs. The same author style might hide sibling carry bugs. I checked the `UA..UD` uint8 high-word accumulators: they can't go negative because A, D ≥ 0 by construction.
  - (low) `ECC_PointMult` doesn't validate its input itself, so any future caller that skips `ECC_ValidatePoint` is exposed.
- **Verification notes:** `atest net_test_stack_smp --host`. `SmpEccValidationTest.test_invalid_points` gains point `p2`, which must now be rejected. Observable: such a peer key now aborts pairing with `SMP_PAIR_AUTH_FAIL` (`smp_act.cc:780-785`).

### CVE-2026-58981 — Deferred-auth timer grants access without re-checking security (EoP, High, remote; packages/modules/Bluetooth)

- **Fix mapping:** ad2646b170c6. Confirmed (Bug 522372891). Files: `system/stack/btm/btm_sec.cc`, `system/stack/btm/btm_service_access.cc`, test `btm_service_access_test.cc`.
- **Root cause:**
  - `btm_sec_auth_timer_timeout` (`btm_sec.cc@ad2646b^:4304-4321`): when the timer fires and `btm_dev_authenticated(p_device)` is true, it calls `sec_rec.p_callback(…, BTM_SUCCESS)` directly (`:4309-4314`). It does not re-run `btm_sec_execute_procedure`, which is what enforces encryption (`:4210-4223`), Mode 4 Level 4 / P-256 link key (`:4224-4230`) and the temp-bond restriction `access_secure_service_from_temp_bond` (`:4232-4236`).
  - The timer is armed by `btm_sec_wait_and_start_authentication` (`:4276-4294`) from `btm_sec_execute_procedure` (`:4199`) when authentication is needed. The delay is `bluetooth.btm.sec.delay_auth_ms.value` (default 0), or `BTM_SEC_START_AUTH_DELAY` for interop-listed devices.
  - Secondary: `BtmServiceAccess::AbortAccessReq` (`btm_service_access.cc@ad2646b^:708-725`) cleared the callback only in AUTHORIZING/AUTHENTICATING. A stale `p_callback` survived in e.g. DELAY_FOR_ENC (set at `:168-169`).
- **Entry point(s) (over the air):**
  - An incoming BR/EDR L2CAP connection request to a PSM with security requirements → L2CAP → `BtmServiceAccess::L2capAccessReq(ByRequirement)` (`btm_service_access.cc:395, 492`).
  - With flag `trigger_sec_proc_on_inc_access_req` on, `HandleSm4AcceptorAuthCheck` falls through (`:159-162`) → `btm_sec_execute_procedure` (`:479`) → `start_auth` → timer.
  - The attacker then completes a **peer-initiated SSP Just Works** pairing inside the window.
- **Attacker model / reachability:**
  - *Over the air:* a BR/EDR device in range. The phone must be connectable (page scan; normally true while BT is on *(inference)*). No prior bond. The flag must be enabled (aconfig `flags/pairing.aconfig`, bug 376278485; rollout state unknown).
  - The attacker must win a race between its own SSP completion and the timer callback. With the default 0 ms delay the window is short (it is the posted-task latency), unless the device name or address is on the interop delay list.
  - The commit message calls the pairing "zero-click". Whether Android auto-accepts an incoming no-bonding Just Works SSP without a consent dialog was **not verified** here (btif side not read). The CVE rests on that.
  - *Local-app reachability:* none.
- **Reach path:** L2CAP conn req → `L2capAccessReqByRequirement` (`:395`) → `btm_sec_execute_procedure` (`btm_sec.cc:4112`) → `btm_sec_wait_and_start_authentication` (`:4199` → `:4276`) → [attacker-driven SSP sets `BTM_SEC_AUTHENTICATED`] → `btm_sec_auth_timer_timeout` (`:4304`) → `:4312` callback `BTM_SUCCESS` → L2CAP proceeds to open the channel.
- **Impact:** an L2CAP channel to a security-required service opens over an unencrypted link and/or from a temporary (non-bonded) Just Works pairing. That bypasses encryption and "no secure service from temp bond" policy, with possible access to profiles such as RFCOMM-based ones or HID/AVRCP control without user consent. Exact profile exposure depends on per-PSM security levels (not enumerated).
- **Fix assessment:** the timer now calls `btm_sec_execute_procedure` and reports its status through `btm_sec_dev_rec_cback_event`. `AbortAccessReq` clears in every non-IDLE state. Leads:
  - (low-medium) Other "authenticated, so success" shortcuts: `IsSecuritySatisfiedDuringPairing` paths (`btm_service_access.cc:117-131, 423-437, 605-621`) do apply temp-bond checks, but the encryption requirement depends on `IsSecuritySatisfied`. Verify that it checks `BTM_SEC_ENCRYPTED` for IN_ENCRYPT.
  - (low) The LE equivalent (`DetermineLeSecurityAction`) was not reviewed.
  - Commit d15c7400f2 "Patch L2CEVT_TIMEOUT handling" (no Bug line) is unrelated *(inference)* but may be worth a glance.
- **Verification notes:** "built and atest locally". New test `BtmServiceAccessTest.AbortAccessReq_NonIdleState`. Observable post-fix: after a peer-initiated temp Just Works, the deferred timer yields `BTM_FAILED_ON_SECURITY` or starts encryption instead of granting access.

### CVE-2026-28661 — onTrackAdvFoundLost delivers BLE scan results without location checks (ID, High; packages/modules/Bluetooth)

- **Fix mapping:** confirmed (Bug 461499980 on all three):
  - `9146b03677a7`: a pure refactor (early `continue`).
  - `50e814b4148a`: adds the permission and denylist checks behind flag `enforce_location_permissions_for_track_adv`.
  - `87eee57b5548`: removes the flag, so the checks are unconditional.
  - File: `android/app/src/com/android/bluetooth/le_scan/ScanController.kt` (+ tests, aconfig).
- **Root cause:** the regular result path `onScanResultInternal` (`ScanController.kt@9146b03^:308`) applies the location denylist for `neverForLocation` clients (`:442-447`), `ScanUtil.hasScanResultPermission` (`:449`; true for internal/NETWORK_SETTINGS/SUW/RADIO_SCAN_WITHOUT_LOCATION/disavowed, otherwise needs location permission **and** location on), CDM associated-device exceptions, and EN sanitisation (`:449-467`). The hardware *track advertiser* path `onTrackAdvFoundLost` (`:775-830`) builds a `ScanResult` (device address, full scan record, RSSI) and delivers `onFoundOrLost` / PendingIntent with **none** of those checks.
- **Entry point(s):** `BluetoothLeScanner.startScan(List<ScanFilter>, ScanSettings{callbackType = CALLBACK_TYPE_FIRST_MATCH | CALLBACK_TYPE_MATCH_LOST}, ScanCallback | PendingIntent)` → `IBluetoothScan` → `ScanController.registerAndStartScan` (`:925-972`). Results come from controller APCF on-found/on-lost events → `onTrackAdvFoundLost`.
- **Attacker model:** an installed app with BLUETOOTH_SCAN (runtime "Nearby devices") and targetSdk ≥ S, **without** location permission or with location off. Alternatively, an app that declared `neverForLocation` (which only needs BLUETOOTH_SCAN) and receives beacons that the location denylist would hide. Requires controller support for offloaded filtering and on-found/on-lost tracking. No user interaction after the permission grant.
- **Reach path:** controller → JNI → `ScanController.onTrackAdvFoundLost` (`:775`) → `scannerMap.findApp` (`:785`) → `ScanResult` (`:793-799`) → loop over `regularScanQueue` (`:801-830`) → `cb.onFoundOrLost(true/false, result)` / `sendResultByPendingIntent`.
- **Preconditions / gating:** HW filter offload. With only 50e814b, the protection exists only when the flag is enabled. Backports: unknown (BT Mainline).
- **Impact:** location inference from BLE beacons, device addresses and advertising payloads, bypassing location permission, location-off and the neverForLocation beacon denylist.
- **Fix assessment:** the found/lost path now mirrors `onScanResultInternal` (`ScanController.kt@87eee57:803-829`). Leads:
  - (medium) Full-mode batch delivery `deliverBatchScan` (`@87eee57:711-726`) applies `permittedResults` (permission plus associated devices, `BatchScanUtil.kt@87eee57:279-293`) but **not** `locationDenylistPredicate` for `hasDisavowedLocation` clients. The truncated batch path does (`:677-680`). A `neverForLocation` app using batch scanning (reportDelay > 0, full results) may still get denylisted beacons.
  - (low) The code carries a TODO (b/509370007) to dedupe the checks. Keep an eye on future divergence.
  - (low) Periodic-advertising sync reports and BIG info were not reviewed.
- **Verification notes:** `ScanControllerTest#onTrackAdvFoundLost_noPermission_resultDropped`, `…_associatedDevice_resultDelivered`, `…_withLocationPermission_resultDelivered`, `…_locationPermissionDenied_resultSkipped`. Manual tests use TrackAdvertiser/TrackScan apps. Observable: a no-location FIRST_MATCH scanner gets no `onScanResult(CALLBACK_TYPE_FIRST_MATCH)` post-fix.

---

## NFC

### CVE-2026-59030 — HCE ServiceConnection leak keeps BAL-privileged binding (EoP, High; packages/modules/Nfc)

- **Fix mapping:** 2b723c59ff0f. Confirmed (Bug 522374816). File: `NfcNci/src/com/android/nfc/cardemulation/HostEmulationManager.java` (+ test).
- **Root cause:**
  - `bindServiceIfNeededLocked` (`HostEmulationManager.java@2b723c5^:1378-1448`) treats a service as "already bound" only if its map entry has a non-null `mMessenger` (`:1408-1409`). While a bind is in flight (`onServiceConnected` not yet delivered, so the messenger is null), a second call takes the else-branch.
  - It creates a **new** `HostEmulationServiceConnection` and `put`s it over the existing map entry (`:1425-1429`), then binds again with `BIND_AUTO_CREATE | BIND_ALLOW_BACKGROUND_ACTIVITY_STARTS` (`:1430-1436`).
  - The first `ServiceConnection` object is no longer referenced from the map. `unbindInactiveServicesLocked` (`:272-293`) only unbinds connections in the map, so the first binding is never released.
  - Note: `unbindServiceIfNeededLocked()` without force (`:1422`) is a no-op (`:1628-1633`).
- **Entry point(s):** `INfcCardEmulation.setPreferredService(ComponentName, hasActivity)` (`CardEmulationManager.java@2b723c5^:1364-1377`; `NfcPermissions.enforceUserPermissions` → NFC permission; the service must be registered for the caller's user) → `PreferredServices.registerPreferredForegroundService` (`PreferredServices.java:443`) → callback `onPreferredForegroundServiceChanged` (`CardEmulationManager.java:1944-1947`) → `HostEmulationManager.onPreferredForegroundServiceChanged` (`:916-937`) → `bindServiceIfNeededLocked` (`:931`). Repeating set/unset/set before the first `onServiceConnected` creates the duplicate. Other bind sites: APDU routing `:1204, :1256` (needs a physical reader) and `:430`, `:792`.
- **Attacker model:** an installed app with `android.permission.NFC` (normal), its own `HostApduService` (with AIDs), and a resumed activity (`CardEmulation.setPreferredService` requires a foreground activity, enforced in `PreferredServices`). NFC must be enabled. No user interaction beyond the app being in the foreground once. It's a race, but the attacker controls both calls, so it's easy to repeat *(inference)*.
- **Reach path:** as above, ending at `:1427` put (overwrite) and `:1431` second `bindServiceAsUser`. Then `onServiceConnected` (`:1889-1927`) attaches the messenger to whichever map entry exists, and the orphaned connection stays bound.
- **Preconditions / gating:** device with NFC HCE. Backports: unknown (NFC is a Mainline module on recent releases).
- **Impact:** the NFC service (privileged `nfc` UID) holds a persistent binding to the attacker's service with `BIND_ALLOW_BACKGROUND_ACTIVITY_STARTS`. The attacker app can keep launching activities from the background (BAL exemption) and stays alive (`BIND_AUTO_CREATE`) until the NFC process restarts. That enables background UI hijack/phishing. This is consistent with the commit message.
- **Fix assessment:** the `mMessenger != null` condition is dropped, so an in-flight entry is treated as bound and returns `null` without rebinding. That closes the overwrite. The commit message says `unbindInactiveServicesLocked` was changed to unbind unconditionally, but **the pre-fix code already did** (`:281`). Only the dedupe hunk is effective. Leads:
  - (low) The payment path `bindPaymentServiceLocked` (`:1580-1605`) reuses the single `mPaymentConnection` and unbinds first, so it looks safe.
  - (low) `onServiceConnected` early returns (`:1892-1899`, adapter null or not ON) leave the map entry with a null messenger and the binding alive. With the fix, later calls now return null forever (stuck), not leak. Check that something unbinds such entries when the preferred service changes; `unbindInactiveServicesLocked` does for non-preferred ones.
  - (low) Sibling HCE fixes in the same batch: `2acf6a2` (Bug 522374182, APDU interception) and `f050eb6` (Bug 522373055, wallet-only ECP bypass). Probably separate CVEs.
- **Verification notes:** `HostEmulationManagerTest#testOnPreferredForegroundServiceChanged_nullService_inFlightServiceConnection` and `#testBindServiceIfNeededLocked_inFlightServiceConnection_skipsDuplicateBind`. Observable: `dumpsys activity services` would show a single connection from `com.android.nfc` to the app's HostApduService after repeated setPreferredService calls.

---

## IKE / EAP

### CVE-2026-58983 — EAP-TTLS deemed "EAP-only safe" regardless of trust anchor (EoP, High, remote; packages/modules/IPsec)

- **Fix mapping:** 45859e70a7ca. Confirmed (Bug 513385738). Files: `src/java/android/net/eap/EapSessionConfig.java` (+ `EapSessionConfigTest`, `IkeSessionParamsTest`).
- **Root cause:**
  - `EapTtlsConfig.isEapOnlySafeMethod()` returned `true` unconditionally (`EapSessionConfig.java@45859e7^:944-946`).
  - `IkeSessionParams.Builder.build()` allows `IKE_OPTION_EAP_ONLY_AUTH` only when `areAllMethodsEapOnlySafe()` (`IkeSessionParams.java@45859e7^:2293-2304`; `EapSessionConfig.java:1141-1149`).
  - With EAP-only (RFC 5998), the IKE responder skips certificate-based AUTH. `IkeSessionStateMachine` marks the peer authenticated when the AUTH payload is absent and EAP-only is set (`IkeSessionStateMachine.java@45859e7^:4361-4363`). The final AUTH is MSK-based (`:4762-4772`). Server authentication then rests entirely on the EAP method.
  - EAP-TTLS with `serverCaCert == null` uses the **default system trust store**: `TlsSession.initTrustManagers` with a null keystore (`TlsSession.java@45859e7^:153-180`). No hostname/identity binding is visible in `src/java/com/android/internal/net/eap` (grep found none). With a CA cert, any cert that CA issues is accepted.
- **Who builds such sessions:**
  - **VPN apps** using the public IKE API: `IkeSessionParams` (public; `IKE_OPTION_EAP_ONLY_AUTH` is public at `IkeSessionParams.java:141`) wrapped in `IkeTunnelConnectionParams` and handed to the platform through `Ikev2VpnProfile.Builder(IkeTunnelConnectionParams)` (`frameworks/base core/java/android/net/Ikev2VpnProfile.java:896`, API 33+).
  - Platform-built Ikev2VpnProfile sessions don't set EAP-only: `VpnIkev2Utils.java:113` adds only MOBIKE.
  - Privileged system components using `IkeSession` directly. **IWLAN / Wi-Fi calling (ePDG)** uses EAP-AKA, which is already "safe" via `EapUiccConfig`, so it is unaffected by the TTLS change *(inference; Iwlan repo not cloned)*.
  - In practice the exposure is third-party or enterprise VPN clients that chose EAP-only + TTLS (e.g. TTLS/MSCHAPv2 username/password).
- **Entry point(s):** over the network. The attacker answers the device's IKE_SA_INIT/IKE_AUTH as the "VPN server" and runs the EAP-TTLS exchange. Local precondition: a VPN app configured EAP-only + TTLS with a null CA or a CA cert.
- **Attacker model:** a network MITM between device and VPN gateway (hostile Wi-Fi, LAN, ISP). With a null CA: any certificate chaining to a system-trusted root (e.g. one legitimately obtained for an attacker domain) or to a user-installed CA. With a CA pin: any cert from that CA. No user interaction once the VPN connects (always-on VPN reconnects automatically).
- **Reach path:** VPN app → `IkeSessionParams.Builder.addIkeOption(EAP_ONLY).setAuthEap(null, ttlsCfg).build()` (passes the `:2301` check) → `Vpn`/`IkeSession` → `IkeSessionStateMachine` IKE_AUTH with `NOTIFY_TYPE_EAP_ONLY_AUTHENTICATION` (`:4223-4224`) → EAP-TTLS `TlsSession` (system trust) → responder AUTH omitted → `peerAuthenticated = true` (`:4361-4363`) → MSK-based AUTH (`:4764`) succeeds with the attacker's MSK.
- **Impact:** server impersonation. The attacker terminates the VPN tunnel, sees or modifies all VPN traffic, and harvests inner credentials (MSCHAPv2 challenge/response, which is offline-crackable). It may also relay inner MSCHAPv2 to the real server: the classic tunnelled-EAP MITM, because the outer TLS binds no identity *(conceptual)*.
- **Preconditions / gating:** the app must have opted into EAP-only + TTLS. Default platform profiles don't. Affected: since EAP-TTLS was added to the IKE library (R/S era) *(inference)*. Backports: unknown (IPsec is Mainline).
- **Fix assessment:** TTLS is now EAP-only safe only when `serverCaCert` is a pinned leaf (`getBasicConstraints() == -1`). That closes the null-CA and CA-anchor cases. Leads:
  - (low) `getBasicConstraints()` also returns −1 for X.509 v1 certs and v3 certs without the BC extension. A v1 self-signed "root" would pass as a "leaf", and as a TrustAnchor would validate anything it signed. Niche.
  - (low) Profiles already persisted with EAP-only + TTLS(CA) will now fail `build()` (IAE) when reconstructed. That is a compatibility effect, not a security one.
  - (low) `EapUiccConfig` (SIM/AKA/AKA') stays "safe" (`:578-580`). That is correct for AKA. EAP-SIM's mutual auth rests on GSM triplets and is weaker but RFC-conformant.
  - (low) MSCHAPv2 stays unsafe (base default `false`, `:500-502`).
- **Verification notes:** `atest FrameworksIkeTests:EapSessionConfigTest` (`testIsEapOnlySafeMethod_eapTtls`) and `IkeSessionParamsTest#testBuildWithEapOnlyOption_eapTtls_{leafCert_succeeds, caCert_throwsIAE, nullCert_throwsIAE}`. Observable: `build()` throws "Only EAP-only safe method allowed…" for TTLS without a leaf pin.

### CVE-2026-58982 (candidate) — same function, second bug (EoP, High, remote; packages/modules/IPsec)

- **Fix mapping:** candidate 45859e70a7ca (medium). **Judgement: plausible.**
  - The NVD text is identical in function and file (`isEapOnlySafeMethod of EapSessionConfig.java`).
  - The bug ID 515391040 sits in the IPsec-specific 51539xxxx report batch (cf. 515390006 "[EAP-TTLS] Limit maximum TLS message length to 72KB", c896f72; 515391371 "Fix crash in IKEv2 decrypt…", aa33b0f).
  - No other IPsec commit since April touches `isEapOnlySafeMethod`. I checked all overrides: base `:500` (false), `EapUiccConfig` `:578` (true), `EapTtlsConfig` `:944`. MSCHAPv2 has no override.
  - Most likely two reports of the same TTLS issue were split into two CVEs: one for the null-CA/system-store variant and one for the CA-anchor variant. The fix handles both (see its tests). Alternatively the second report concerns EAP-SIM being "safe", but nothing in the tree changed that.
  - If the bulletin later links a different commit, re-check `EapUiccConfig`. Another IPsec commit in the window, 8ba48c6 "Defer 3GPP BACKOFF_TIMER payload handling until authenticated" (Bug 514737491), touches the same `peerAuthenticated` logic but is a different function and bug.
- Analysis: same as CVE-2026-58983 above.

---

## No diff recovered

### CVE-2026-58897 — "multiple locations", remote permission bypass, logic error (EoP; index says High, caller notes Critical)

- No commit in the attached clones (Wifi, Bluetooth, Nfc, IPsec, conscrypt, wpa_supplicant, and the rest of the repo set) mentions Bug 514727240 (`git log --all --grep`).
- Bug-ID neighbourhood: A-514727175 (cppbor) and A-514726345 (libmpeg2, `8e6e2e5` "Fix heap OOB write in I-picture decoding"). Other 5147xxxx IDs in this bulletin are frameworks/base and DocumentsUI (514734599, 514734640, 514734878, 514741504). That batch spans unrelated components, so adjacency is weak evidence.
- **Guess (low confidence):** a native, remotely-fed component close to the cppbor/libmpeg2 neighbours. Plausible homes:
  - (a) A CBOR-consuming remote-input path (e.g. a CBOR-based protocol parser in a system service).
  - (b) The Bluetooth stack's security/permission logic. BT is the usual home of "remote, permission bypass, logic error, multiple locations" bulletin lines. Such fixes in this tree carry 5223xxxx IDs, though.
  - (c) A TLS/EAP validation logic error (conscrypt/wpa_supplicant), where remote MITM leads to a "permission bypass".
- **What to look for:**
  - Commits in `external/libcppbor` (not cloned) and its consumers around May–Aug 2026.
  - Bluetooth/NFC commits with "bypass" wording and no Bug match in the index. For example, NFC `4196a93` "Fix Bluetooth pairing consent bypass in NFC handover" is Bug 522373556, a different ID, but it is the kind of remote logic bypass that fits.
  - Any commit with `Flag: EXEMPT CVE_FIX` touching more than one remote-input file.
