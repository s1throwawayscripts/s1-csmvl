# Android 17 QPR2: Telephony / Telecom / TelephonyProvider group

Scope: CVE-2026-55267, -58947, -58948, -58991, -58992, -58996, -58931 (candidate), -59025 (candidate, priority), plus short notes on -59037 and -59009 (no diff).
Source state: blobless clones of the QPR2 branch. HEAD = `26Q4-release` snapshot (Telecomm 87b7676b, TelephonyProvider 4fc2038, Telephony 4e887b7, opt/telephony 72e656bf). "Pre-fix" line numbers come from `git show <sha>^:<path>`; "HEAD" line numbers come from the branch tip.
Backports to A14–A16 were **not checked** (Gitiles not queried). Treat them as unknown for every entry.

| CVE | Component | Entry point | Attacker prereq | Reach conf. | Fix complete? |
|---|---|---|---|---|---|
| 55267 | Telephony PhoneInterfaceManager | `ITelephony.iccOpenLogicalChannel` / `iccTransmitApduLogicalChannel` / `iccTransmitApduBasicChannel` | app with carrier privileges on a sub (or MODIFY_PHONE_STATE) | high | Mostly. Channel ownership is still not enforced (lead) |
| 58947 / 58948 | opt/telephony IccPhoneBookInterfaceManager | `IIccPhoneBook` ("simphonebook") `updateAdnRecordsInEfByIndex[ForSubscriber]`, `getAdnRecordsInEf[ForSubscriber]`, `getAdnRecordsSize` | app with WRITE_CONTACTS / READ_CONTACTS (none for getAdnRecordsSize) | medium-high | Yes for MSISDN/MBDN. The 0x4Fxx allowlist is broad (low lead) |
| 58991 | TelephonyProvider SmsProvider | `content://sms/raw` and `/raw/permanentDelete` `delete()` | default-SMS-role app (OP_WRITE_SMS) in a work profile / other user | high | Yes for raw delete |
| 58992 | TelephonyProvider (APN) | `content://telephony/carriers*` `query()` selection/sortOrder | any app with targetSdk ≤ 29, no permission | high | Yes in HEAD, but only together with c6c4d0e. 82b2c1f alone leaves the `sim_apn_list` paths open |
| 58996 | opt/telephony SubscriptionManagerService | `ISub.getPhoneNumber*` | READ_PHONE_NUMBERS in another profile/user | high | Partial: flag-gated and compat-gated (targetSdk < V bypasses). Siblings `PhoneSubInfoController.getLine1Number/getMsisdn` and `getActiveSubscriptionInfo` are unfiltered |
| 58931 | TelephonyProvider MmsProvider | `content://mms/...` `update()` | default-SMS-role app in a work profile / other user | medium | **Candidate d1d31e7 is a weak fit.** HEAD `updateInternal` still drops the sub_id filter for ID and part URIs (likely the real bug, apparently unfixed in this snapshot) |
| 59025 | Telecom ConnectionServiceWrapper | `IConnectionServiceAdapter.addConferenceCall`, `addConferenceCallFromConnection`, `addExistingConnection`, `onPhoneAccountChanged` | app whose ConnectionService Telecom binds (self-managed PhoneAccount, MANAGE_OWN_CALLS) | medium-high | **No.** The reverted 04ab101e left `addConferenceCall` with no check on the conference PhoneAccount, and `addConferenceCallFromConnection` with no ownership check |
| 59037 | Telecom CallsManager | `onCallRedirectionComplete` (via CallRedirectionService) | call-redirection role + user interaction | n/a (no diff) | unknown |
| 59009 | TelephonyProvider MmsSmsDatabaseHelper | `createCommonTriggers` (thread snippet / read-restriction triggers) | READ_SMS holder | n/a (no diff) | unknown |

---

### CVE-2026-59025 — Confused deputy in ConnectionServiceWrapper adapter (call hijack / PhoneAccount spoofing) (EoP, High; packages/services/Telecomm)

- **Fix mapping:** candidate, medium. The bulletin bug is A-517377555, but every recovered commit carries `Bug: 509577235`, so the ID does not match.
  - `3da04e45` "Security Hardening in ConnectionServiceWrapper.java" (2026-06-12). **Kept.** Touches `ConnectionServiceWrapper.java` and `CallsManager.java` (`getAlreadyAddedConnection` made public for tests), plus tests.
  - `04ab101e` "Improve Security Hardening…" (2026-06-25). **Reverted** by `b1397ae4` (2026-07-30) with "Causes regression seen in b/536808250".
  - Related follow-ups in HEAD: `962c5ee5` (Bug 542665142, 2026-08-05) adds a delegate-PhoneAccount fallback in the hijack checks. `f93b1e37` (Bug 504612754, 2026-05-07) adds a `checkPackage` to `queryRemoteConnectionServices`, which is another confused-deputy fix in the same class and could be part of "multiple functions".
  - Overall: the content matches the NVD text ("multiple functions … confused deputy") well. The exact bulletin commit is uncertain.
- **Root cause (pre-3da04e45, `ConnectionServiceWrapper.java`):** the `IConnectionServiceAdapter` binder trusts data supplied by the ConnectionService.
  - `addConferenceCall` (pre 610) reads `Connection.EXTRA_ORIGINAL_CONNECTION_ID` from the attacker's extras (682–686). It then calls `CallsManager.getAlreadyAddedConnection(id)` (694). That method searches **all** Telecom calls by original connection ID **or Telecom call ID** (`CallsManager.java` pre 6019–6023), not only calls owned by this ConnectionService. The matched call is added to the attacker's ID mapper, and `replaceConnectionService(this)` is called on it (701). The attacker's ConnectionService becomes the controller of somebody else's call, for example a SIM call owned by `com.android.phone`.
  - The same adoption pattern exists in `addConferenceCallFromConnection` (814–823) and in `addExistingConnection` (1276–1307).
  - `addConferenceCallFromConnection` also calls `existingTelecomCall.setTargetPhoneAccount(parcelableConference.getPhoneAccount())` (830) with no validation at all. Compare `onPhoneAccountChanged` (1407–1420), which at least had a `checkPackage`.
- **Entry point(s):** the `IConnectionServiceAdapter` stub `ConnectionServiceWrapper.Adapter` (HEAD 135). Telecom hands it to the ConnectionService in `setServiceInterface` → `addConnectionServiceAdapter` (HEAD 2822–2825, 1670–1674). The relevant methods are `addConferenceCall`, `addConferenceCallFromConnection`, `addExistingConnection` and `onPhoneAccountChanged`.
- **Attacker model:** an installed app with a `ConnectionService` that Telecom binds.
  - The cheapest route is a self-managed PhoneAccount. It needs `MANAGE_OWN_CALLS` (normal permission), and the app gets bound by reporting an incoming or outgoing self-managed call. This is an inference from Telecom's design; it was not re-verified in this snapshot.
  - The attack needs a victim call to exist, such as an ongoing SIM call. Telecom call IDs come from a sequential generator (inference), so the attacker does not need to observe the victim.
- **Reach path (pre-fix):** attacker ConnectionService → `Adapter.addConferenceCall` (610) → `getAlreadyAddedConnection` (694; `CallsManager` 6019) → `mCallIdMapper.addCall` / `replaceConnectionService` (700–702). After that, call-control messages for the victim call (state, disconnect, extras, handle) go through the attacker's adapter.
- **Preconditions / gating:** no flag (`Flag: EXEMPT CVE_FIX`). A victim call must be present. The user handle must match only for the `addExistingConnection` account check. A14–A16 status unknown.
- **Impact:**
  - Hijack: take over a call owned by another ConnectionService, such as a carrier call. The attacker could then report fake state, disconnect it, or rewrite handle and extras that the InCallService and call log see.
  - Spoof: relabel the attacker's own calls or conferences with a PhoneAccount it does not own, such as a SIM account or another app's self-managed account.
- **What the shipped code (HEAD) covers:**
  - Adopting an existing call through `EXTRA_ORIGINAL_CONNECTION_ID` is guarded in all three places by `verifyCallerEligibleToManageConference` and then `isCallerEligibleToManagePhoneAccount` (HEAD 714, 860, 1306; helper 3146–3183 and 3186–3215). `verifyCallerEligibleToManageConference` runs `checkPackage(callingUid, victim TPAC pkg)`. Since 962c5ee5 it falls back to the victim's *delegate* handle (remote or connection-manager account) and accepts it if the caller owns that.
  - `addExistingConnection` (HEAD 1231–1236) and `onPhoneAccountChanged` (HEAD 1449–1459) run `checkPackage` and the eligibility helper on the supplied handle.
- **What the reverted 04ab101e would have added, and what is open in HEAD as a result:**
  1. **Top-of-method check on the conference's own PhoneAccount in `addConferenceCall`.** 04ab101e inserted `isCallerEligibleToManagePhoneAccount(parcelableConference.getPhoneAccount(), …)` before any processing. That check is gone in HEAD.
     - In HEAD, `phAcc` (688) flows unvalidated into `mCallsManager.createConferenceCall(callId, phAcc, parcelableConference)` (728).
     - `createConferenceCall` (`CallsManager.java` HEAD 5258ff) uses that handle for the target PhoneAccount, the SIM call manager lookup and `UserUtil.getAssociatedUserForCall`.
     - So an attacker ConnectionService can create a new conference that Telecom attributes to *any* PhoneAccountHandle, including a SIM account or another user's account.
     - The only gate is `hasValidCalls` (HEAD 680), and an empty `connectionIds` list skips it ("valid IMS conference state").
     - Confidence that the code path exists: high. Confidence in the impact: medium. Effects to verify include the self-managed/managed split, the call log account and the associated user.
  2. **Package-ownership (`checkPackage`) moved into `isCallerEligibleToManagePhoneAccount`.**
     - In HEAD the helper (3146–3183) only checks that the handle is *registered*. It looks in the call-capable list, in `getSelfManagedPhoneAccounts(userHandle)` (every app's self-managed accounts for that user) and in the SIM call managers. It does **not** check that the caller owns the handle.
     - `addExistingConnection` and `onPhoneAccountChanged` compensate with their own `checkPackage`. **`addConferenceCallFromConnection` does not:** HEAD 830–835 calls only the helper, then 876 `existingTelecomCall.setTargetPhoneAccount(parcelableConference.getPhoneAccount())`.
     - So an attacker can retarget its own call to the SIM PhoneAccount, or to another app's self-managed account, through `addConferenceCallFromConnection`. This is the same primitive `onPhoneAccountChanged` blocks with `checkPackage`.
     - Confidence: high at code level, medium on impact.
  3. 04ab101e also made a failed `checkPackage` return `false` instead of throwing (`catch (Exception) → return false`). That is functionally equivalent for security, because the binder call is oneway and the exception aborts it.
- **Why it was likely reverted (inference):** item 1 requires the *caller* to own the package of the conference PhoneAccount. A SIM call manager or connection manager (for example a carrier's Wi-Fi-calling app) legitimately reports conferences whose PhoneAccount is the Telephony SIM account. 962c5ee5's message describes this case for the adopt path ("conference target phone account may differ… e.g. Google Fi"). b/536808250 is probably the same failure on the new-conference path. A safe re-land would allow the caller to be the SIM call manager for that sub, or check against `getDelegatePhoneAccountHandle`, as 962c5ee5 does.
- **Fix assessment / variant leads:**
  - (high) `addConferenceCall` → `createConferenceCall` with an unvalidated `phAcc` (HEAD 688 → 728).
  - (high) `addConferenceCallFromConnection` → `setTargetPhoneAccount` without `checkPackage` (HEAD 830 → 876).
  - (medium) The `verifyCallerEligibleToManageConference` delegate fallback (HEAD 3186–3215). If the victim call has `mConnectionManagerPhoneAccountHandle` or `mRemotePhoneAccountHandle` set (`Call.getDelegatePhoneAccountHandle`, `Call.java` HEAD 2169), the connection-manager app can adopt it. That is intended for the SIM call manager. Check whether a non-SIM-call-manager app can influence `mRemotePhoneAccountHandle` on someone else's call.
  - (medium) Other adapter methods resolve calls only through the per-wrapper `mCallIdMapper`. They become dangerous only after a call has been adopted. Review `setConferenceableConnections`, `setIsConferenced`, `putExtras` and `setCallerDisplayName` for cross-ConnectionService IDs.
  - (low) The `queryRemoteConnectionServices` fix (f93b1e37) shipped. Confirm that `RemoteConnectionService` paths cannot introduce attacker-chosen `EXTRA_ORIGINAL_CONNECTION_ID` values on behalf of another ConnectionService.
- **Verification notes:**
  - 3da04e45 tests: `ConnectionServiceWrapperTest#testAddConferenceCall_HijackVictimCallBlocked`, `#testAdapterAddConferenceCallFromConnection_NoAccountMatch`, `#testAdapterOnPhoneAccountChanged_NoAccountMatch`.
  - Reverted tests (04ab101e): `testAdapterAddConferenceCall_NoAccountMatch` and `_SecurityException`, `testAdapterAddExistingConnection_SecurityException`, `testAdapterAddConferenceCallFromConnection_SecurityException`, `testAdapterOnPhoneAccountChanged_SecurityException`. In HEAD, `testAdapterAddConferenceCall_NoAccountMatch` would fail because a conference is created; that test is a cheap oracle for gap 1.
  - Observable difference: post-fix, an adopt attempt logs "caller not eligible" or throws a SecurityException inside the oneway call (seen in logcat), and the victim call keeps its original ConnectionService.

---

### CVE-2026-55267 — ISD-R access restriction bypass in PhoneInterfaceManager (EoP, High; packages/services/Telephony)

- **Fix mapping:** `857804da` (confirmed, Bug 517377419). Touches `src/com/android/phone/PhoneInterfaceManager.java` and `PhoneInterfaceManagerTest.java`.
- **Root cause (pre-fix `PhoneInterfaceManager.java`):** only the LPA (the `EuiccConnector.findBestComponent` package) may talk to the eUICC ISD-R (`ISDR_AID = "A0000005591010FFFFFFFF8900000100"`, 469). The restriction was an exact string match:
  - `iccOpenLogicalChannelWithPermission`: `TextUtils.equals(ISDR_AID, channelRequest.aid)` (5731). A lowercase AID or a partial (prefix) AID selection evades it. Partial DF-name selection is legal in ISO 7816-4.
  - `iccTransmitApduBasicChannelWithPermission`: required `p2 == 0 && p3 == 0x10 && data equals ISDR_AID` (5904–5905, constants 418–421). Changing P2 or Lc, lowercasing or truncating the AID evades it.
  - `iccTransmitApduLogicalChannelWithPermission` (5836–5858): **no ISD-R filtering at all.** A carrier-privileged app can open a logical channel to any non-ISD-R AID (or with an empty AID), then send `SELECT <ISD-R>` on that channel.
- **Entry point(s):** `ITelephony` (service "phone") methods:
  - `iccOpenLogicalChannel(IccLogicalChannelRequest)` (5695): when `subId` is set it uses `enforceCallingOrSelfModifyPermissionOrCarrierPrivilege` (5716); the slot variant requires MODIFY_PHONE_STATE.
  - `iccTransmitApduLogicalChannel(subId, …)` (5800–5815): carrier privilege.
  - `iccTransmitApduBasicChannel(subId, callingPackage, …)` (5862–5876): carrier privilege.
  - Public SDK wrappers: `TelephonyManager.iccOpenLogicalChannel`, `iccTransmitApduLogicalChannel` and `iccTransmitApduBasicChannel`.
- **Attacker model:** an app with carrier privileges on any active subscription, through UICC access rules or a CarrierConfig certificate. Carrier privilege for *one* carrier's profile gives a path to the eUICC ISD-R, which controls *all* profiles on the eUICC.
- **Reach path:** `iccTransmitApduLogicalChannel` (5800) → `iccTransmitApduLogicalChannelWithPermission` (5836) → `CMD_TRANSMIT_APDU_LOGICAL_CHANNEL` → `UiccPort.iccTransmitApduLogicalChannel` (opt/telephony HEAD 257) → RIL.
- **Preconditions / gating:** the device must have an eUICC, and the attacker needs carrier privilege on a sub. No flag (`Flag: EXEMPT BUGFIX`). A14–A16 status unknown.
- **Impact:** LPA-level ES10 control of the eUICC: enumerate, enable, disable or delete profiles, read the EID and similar. This escalates from carrier-privileged (scoped to one carrier) to device-wide eSIM management.
- **Fix:**
  - `isTargetingIsdr()` uppercases the AID and matches in both prefix directions.
  - `enforceLpaAccessForIsdr()` (by package, or by UID with `getPackagesForUid` for the logical-channel path; `callingUid` is captured before `clearCallingIdentity`).
  - Checks on SELECT (`command & 0xFF == 0xA4`, `p1 & 0xFF == 0x04`) in both the basic and the logical channel paths.
- **Fix assessment / variant leads:**
  - (medium) **No channel ownership.** `iccTransmitApduLogicalChannel` takes any `channel` number from 1 to 255. `UiccPort.mOpenChannelRecords` (opt/telephony HEAD 68–69, 413–421) exists only for binder-death cleanup and is never consulted for access control. The fix only filters `SELECT` APDUs. A non-SELECT APDU (for example an ES10 `STORE DATA`) sent on a channel number that the LPA currently holds open to ISD-R is not blocked. The LPA's channels come from `EuiccCardController`/`ApduSender` through the same RIL, so the channel-number namespace is shared. The attack is timing-dependent and modem-dependent. `iccCloseLogicalChannel` also has no ownership check (5753–5797), which enables a DoS of LPA sessions at minimum.
  - (low-medium) The basic-channel path passes `cla` through unchanged. CLA bits 0–1 (and 0x40–0x4F for extended channels) encode a logical channel. Whether the modem routes `iccTransmitApduBasicChannel` with a non-zero channel in CLA to that logical channel is modem-specific. If it does, this is another way to inject into an open ISD-R channel.
  - (low) Other selection forms: P1=0x04 with chaining CLA, or `data` with non-hex separators that the modem normalizes differently from `toUpperCase`. Worth a quick review of the RIL/HAL hex parsing.
  - (low) ECASD (`…8900000200`) remains accessible by design. The tests use it as the "non-ISD-R" AID.
- **Verification notes:** new tests in `PhoneInterfaceManagerTest`: `testOpenLogical_isdrBypass_throwsSecurityException`, `testTransmitLogical_selectIsdrBypass_throwsSecurityException`, `testTransmitBasic_selectIsdrBypass_throwsSecurityException`, plus success cases. Post-fix, a lowercase or prefix ISD-R AID throws a SecurityException ("The calling package/UID is not allowed to access ISD-R").

---

### CVE-2026-58947 / CVE-2026-58948 — Unvalidated EF ID in SIM phonebook update/read (EoP, High; frameworks/opt/telephony)

- **Fix mapping:** `32598ddb` (confirmed; Bugs 509577407, 517377208 [-58947], 517377290 [-58948]). Touches `IccPhoneBookInterfaceManager.java`, `IIccPhoneBook.aidl` (javadoc only) and `IccPhoneBookInterfaceManagerTest.java`.
- **Root cause (pre-fix `IccPhoneBookInterfaceManager.java`):**
  - `updateAdnRecordsInEfByIndex(efid, …)` (256–293), `updateAdnRecordsInEfBySearchForSubscriber` (199–244) and `getAdnRecordsInEf(efid)` (332–368) accept a caller-chosen `efid`. They check only WRITE_CONTACTS or READ_CONTACTS.
  - The only filter downstream is `AdnRecordCache.extensionEfForEf` (pre 129–140). It explicitly accepts **EF_MSISDN (0x6F40) and EF_MBDN (0x6FC7)** in addition to ADN, FDN, SDN and PBR. It also accepts any `efid` with `(efid & 0x4FFF) == efid`, i.e. 0x0000–0x0FFF and 0x4000–0x4FFF.
  - So a contacts-permission holder can:
    - **write** the SIM's own-number record (MSISDN) and the voicemail-number record (MBDN). These are ADN-formatted EFs, so the ADN writer produces valid records.
    - **read** MSISDN, which normally needs READ_PHONE_NUMBERS, and MBDN, which normally needs READ_PHONE_STATE.
  - `getAdnRecordsSize(efid)` (305–320) had **no permission check** and passes any `efid` to `IccFileHandler.getEFLinearRecordSize`. That lets any app probe the structure of any linear-fixed EF.
- **Entry point(s):** `IIccPhoneBook` binder, implemented by `UiccPhoneBookController` (opt/telephony HEAD 37ff) and registered as the `simphonebook` service (from memory, not re-verified).
  - Methods: `updateAdnRecordsInEfByIndexForSubscriber(subId, efid, values, index, pin2)`, `getAdnRecordsInEf[ForSubscriber]`, `getAdnRecordsSize[ForSubscriber]`, `updateAdnRecordsInEfBySearch[ForSubscriber]`.
  - Not reachable through `IccProvider` (`content://icc`), which hard-codes ADN, FDN and SDN (HEAD 117–139, 196–207).
  - The methods are `@UnsupportedAppUsage`, so a third-party app needs the hidden `ServiceManager` handle or raw binder transactions. Whether `simphonebook` (radio_service) is findable from untrusted_app needs checking; I believe it is.
- **Attacker model:** an installed app with WRITE_CONTACTS (for -58947) or READ_CONTACTS (for -58948). Both are dangerous runtime permissions, but contacts apps commonly hold them.
- **Reach path:** `UiccPhoneBookController.updateAdnRecordsInEfByIndexForSubscriber` (HEAD 81–94) → `IccPhoneBookInterfaceManager.updateAdnRecordsInEfByIndex` (pre 256) → `AdnRecordCache.updateAdnByIndex` (pre 163; `extensionEfForEf` 166) → `AdnRecordLoader.updateEF` → `IccFileHandler.updateEFLinearFixed`. The read path is the same up to `getAdnRecordsInEf` (pre 332) → `AdnRecordCache.requestLoadAllAdnLike` (pre 269).
- **Preconditions / gating:** a SIM must be present. Card access conditions apply: MSISDN and MBDN are usually updatable after PIN1, and FDN still needs PIN2. No flag. A14–A16 status unknown.
- **Impact (inference):**
  - Persistent tampering with the voicemail-dial number (MBDN). Calls to voicemail could be redirected to an attacker number.
  - Tampering with the displayed own number (MSISDN).
  - Disclosure of MSISDN and MBDN bypassing the phone-number permissions.
  - Without any permission, metadata about SIM files.
- **Fix assessment:**
  - `checkAdnEfId` limits EFs to ADN, FDN, SDN and 0x4Fxx except EF_IMG (0x4F20) and EF_CSIM_MSPL (0x4F21). EF_PBR (0x4F30) is blocked for update-by-index. MSISDN and MBDN are now rejected.
  - `getAdnRecordsSize` now needs READ_CONTACTS.
  - (low) Variant lead: the 0x4Fxx allowance is wide. `UsimFileHandler.getEFPath` sends unknown IDs to `MF/DF_TELECOM/DF_PHONEBOOK` (HEAD 74–84), which is fine on USIM. On SIM, RUIM and CSIM file handlers, 0x4Fxx IDs resolve through `getCommonIccEFPath`. Check that no sensitive 0x4Fxx linear-fixed EF other than MLPL/MSPL is reachable there.
  - (low) `getAdnRecordsCapacity` and `getAdnRecordsInEfForSubscriber` have no user/profile association check. A READ_CONTACTS app in a work profile can read the SIM phonebook of a sub assigned to the personal profile (possibly by design).
- **Verification notes:** `IccPhoneBookInterfaceManagerTest#testGetAdnRecordsSizeFailure`, `#testGetAdnRecordsInEfInvalidEfId`, `#testUpdateAdnRecordsInEfByIndexInvalidEfId`, `#testUpdateAdnRecordsInEfByIndexInvalidUsimEfId`, `#testUpdateAdnRecordsInEfByIndexPbrFailure`. Post-fix, unsupported EF IDs throw `IllegalArgumentException("Unsupported EF ID: 0x…")`.

---

### CVE-2026-58991 — Raw-SMS delete lacks sub_id/user filter (ID, High; TelephonyProvider SmsProvider)

- **Fix mapping:** `8d3852d4` (confirmed, Bug 517378056). Touches `SmsProvider.java` and `SmsProviderTest.java`.
- **Root cause:**
  - `SmsProvider.deleteInternal` computes `selectionBySubIds` and a combined `filter` (pre 1397–1433). It applies them to most tables.
  - The `SMS_RAW_MESSAGE` case (soft delete: `UPDATE raw SET deleted=1 WHERE <caller where>`, pre 1492–1500) and the `SMS_RAW_MESSAGE_PERMANENT_DELETE` case (`DELETE FROM raw WHERE <caller where>`, 1502–1508) use only the caller's `where`.
  - Query (pre 519–553) and update (pre 1768–1806) of the raw table *are* sub_id-filtered, so delete was the outlier.
  - The returned row count is a boolean oracle over the caller's `where`, for example a LIKE on body columns of in-flight multipart segments (commit message).
- **Entry point(s):** authority `sms`, `SmsProvider`. Manifest (HEAD `AndroidManifest.xml` 79–84): `exported=true`, `singleUser=true`, `readPermission=READ_SMS`, no writePermission. Writes are gated by the app-op: `setAppOps(OP_READ_SMS, OP_WRITE_SMS)` (pre 204). URIs: `content://sms/raw` and `content://sms/raw/permanentDelete`, with `ContentResolver.delete(uri, where, args)`.
- **Caller identities:**
  - Effective: callers allowed OP_WRITE_SMS. In practice that is the default-SMS role holder. Other WRITE_SMS holders see `MODE_IGNORED`, so delete returns 0 (inference from the ContentProvider app-op handling).
  - The provider is `singleUser`, so a default SMS app in a **work profile or secondary user** reaches the user-0 instance and the shared `raw` table. `callerUserHandle` (pre 1398) is the only isolation signal.
  - Phone and system already have full access.
  - For raw *query*, `canReadRawTable` (pre 592–595) additionally limits to system, phone or the default SMS app. Delete has no such check, but the app-op gate is equivalent in practice.
- **Attacker model:** an app holding the SMS role in the work profile, or in another user, on a device where the subs are associated with a different profile (work-profile telephony / `getSubscriptionInfoListAssociatedWithUser`).
- **Reach path:** `ContentResolver.delete(content://sms/raw, where, args)` → `SmsProvider.delete` (pre 1372) → `deleteInternal` (1397) → `case SMS_RAW_MESSAGE` (1492) → `db.update(TABLE_RAW, deleted=1, where)` (1495).
- **Preconditions / gating:** multi-profile with a sub association. `ProviderUtil.getSelectionBySubIds` with `Flags.workProfileApiSplit()` (HEAD `ProviderUtil.java` 242–264) only restricts a managed profile to subs explicitly associated with it. On a single-user device there is no cross-boundary impact. A14–A16 status unknown.
- **Impact:**
  - Destroy (DoS) incoming multipart SMS segments belonging to another profile, for example OTPs.
  - Use the count oracle to infer segment content across profiles.
- **Fix assessment:** the fix adds `getSelectionBySubIds(..., TABLE_RAW)` and `concatenateWhere` in both cases, and returns 0 when no subs are associated. It looks complete for delete. Related siblings, all in this branch: `c514cb1` (Bug 517378294, raw *insert* ownership), `f7db967` (Bug 517377441, delete by ID), `0e2fcf5` (Bug 517378013, emergency-number OR clause gating), `d1d31e7` (paren-escape of appended filters). Lead (low): the emergency-number `OR` in `filter` for SMS tables (pre 1427–1431) widens the delete scope to emergency-number messages of every profile. 0e2fcf5 gates it for non-privileged apps; check whether the default SMS app still counts as "privileged" there.
- **Verification notes:** `SmsProviderTest#testRawTableDelete_unauthorizedSubscription`. Post-fix, delete on `content://sms/raw` from an unassociated user returns 0 and the row remains.

---

### CVE-2026-58992 — Blind SQL injection in the APN legacy compat path (ID, High; TelephonyProvider)

- **Fix mapping:** `82b2c1fe` (confirmed, Bug 517378148). Touches `TelephonyProvider.java` and its tests.
  - Same-area follow-ups in HEAD: `c6c4d0e` (Bug 496742958, SqlQueryChecker in `queryInternal` for non-system callers) and `001e127` (Bug 517376998, empty-projection bypass of `checkQueryPermission`). 001e127 is probably a separate CVE.
- **Root cause (pre-fix `TelephonyProvider.java`):**
  - `query` (4674) → `checkPermissionCompat` (5873). For callers without the `APN_READING_PERMISSION_CHANGE_ID` compat change (targetSdk ≤ Q), it uses `checkQueryPermission` (5886–5907).
  - `checkQueryPermission` only checks that every *projection* column is in {type, mmsc, mmsproxy, mmsport, mvno_type, mvno_match_data, apn}. `selection` and `sort` are unchecked.
  - `queryInternal` uses `qb.setStrict(true)` (4698) but not strict grammar. It passes the selection and sort to `qb.query` (4914).
  - A subquery in selection or sortOrder against co-resident tables (`siminfo`: ICCID, IMSI, numbers) or against non-allowlisted `carriers` columns (user, password) works as a boolean or timing oracle.
- **Entry point(s):** authority `telephony`, `TelephonyProvider`. Manifest (HEAD 70–74): `exported=true`, `singleUser=true`, **no read/write permission**. URIs: `content://telephony/carriers`, `/carriers/current`, `/carriers/preferapn*`, `/carriers/filtered*`, `/carriers/sim_apn_list*`, and others.
- **Attacker model:** any installed app targeting SDK ≤ 29, with no permissions. Play-store-uploadable targetSdk is irrelevant; sideloading or old targets are still installable down to the platform's minimum installable targetSdk (≥ 23 on A14+; A17's value not checked).
- **Reach path:** `ContentResolver.query(carriers, {"type"}, <selection with subquery>, …, <sort with subquery>)` → `query` (4674) → `checkPermissionCompat` (5873) → `checkQueryPermission` (5886, passes) → `queryInternal` (4693) → `qb.query` (4914).
- **Preconditions / gating:** the PlatformCompat change must be disabled for the caller (targetSdk ≤ 29). A14–A16 status unknown.
- **Impact:** blind exfiltration of `siminfo` (ICCID, IMSI, phone numbers, card IDs) and APN credentials by a zero-permission legacy-target app.
- **Fix assessment:**
  - 82b2c1f adds `enforceLegacyApnReadingPermissionCompat` (strict grammar, strict columns, projection map). It is applied **only** after the `switch` (HEAD 4939) and only when the table is `carriers`.
  - The `URL_SIM_APN_LIST*` cases return early through `getSubscriptionMatchingAPNList` (pre 4859–4882 → `qb.query(db, null, selection, …, sort)` at pre 4998). **82b2c1f alone leaves those paths injectable.**
  - In HEAD, `c6c4d0e` closes this by running `SqlQueryChecker.checkQueryParametersForSubqueries` at the top of `queryInternal` for non-system callers. That checker blocks SELECT, UNION, JOIN, FROM and others, plus HEX, SUBSTR and similar functions.
  - Remaining leads:
    - (low-medium) c6c4d0e exempts `isCallingFromSystemApp()`, meaning *any* `FLAG_SYSTEM` package by `getCallingPackage`. Preinstalled apps with a legacy targetSdk keep the unchecked path. c6c4d0e also turns on strict grammar *only* for system callers, which looks inverted; review the intent.
    - (low) The token blocklist does not cover `CASE`/`LIKE`/`GLOB`-based oracles on columns of the *same* table. A legacy app may still be able to infer non-allowlisted `carriers` columns (user, password) through the `sim_apn_list` path, because that path has no strict columns. 82b2c1f's projection map applies only to the main path.
- **Verification notes:** `TelephonyProviderTest#testQuery_strictGrammar_blocksSubqueryInjection` (legacy override plus `_id IN (SELECT _id FROM siminfo)`). Post-fix the query returns null or throws, and logcat shows "Query rejected" or an IllegalArgumentException.

---

### CVE-2026-58996 — getPhoneNumber* not filtered per user/profile (ID, High; frameworks/opt/telephony SubscriptionManagerService)

- **Fix mapping:** `47e08416` (confirmed, Bug 517376825). Touches `SubscriptionManagerService.java` and its test.
- **Root cause:**
  - `getPhoneNumber` (pre 4566–4595), `getPhoneNumberFromFirstAvailableSource` (pre 4697) and `getLastKnownPhoneNumberFromFirstAvailableSource` (pre 4775) check only READ_PHONE_NUMBERS, READ_PRIVILEGED_PHONE_STATE or carrier privilege (4579–4582).
  - They never check that `subId` is associated with the calling user, unlike the list APIs that use `isSubscriptionAssociatedWithUserInternal`.
- **Entry point(s):** `ISub.getPhoneNumber(subId, source, pkg, feature)`, `getPhoneNumberFromFirstAvailableSource`, `getLastKnownPhoneNumberFromFirstAvailableSource` (service "isub"). Public API: `SubscriptionManager.getPhoneNumber(int[, int])`.
- **Attacker model:** an app with READ_PHONE_NUMBERS (dangerous, runtime) in a work profile or secondary user. The device must have a sub associated with another profile or user (`setSubscriptionUserHandle`; enterprise work-profile telephony).
- **Reach path:** `SubscriptionManager.getPhoneNumber` → `SubscriptionManagerService.getPhoneNumber` (pre 4566) → `getPhoneNumberFromSourceInternal`.
- **Preconditions / gating:** post-fix, enforcement requires `enforce_subscription_user_filter` (`flags/subscription.aconfig` 14–20). The flag's rollout state in this build was not determined from aconfig release configs. A14–A16 status unknown.
- **Impact:** cross-profile disclosure of the phone number of a sub dedicated to the other profile.
- **Fix assessment:** `canAccessPhoneNumberForSubscriber` (HEAD 4784ff) → `isSubscriptionAssociatedWithUserInternal` (HEAD 5263–5273). That function returns `true` when the flag is off **or when the compat change `FILTER_ACCESSIBLE_SUBS_BY_USER` (EnabledSince targetSdk V, HEAD 276–278) is not enabled for the caller**.
  - (high) **An attacker app that targets SDK < 35 bypasses the fix entirely.** This is a deliberate compat design, but it means the CVE is only fixed for modern-target apps.
  - (medium) Unfiltered siblings in HEAD:
    - `PhoneSubInfoController.getLine1NumberForSubscriber` / `getMsisdnForSubscriber` (HEAD 287–320 → `callPhoneMethodWithPermissionCheck` 832–853) check only READ_PHONE_NUMBERS, with no user association. This is the `TelephonyManager.getLine1Number(subId)` path.
    - `SubscriptionManagerService.getActiveSubscriptionInfo(subId)` (HEAD 2534–2553) returns a `SubscriptionInfo` whose number survives `conditionallyRemoveIdentifiers` for READ_PHONE_NUMBERS holders, again with no user check.
    - The pre-fix IccPhoneBook MSISDN read (CVE-2026-58948) is another path to the same data.
  - (low) The fix returns "" when `subInfo == null`, which is fine. The cross-profile override uses INTERACT_ACROSS_PROFILES, which the user can grant to some apps through cross-profile app pairing.
- **Verification notes:** `SubscriptionManagerServiceTest#testGetPhoneNumber_userFilter`. With the flag on and a modern target, a call for a sub associated with another user returns "".

---

### CVE-2026-58931 — MmsProvider.updateInternal confused deputy (EoP, High; TelephonyProvider) — candidate

- **Fix mapping / fit:** candidate `d1d31e7` "Add checkSelection validation to updateInternal and deleteInternal" (Bug 517377725 ≠ bulletin 517377898). **Weak fit, low confidence.**
  - d1d31e7 touches *six* methods across `SmsProvider`, `MmsProvider` and `MmsSmsProvider` (update and delete). The bulletin, by contrast, names only `updateInternal of MmsProvider`.
  - Its root cause (unbalanced-paren escape of appended filters) is SQL-injection-like, not a "confused deputy".
  - I checked the branch log from 2026-04 onward for MmsProvider-related bugs. Nearby IDs are 517377082 (`bab35cc`, ContentValues key lowercasing), 517376786 (`a8cf618`/`3bd7510`/`d4006ab`, insert sub check) and 517377725. **No commit carries 517377898.**
- **Better root-cause match (found in HEAD, apparently unfixed):** `MmsProvider.updateInternal` builds `extraSelection = concatenateWhere(null, selectionBySubIds)` (pre-d1d31e7 1413–1427; HEAD 1404–1418) and then **overwrites** it:
  - `if (msgId != null) extraSelection = Mms._ID + "=" + msgId;` for `content://mms/#`, `/inbox/#` and similar (pre 1448; HEAD 1437);
  - `extraSelection = Part.MSG_ID + "=" + …` for `content://mms/#/part` and `extraSelection = Part._ID + "=" + …` for `content://mms/part/#` (pre 1455/1458; HEAD 1444/1447).
  - As a result, ID-addressed PDU and part updates carry **no sub_id/user filter**. Compare `deleteInternal`, which appends the filter *after* the switch (HEAD 1150–1165), and `SmsProvider.updateInternal`, which appends it (pre 1806).
  - `TABLE_PART` does have a `sub_id` column (`MmsSmsDatabaseHelper` HEAD ~932), so this is not a schema workaround.
  - For PDUs, `filterUnsupportedKeys` (HEAD 1565ff) does not strip `sub_id`, `thread_id` or `msg_box`. For parts, `finalValues` is unfiltered apart from the early `_data` reject (pre 1344; made case-robust by bab35cc).
  - Inference: a caller in another profile can rewrite another profile's MMS row, including its `sub_id`, which makes it visible to the caller's own profile afterwards. It can also re-parent another profile's part (`mid`, `sub_id`) onto its own message and then read the content through `query` or `openFile` (`safeOpenFileHelper`, which re-queries under the caller's filter). The provider performing that file I/O for the wrong principal is the "confused deputy".
  - Code-level confidence: high. Exploitability: medium. Needs dynamic confirmation.
- **Entry point(s):** authority `mms`, `MmsProvider`. Manifest (HEAD 99–107): `exported=true`, `singleUser=true`, `readPermission=READ_SMS`, no writePermission ("guarded by an app op"; `setAppOps(OP_READ_SMS, OP_WRITE_SMS)` at HEAD 169), `grant-uri-permission` for `/part/` and `/drm/`. Method: `update(content://mms/<id> | content://mms/<id>/part | content://mms/part/<id>, values, selection, args)`.
- **Caller identities:** the OP_WRITE_SMS holder, i.e. the default SMS app, in a **work profile or secondary user**. Row IDs are sequential integers. A URI grant on `/part/` from another app only gives access to that part.
- **Reach path:** `MmsProvider.update` (HEAD ~1310) → `updateInternal` (HEAD 1324) → switch (`MMS_ALL_ID`… / `MMS_PART_ID`) → `selectionBySubIds` (1406–1418) → overwrite (1437 / 1444 / 1447) → `db.update` (~1465).
- **Preconditions / gating:** multi-profile with a sub association, as in CVE-2026-58991. The `read_restriction` checks (`checkQueryForForbiddenColumns`, `setReadRestrictionValueOnUpdate`) still apply.
- **Impact:** cross-profile MMS integrity, and by re-assignment, confidentiality.
- **Fix assessment:** d1d31e7 (paren-escape) is a valid hardening but does not address the overwrite. **Lead for the researcher (high priority):** confirm the overwrite on a two-profile device, then check whether a later QPR2 snapshot or internal-only commit fixes it under 517377898. The fix would change the `=` to `concatenateWhere(extraSelection, …)` at HEAD 1437, 1444 and 1447.
- **Verification notes:** d1d31e7 tests: `MmsProviderTest`, `SmsProviderTest` and `SqlQueryCheckerTest` reject unbalanced selections with return 0. No existing test covers the cross-sub update by ID.

---

### CVE-2026-59037 — CallsManager.onCallRedirectionComplete logic error (EoP, High, UI needed) — no diff

- **Where:** `CallsManager.onCallRedirectionComplete` (Telecomm HEAD 3295ff), invoked from `CallRedirectionProcessor` (HEAD 408–478) after the call-redirection role app (or the carrier service) calls `redirectCall(gatewayUri, targetPhoneAccount, confirmFirst)` (HEAD 243–290).
- **What to look at (leads, unverified):**
  - The user ownership check on the redirection-supplied `phoneAccountHandle` only runs when `getPhoneAccountUnchecked` returns non-null **and** the account lacks `CAPABILITY_MULTI_USER` (HEAD 3307–3318). An unregistered handle, or a MULTI_USER account of another user, passes straight to `call.setTargetPhoneAccount` and `placeOutgoingCall`. There is also no check that the redirection app may use that account, for example another app's self-managed or disabled account.
  - In the `UI_TYPE_USER_DEFINED_ASK_FOR_CONFIRM` branch, the "un-redirected" runnable (`mPendingUnredirectedOutgoingCallInfo`) still applies `finalPhoneAccountHandle`, the *redirection app's* chosen account. Declining redirection therefore still places the call on the app-chosen account. This fits "logic error + user interaction".
  - Emergency detection uses only `isEmergencyNumber(handle)` on the original handle. Check whether the gateway URI can be emergency or otherwise privileged.
- Look for a fix in a later snapshot touching lines 3307–3360.

### CVE-2026-59009 — MmsSmsDatabaseHelper.createCommonTriggers logic error (ID, High) — no diff

- **Where:** `MmsSmsDatabaseHelper.createCommonTriggers` (TelephonyProvider HEAD 1387–1466). It installs the SMS→threads triggers (`createSmsUpdateThreadOnInsertTrigger`, `createSmsUpdateThreadDateSubjectOnUpdateTrigger`, `UPDATE_THREAD_READ_RESTRICTION_ON_*_SMS_TRIGGER`, `UPDATE_CANONICAL_ADDRESS_ON_THREAD_RESTRICTION_CHANGE_TRIGGER`).
- **Likely issue (inference):** triggers copy the message body or snippet of *read-restricted* messages, or OTPs, into `threads.snippet`. `content://mms-sms/conversations` (READ_SMS) exposes that column without the per-message `read_restriction` / OTP redaction.
- Related in-branch commits to diff against:
  - `ea06301` (Bug 519495894, "Handle the snippet restriction with a trigger change")
  - `b4ad634` (Bug 525712160, read_restriction propagation triggers)
  - `5dcd732` (OTP snippet redaction in threads queries)
  - None carries 517377680. Check whether the `createCommonTriggers` triggers still set the snippet from restricted or OTP rows on *update* (not just insert), and whether DB upgrade paths re-create the old triggers.

---

## Process note
Early `git grep`/`git show` calls in the Telecomm and opt/telephony clones printed "Auto packing the repository in background" (git's automatic gc). After that I passed `-c gc.auto=0`. No checkout or manual gc was run, but the clones may have been auto-repacked.
