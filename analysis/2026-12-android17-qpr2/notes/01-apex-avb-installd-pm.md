# 01 — Boot / APEX / installd / PackageManager (Android 17 QPR2)

Scope: CVE-2026-45530 (deep dive), CVE-2026-58967, CVE-2026-55296, CVE-2026-58862, CVE-2026-58999, CVE-2026-59026, CVE-2026-28646, CVE-2026-28628 (no diff).
Analysis only: there is no PoC material here. Line numbers are **pre-fix** (`<sha>^`) unless marked HEAD. Clone roots: `.../scratchpad/qpr2/repos/platform_<repo>`.

| CVE | Component | Entry point | Attacker prereq | Reach conf. | Fix complete? |
|---|---|---|---|---|---|
| CVE-2026-45530 | system/apex apexd `ParseManifest` | `IApexService.submitStagedSession` / `installAndActivatePackage` (via PackageInstaller APEX session), boot scan of `/data/apex/active`, microdroid block APEX | Ability to submit an APEX (INSTALL_PACKAGES/INSTALL_PACKAGE_UPDATES or adb shell) **and** an AVB key accepted for the name. For names such as `.`/`..` that means a key on the brand-new-APEX trust list. The bulletin's "no privileges" claim is not supported by the code paths I reviewed | Low for unprivileged; Medium for a brand-new-APEX key holder | Mostly (allowlist `[A-Za-z0-9_.]`, rejects `.`/`..`). Residual: all-dot names such as `...`, and the reserved name `sharedlibs` (low) |
| CVE-2026-58967 | external/avb `load_and_verify_vbmeta` | Bootloader `avb_slot_verify()` on a LOCKED device | Physical access to rewrite a chained partition. OEM main vbmeta must have a persistent-digest hashtree descriptor **after** a chain descriptor | Medium-low (depends on device layout) | Yes for the two identified overwrite sites |
| CVE-2026-55296 | installd `prepare_app_cache_dir` | `IInstalld.createAppData*` (system_server, on app-data prepare/reconcile); the app influences it through its own `cache`/`code_cache` tree | Installed app (no perms) that can make its cache mode/GID mismatch and win a symlink race | Medium | Yes for that function. **Same pattern unfixed in `fixupAppData` (HEAD)** |
| CVE-2026-58862 | installd `reconcileSdkData` subDirNames | `IInstalld.reconcileSdkData` | Code execution as system_server (uid 1000) | High (given system) | Yes (binder-boundary check + CHECK) |
| CVE-2026-58999 | installd `CacheItem::purge` | `IInstalld.freeCache` (system_server; reachable from app storage-allocation requests, inferred) | Installed app with a tombstoned cache dir that wins a symlink race | Medium | Yes for purge. Discovery (`loadItemsFrom`) is still fts/path based, which is benign as far as I can tell |
| CVE-2026-59026 | frameworks/base PM static-lib checks | `PackageInstaller` session commit of a static shared library APK | Ability to get a package installed (installer app plus user confirmation, or INSTALL_PACKAGES/adb) | Medium | Yes. **Regression introduced by 616cc715741 (Feb 2026)** |
| CVE-2026-28646 | frameworks/base PackageInstallerService dev-verification | `IPackageInstaller.addDeveloperVerificationExperiment` (root/shell only) | adb shell (uid 2000) | High (for shell) | Partial: shell can still inject a "verified PASS" result. Also, the function named in the bulletin does not exist |
| CVE-2026-28628 | pvmfw `gpt.rs load_and_sync` (no diff) | — | physical | n/a | n/a. `load_and_sync` is actually in GBL (`bootable/libbootloader`), not pvmfw |

---

### CVE-2026-45530 — APEX manifest name not validated (`.`/`..`/path chars) (EoP, Critical; system/apex apexd)

- **Fix mapping:** `platform_system_apex` 4789ee9353c6 ("Reject APEX manifests with invalid names"), confirmed by Bug 512102686. Touches `apexd/apex_manifest.cpp`, `apex_manifest.h` and `apex_manifest_test.cpp`. A later commit 48a5662 (StrCat refactor) also touches `apex_manifest.cpp`.

- **Root cause:** `ParseManifest()` checked only that `name` is non-empty (`apexd/apex_manifest.cpp:39-41`). The name is then spliced directly into filesystem paths:
  - Active mount point: `GetActiveMountPoint()` = `"/apex/" + name` (`apexd/apexd.cpp:1199-1201`). With `.` it becomes `/apex/.` (= `/apex` itself). With `..` it becomes `/apex/..` (= `/`). With `a/b` it becomes a nested path.
  - Versioned mount point: `GetPackageMountPoint()` = `/apex/<name>@<ver>` (`apexd.cpp:1191-1193`). The temp variant adds `.tmp` (`:1195-1197`).
  - Staged file in `/data/apex/active`: `StageDestPath()` = `/data/apex/active/<name>@<ver>.apex` (`apexd.cpp:2078-2082`), used with `unlink()` then `link()` (`:2136-2147`). `InstallPackage` uses the same pattern (`target_file`, `apexd.cpp:3753-3760`).
  - Decompressed path: `ProcessCompressedApex()` = `/data/apex/decompressed/<name>@<ver>.decompressed.apex` and `.ota.apex` (`apexd.cpp:2629-2632`, `:2677-2679`).
  - Device-mapper/loop device names: `name` in boot mode, `name@ver` otherwise (`apexd.cpp:1521-1529`).
  - What actually happens with the active mount point: `ActivatePackageImpl()` bind-mounts the versioned mount over the active mount point (`apexd.cpp:1274-1280`). `apexd_private::BindMount()` (`apexd_private.cpp:58-120`) stat()s the target. If the target exists it `umount2()`s it, ignoring errors. If the target is not a directory it unlinks it, and if missing it mkdirs it. It then calls `mount(MS_BIND)`. For `.` this bind-mounts one APEX over the whole `/apex` tmpfs. `/apex` is a shared mount (see the comment at `apexd.cpp:481-488`), so the change propagates. That matches the commit message ("shadow the entire /apex directory").
  - The new check is `ValidateApexName` (post-fix `apex_manifest.cpp:31-44`). It rejects empty names, exactly `.` and `..`, and any character outside `isalnum`/`_`/`.`. That rules out `/`, `@` and `-`.

- **How a name reaches ParseManifest.** Every path goes through `ApexFile::Open()` (`apexd/apex_file.cpp:80-174`). It extracts the **outer zip** entry `apex_manifest.pb` (`:130-144`) and the bundled public key (`:146-156`), then calls `ParseManifest` at `:158`. **No signature or key check happens at this point.** The outer manifest is not covered by AVB; it is covered only by the APK-v2/v3 container signature, which framework PM checks (see below). Callers of `ApexFile::Open`:
  1. **Staged install:** `ApexService::submitStagedSession` (`apexservice.cpp:198`, `CheckCallerSystemOrRoot`) → `SubmitStagedSession` (`apexd.cpp:2876`) → `OpenApexFilesInSessionDirs` (`:2898`, scanning `/data/app-staging/session_<id>/*.apex`, `:1319-1360`) → `VerifyPackagesStagedInstall` (`:2901`, `:904-956`). On the next boot: `ActivateStagedSessions` → `TryActivateStagedSession` → `StagePackagesImpl` (`apexd.cpp:1933-2013`, `:2086-2160`). The pinned-APEX variant uses `ApexFile::Open(dm_device)` + `VerifyPackageBoot` (`:1968-1969`).
  2. **Rebootless install:** `ApexService::installAndActivatePackage` (`apexservice.cpp:544`, system/root, `force` needs debuggable) → `InstallPackage` (`apexd.cpp:3619`).
  3. **Boot scan of data APEXes:** `ApexFileRepository::AddDataApex` scans `/data/apex/active/*.apex` (`apex_file_repository.cpp:392-420`) → `AddDataApexFiles` (`:422-470`). The pinned-image variant is `ScanDataApexFiles` (`apexd.cpp:2423-2451`).
  4. **Pre-installed and compressed APEXes** on read-only partitions (`CollectPreInstalledApex` and related, `apex_file_repository.cpp:145-164`; `ProcessCompressedApex`, `apexd.cpp:2626`). These are trusted inputs (partition images are verified by dm-verity/AVB).
  5. **Microdroid block APEXes:** `ApexFileRepository::AddBlockApex` (`apex_file_repository.cpp:313-388`), via `OnStartInVmMode` (`apexd.cpp:3381-3414`). The host supplies the APEXes. The public key in the metadata is optional ("otherwise we accept it", `:333-338`), and `is_factory` from the host decides the store (`:376`).
  6. Also `RemovePreviouslyActiveApexFiles`, `BackupActivePackages`, `GetActivePackages`, `UnmountAll` and others reopen files that were already accepted.

- **Entry point(s):**
  - `IApexService` (`apexservice`) `submitStagedSession` and `installAndActivatePackage`. Both are callable only by system_server or root (`apexservice.cpp:66-75`). `stagePackages` is root only (`:155`).
  - Framework front end: `PackageInstaller.createSession` with `INSTALL_APEX`. This requires `INSTALL_PACKAGES` or `INSTALL_PACKAGE_UPDATES` (frameworks/base HEAD `PackageInstallerService.java:974-984`). Non-system/shell callers must also pass `checkApexUpdateAllowed`: only the configured modules installer, or an allowlisted vendor APEX installer (`PackageSessionVerifier.java:459-500`). Shell, root and system get `INSTALL_DISABLE_ALLOWED_APEX_UPDATE_CHECK` (`PackageInstallerService.java:993-1000`).
  - Boot-time `apexd` processing of `/data/apex/active` and `/data/app-staging`, which are system-owned.

- **Attacker model / what checks gate the name:**
  - **Framework (system_server)**, in `PackageSessionVerifier.verify` (`:96-118`):
    - `checkApexSignature` (`:136-163`) requires an existing APEX *package* whose name matches the **AndroidManifest.xml package name** of the new file. The new APK container cert must satisfy `INSTALLED_DATA` or `ROLLBACK` capability against it. New APEX package names are rejected ("Attempting to install new APEX package").
    - **Note:** this is decoupled from the `apex_manifest.pb` name that apexd uses. The framework never compares the two before calling apexd (`verifyApex` → `submitSessionToApexService`, `:305-420`). It only parses the APK afterwards (`:405-414`).
  - **apexd key check, keyed on the attacker-supplied name:**
    - `VerifyPackageBoot` (`apexd.cpp:850-876`) → `CheckBundledPublicKeyMatchesPreinstalled` (`:1158-1177`) looks up a pre-installed APEX **by manifest name**. If one exists, the bundled key must equal its key. If none exists, it accepts only if brand-new APEX is enabled and the key is on the brand-new trust list (`VerifyBrandNewPackageAgainstPreinstalled`, `apexd_brand_new_verifier.cpp:31-52`). That list is the `*.avbpubkey` files under `/{system,system_ext,product,vendor,odm}/etc/brand_new_apex/` (`apex_constants.h:108-125`, `apex_file_repository.cpp:490-530`). The per-name version blocklist is applied at `:46-49`.
    - Then `VerifyApexVerity(bundled_key)` (`apex_file.cpp:344-391`) checks that vbmeta is signed by that key.
    - The boot-scan equivalent is `AddDataApexFiles` (`apex_file_repository.cpp:426-457`).
    - Brand-new APEX is off unless the sysprop `apexd.config.brand_new_apex=true` (`apexd_main.cpp:159-162`). That is a device-config property, not app-settable.
  - **Consequence:** an invalid name such as `.` or `..` can never match a pre-installed APEX name, so the preinstalled-key path is unreachable. It is reachable only via (a) the **brand-new APEX path**, with a private key on a partition's brand-new trust list (typically an OEM or partner key, so a partner-to-platform escalation), or (b) **microdroid block APEXes**, where the host is the supplier (the pVM guest's view of its host). In both cases the attacker also needs a way to submit: system_server/root, or an app with INSTALL_PACKAGES/INSTALL_PACKAGE_UPDATES that passes the framework container-cert check, or adb shell.
  - **Can the name bug be hit before key verification?** `ParseManifest` itself always runs on unauthenticated data. However, I found **no filesystem operation derived from the name before `CheckBundledPublicKeyMatchesPreinstalled`** on the install paths:
    - `SubmitStagedSession`: Open → `VerifyPackagesStagedInstall` → `VerifyPackageBoot` first. Temp mounts happen only in `RunVerifyFnInsideTempMounts` (`apexd.cpp:737-771`), after `VerifyPackageBoot` at `:906-908`.
    - `InstallPackage`: the name is only used as a map lookup in `GetLatestMountedApex` (`:3637`) before `VerifyPackageNonStagedInstall` → `VerifyPackageBoot` (`:3477-3479`). The first name-derived path is the `link()` at `:3751-3756`, after verification.
    - `StagePackagesImpl`: `VerifyPackageBoot` (`:2107`) runs before `link()` (`:2144`). The exception is the CTS shim APEX (`:2101-2104`), but the shim's name is fixed by the preinstalled lookup.
    - Boot scan: the key check in `AddDataApexFiles` happens before activation.
    - Inside `MountPackageImpl`, `mkdir(mount_point)` (`apexd.cpp:494`) precedes `VerifyApexVerity` (`:552`). It is still after the preinstalled-key check in every caller except block APEX / VM mode.
  - **Conclusion (medium-high confidence):** on the phone, triggering a name-derived path operation needs a key accepted for that name. The "no additional execution privileges / Critical" rating is not explained by the code reviewed. Possibilities a human should check:
    - (i) production devices shipping `apexd.config.brand_new_apex=true` with a trust-list key whose private half is public, for example an AOSP test key (check device images for `etc/brand_new_apex/*.avbpubkey`);
    - (ii) Google treating partner/brand-new keys as lower trust than platform;
    - (iii) a path I have not seen (for example `apexd --otachroot-bootstrap`, `OnOtaChrootBootstrap` `apexd.cpp:3416`, which handles staged and OTA APEXes in update_engine postinstall).
  - Device-mapper naming is a further constraint, an inference about kernel behaviour: `dm-ioctl` rejects device names containing `/`. So names with `/` would fail at verity device creation for `/data` APEXes, because the boot-mode device name is the APEX name (`apexd.cpp:1522-1523`). `.` and `..` contain no `/`, which is consistent with the commit focusing on them.

- **Reach path (staged install, to the patched code and to the effect):**
  1. `PackageInstallerService.createSession` (`INSTALL_APEX`) → session commit → `PackageSessionVerifier.verify` (`PackageSessionVerifier.java:96`) → `checkApexSignature` (`:136`) → `verifyStaged`/`verifyApex` (`:230`, `:305`) → `ApexManager.submitStagedSession` (`:404`)
  2. → `ApexService::submitStagedSession` (`apexservice.cpp:198`) → `SubmitStagedSession` (`apexd.cpp:2876`) → `OpenApexFilesInSessionDirs` (`:2898`) → `OpenApexFiles` (`:786-800`) → `ApexFile::Open` (`apex_file.cpp:80`) → **`ParseManifest`** (`apex_file.cpp:158`; `apex_manifest.cpp:30-48`)
  3. → `VerifyPackageBoot` (`apexd.cpp:907`) → `CheckBundledPublicKeyMatchesPreinstalled` (`:1158`), with the brand-new path required for invalid names → `RunVerifyFnInsideTempMounts` → `MountPackageImpl` at `/apex/<name>@<ver>.tmp` (`:756-766`, `:453-640`)
  4. Reboot → `ActivateStagedSessions` → `StagePackagesImpl` → `link()` to `/data/apex/active/<name>@<ver>.apex` (`:2144`) → `AddDataApex` → `ActivateApexPackages` → `ActivatePackageImpl` (`:1225-1291`) → `BindMount("/apex/<name>", "/apex/<name>@<ver>")` (`:1277-1279`)

- **Preconditions / gating:**
  - Brand-new APEX sysprop and trust list on the device, or a VM/microdroid context.
  - Framework container-cert check on an existing APEX package name.
  - `checkApexUpdateAllowed` (modules installer) unless the caller is shell/root/system.
  - On devices with FS checkpointing, staged APEX activation requires checkpoint mode (`apexd.cpp:1937-1946`).
  - Other branches: `apexd/apex_manifest.cpp` on the public `android16-qpr2-release`, `android16-release`, `android15-qpr2-release`, `android14-qpr3-release` and `main` branches does **not** contain `ValidateApexName` (Gitiles fetch, 2026-12-04). Whether partner security branches got it is unknown.

- **Impact:** An APEX accepted under name `.` gets bind-mounted over `/apex`, shadowing every APEX: ART, bionic (`/apex/com.android.runtime`), conscrypt, and the rest. All processes started afterwards, including init services, zygote and system_server on the next boot, would load attacker code. That amounts to full system code execution and persistence across reboots. `..` would try to bind over `/`. Names containing `/` could target nested paths, but dm naming likely blocks this for data APEXes. Through the `/data/apex/active` link, a name like `../x` could in principle write a hard link outside the directory (`StageDestPath`), but that also happens only after the key check.

- **Fix assessment:** The fix is centralised in `ParseManifest`. Because `ApexFile::Open` is the single choke point for zip manifests, it also covers block APEXes, decompressed APEXes and the boot scan. Variant leads:
  - (low) The allowlist still accepts all-dot names such as `...` or `....`. These are harmless as path components; `/apex/...` is an ordinary directory.
  - (low) It accepts names equal to fixed entries under `/apex` or `/data/apex`. I could not find a `sharedlibs` constant in apexd (`git grep` found nothing), so it is unverified whether `/apex/sharedlibs` or similar reserved names exist in this release. Worth a quick check against linkerconfig and init.
  - (low) `std::isalnum(char)` on bytes ≥0x80 is technically UB with a signed char. bionic returns false for negative values, so these names are rejected.
  - (low-medium) `libs/libapexutil/apexutil.cpp:37-80` (`ParseApexManifest`) and the Rust `libapexsupport/src/apexinfo.rs:85` parse manifests from mounted `/apex/*` directories without name validation. Those inputs are already apexd-validated, but they are worth checking for other uses.
  - (medium) The framework does not tie the AndroidManifest package name to the `apex_manifest.pb` name before apexd verification. An APEX container that is legitimately signed for package X can carry any apexd name. apexd's key check still gates this, but it is a design gap worth noting.
  - (low) For microdroid, host-chosen names were previously unvalidated, and the guest's DICE measurement includes `manifest_name` (`guest/microdroid_manager/src/dice.rs:124-141`). This fix now constrains them.

- **Verification notes:** The commit says "Test: atest ApexTestCases". It adds unit tests `ApexManifestTest.InvalidNameDot`, `InvalidNameDotDot`, `InvalidNameIllegalChar` (`@`) and `InvalidNameHyphen` (`-`). After the fix, `ApexFile::Open` fails with "APEX name can't be "." or ".."" or "contains invalid character". Staged sessions fail at `submitStagedSession`, and boot-scan files are logged as "Failed to open" and skipped. **Behavioural risk:** any existing APEX whose name contains `-` or other characters outside the allowlist would now fail to open. That includes vendor APEXes on read-only partitions, which would break boot for that APEX, so check partner APEX names.

---

### CVE-2026-58967 — chained-vbmeta verification error masked by persistent-digest hashtree (EoP physical, High; external/avb)

- **Fix mapping:** `platform_external_avb` 3575ab656870 ("Fix verification bypass in chained vbmeta partitions"), confirmed by Bug 508699691. Touches `libavb/avb_slot_verify.c` only.

- **Root cause (inside `load_and_verify_vbmeta`, `avb_slot_verify.c`):**
  1. **CHAIN_PARTITION branch** (`:1036-1095`). When the recursive call fails, it sets `ret = sub_ret` and goes to `out` only if `!result_should_continue(ret)` (`:1089-1094`). The "continuable" errors are VERIFICATION, ROLLBACK_INDEX and PUBLIC_KEY_REJECTED (`:58-75`). The branch did **not** consult `allow_verification_error`, so a locked device kept processing descriptors after a chained-partition verification failure. Compare the HASH branch, which does check it (`:1017-1031`).
  2. **HASHTREE branch** with `root_digest_len == 0` (persistent digest, `:1170-1257`). It assigns the top-level `ret = read_persistent_digest(...)` (`:1236-1243`) and `ret = avb_add_root_digest_substitution(...)` (`:1245-1253`). On success this **overwrites** the earlier `ERROR_VERIFICATION`/`PUBLIC_KEY_REJECTED`/`ROLLBACK_INDEX` with OK.
  3. The result: `avb_slot_verify()` sees `ret == OK` for the main vbmeta (`:1545-1566`) and proceeds to build the cmdline and return success.
  4. The failed chained partition's data stays loaded into `slot_data`. `load_and_verify_hash_partition` keeps loaded data whenever `result_should_continue(ret)` (`:453-470`), and that includes VERIFICATION failures.

- **Entry point(s):** The bootloader's call to `avb_slot_verify()` with `AVB_SLOT_VERIFY_FLAGS_NONE` (locked) while booting the slot. libavb is vendored into OEM bootloaders, and also into GBL, u-boot and cuttlefish.

- **Attacker model:** Physical access, or an attacker who already has root and wants persistence, who can modify a **chained** partition (its footer vbmeta or its contents) on a locked device. They do not need to modify the signed main vbmeta. They also need the OEM's **main vbmeta** to contain, **after** the chain descriptor, a hashtree descriptor with a persistent digest (built with `avbtool --use_persistent_digest`), and the bootloader must implement `read_persistent_value` with that value present. Otherwise `read_persistent_digest` returns an error (`:169-172`, `:202-219`), which preserves the failure. Descriptor order matters: if the persistent-digest descriptor comes first, the later chain failure is not overwritten.

- **Reach path:** `avb_slot_verify` (`:1417`) → `load_and_verify_vbmeta("vbmeta", is_main)` (`:1545`) → descriptor loop (`:1006`) → `CHAIN_PARTITION` → recursive `load_and_verify_vbmeta(chain)` returns an error → not fatal (`:1089-1094`) → later `HASHTREE` with `root_digest_len==0` → `ret = read_persistent_digest()` = OK (`:1236`) → `out:` returns OK → `avb_slot_verify` succeeds (`:1563-1571`).

- **Preconditions / gating:**
  - The device-specific vbmeta layout described above. Persistent digests are uncommon; their prevalence on shipping devices is unknown.
  - In a chained vbmeta frame, vbmeta signature, key and rollback failures with `!allow_verification_error` already `goto out` (`:815`, `:866`, `:916`, `:940`), so only the main frame is affected.
  - Android userspace (`fs_mgr`/`libfs_avb`) separately verifies chained vbmeta for dm-verity partitions. That is an inference from general knowledge, not checked here. So the strongest impact is probably on partitions consumed directly by the bootloader through chained hash descriptors (boot, init_boot, vendor_boot, dtbo).
  - Other branches: the chain-branch `!allow_verification_error ||` guard is **absent** on public `android14-qpr3-release` through `android16-qpr2-release` and on `main` (Gitiles content check, 2026-12-04). Fixing devices requires bootloader updates.

- **Impact:** Verified-boot bypass on a locked device, giving a persistent modified kernel/ramdisk or other chained images. The device still reports a locked/green state, so attestation and keys bound to verified-boot state may remain available. That last point is an inference.

- **Fix assessment:** The fix covers both issues: the chain branch now honours `allow_verification_error`, and the hashtree branch uses a local `sub_ret`. I found no other `ret = <success-able call>` assignments in the loop. Leads for review:
  - (medium) With `allow_verification_error=true` (unlocked), the same masking still happens by design, but `ret` is now preserved. Confirm the return value is still the error.
  - (low) `load_requested_partitions` (`:487-553`) also sets `ret` from sub-calls. Check whether any success overwrites a prior error there.
  - (low) Downstream ports may have copied the old logic: GBL's Rust `libavb` bindings, pvmfw's use of `avb_slot_verify`, and u-boot.

- **Verification notes:** The commit cites `atest libavb_host_unittest`, but no new test is visible in the diff. Observable difference: with the layout above and a tampered chained partition on a locked device, pre-fix returns `AVB_SLOT_VERIFY_RESULT_OK` and post-fix returns `ERROR_VERIFICATION`, `PUBLIC_KEY_REJECTED` or `ROLLBACK_INDEX`.

---

### CVE-2026-55296 — `prepare_app_cache_dir` follows symlinks during GID/mode fix-up (EoP, High; frameworks/native installd)

- **Fix mapping:** `platform_frameworks_native` 40ed183743d6, confirmed by Bug 512105938. Touches `cmds/installd/utils.cpp`, `utils.h` and `tests/installd_utils_test.cpp`. It also rewrites `calculate_tree_size`.

- **Root cause:** `prepare_app_cache_dir` (`cmds/installd/utils.cpp:1153-1218`) runs a fix-up walk when the app's `cache`/`code_cache` directory has the right UID but the wrong GID or mode (`:1172-1185`). The walk uses path-based `fts_open(..., FTS_PHYSICAL)` (`:1192`). For post-order directories (`FTS_DP`) it calls `chmod(p->fts_path, 02771)` and then falls through to `chown(p->fts_path, -1, cacheGid)`. For regular files it calls `chown(p->fts_path, ...)` (`:1198-1207`). `chmod`/`chown` follow symlinks in the **final** component, and every call resolves the whole path again. The app owns the tree, so it can swap a subdirectory or file for a symlink between fts's `lstat` and the post-order visit. installd, running as root, then changes mode and GID on the symlink target. A swap at an intermediate component works the same way. `calculate_tree_size` (`:423-475`) shares the fts pattern, but only measures.

- **Entry point(s):** `IInstalld.createAppData` / `createAppDataBatched` (`InstalldNativeService.cpp`, `ENFORCE_UID(AID_SYSTEM)` at `:806`) → `createAppDataDirs` (`:752-799`) → `prepare_app_cache_dir(path,"cache"|"code_cache",02771,uid,cacheGid)` (`:775-776`). It is also reached via `reconcileSdkData` for SDK-sandbox dirs (`createAppDataDirs` at `:1142` in fbf94f0^). system_server calls these during app-data preparation (install/update, user unlock, reconcile). The exact Java call sites were not re-traced here; that is an inference based on AppDataHelper.

- **Attacker model:** An installed app with no permissions. It can chmod/chgrp its own `cache` dir (it owns it), which creates the mismatch and triggers the slow path. It fills `cache/` with a deep or wide tree to widen the window, then races a symlink swap. It needs a later `createAppData` call for its package, for example at the next boot or user unlock, or when its own update is installed. The timing is not under precise attacker control.

- **Reach path:** system_server `Installer.createAppData*` → `InstalldNativeService::createAppDataLocked` (`:801`) → `createAppDataDirs` (`:752`) → `prepare_app_cache_dir` wrapper (`:607-619`) → `utils.cpp prepare_app_cache_dir` (`:1153`) → fts loop `chmod`/`chown` (`:1196-1215`).

- **Preconditions / gating:**
  - The directory must already exist with the matching UID (`:1173-1177`).
  - SELinux limits targets to file types installd may `setattr` on. installd is broadly privileged over app data (`app_data_file` of other apps, `privapp_data_file`, and so on), so cross-app compromise is the likely ceiling. Exact policy was not checked.
  - Public `android14-qpr3`, `15-qpr2` and `16-qpr2` release branches lack `traverse_dir_recursive`, so they are likely affected (Gitiles content check).

- **Impact:** A confused deputy. The target gets GID set to the app's cache GID, and directories get mode 02771. App processes typically carry their cache GID as a supplementary group (inference from `ProcessList`; verify), so this grants group rwx on another app's or system's files and directories. The result is cross-app data access or modification, and possibly code injection where the target holds code (for example another app's `code_cache`).

- **Fix assessment:** The new `traverse_dir_recursive` (post-fix `utils.cpp:~440-530`) uses `openat(O_NOFOLLOW|O_DIRECTORY)`, `fstatat(AT_SYMLINK_NOFOLLOW)`, `fchmod`/`fchown` on fds and `fchownat(AT_SYMLINK_NOFOLLOW)`, plus an XDEV check. The root is opened with `O_NOFOLLOW` and the UID is re-checked on the fd. Residual issues and leads:
  - (**medium-high**) `InstalldNativeService::fixupAppData` at **HEAD** (`InstalldNativeService.cpp:1517-1610`) has the identical pattern: path-based fts, `chmod(p->fts_path, 02771)`, `chown(p->fts_path, -1, expected)` (`:1587-1596`). It walks all of `/data/user/<u>` and `/data/user_de/<u>`, and the app controls content and GID (fix-up happens only if the GID is `uid` or `cache_gid`, which the app can set). It is triggered by system_server, typically on OTA or fingerprint change (inference), so timing is harder.
  - (medium-low) `chown_app_dir` (HEAD `:662-693`) and `chown_app_profile_dir` (HEAD `:700-745`) use `lchown(p->fts_path)`, which is safe for the final component but racy at intermediate components. The `chown(...)` of the reference-profile root at HEAD `:728` follows symlinks.
  - (low) `CrateManager.cpp:64` uses fts as well; check what it does per entry.
  - (low) There is a TOCTOU between the root `stat(path)` (`:1157`) and the `open(O_NOFOLLOW)`. The post-fix code re-checks the UID on the fd, so this is fine.

- **Verification notes:** The commit cites `atest installd_utils_test`, with new tests for `CalculateTreeSize_SymlinkNotFollowed`, the `prepare_app_cache_dir` symlink cases and the XDEV boundary. Observable difference: post-fix, a symlink inside `cache/` keeps the target's mode and GID unchanged (only the link itself is `fchownat`'d), and mounts inside the tree are not descended.

---

### CVE-2026-58862 — `reconcileSdkData` subDirNames path traversal (EoP, High; System privileges; installd)

- **Fix mapping:** `platform_frameworks_native` fbf94f0def40, confirmed by Bug 512105583. Touches `InstalldNativeService.cpp`, `utils.cpp` and `installd_service_test.cpp`.

- **Root cause:** `InstalldNativeService::reconcileSdkData` (`InstalldNativeService.cpp:1067-1152`, fbf94f0^) validates the uuid and package name but not the entries of `subDirNames`. `create_data_misc_sdk_sandbox_sdk_path()` (`utils.cpp:269-275`) concatenates `.../misc_{ce,de}/<user>/sdksandbox/<pkg>/<subDirName>`, and the code then calls `createAppDataDirs(path, sandboxUid, AID_NOBODY, previousSandboxUid, cacheGid, seInfo, 0700|S_ISGID, ...)` (`:1126-1147`). That means `mkdir`/chmod/chown of an arbitrary directory, `chown_app_dir` of an arbitrary tree when `previousAppId` differs (`:752-760`), `prepare_app_cache_dir` on `<path>/cache` and `<path>/code_cache`, and `restorecon` with a caller-chosen `seInfo`. Deletion uses only names enumerated from disk (`:1105-1117`), so it is not traversal-controlled.

- **Entry point(s):** `IInstalld.reconcileSdkData(ReconcileSdkDataArgs)` (`:1047-1054`, then `ENFORCE_UID(AID_SYSTEM)` at `:1072`). Framework callers: `PackageManagerService.reconcileSdkData` (HEAD `PackageManagerService.java:9196-9204`) via `PackageManagerLocal.reconcileSdkData` (`PackageManagerLocalImpl.java:54-57`). The SDK sandbox module uses this; the names are SDK package names plus a random suffix.

- **Attacker model:** Code execution as system_server, or as a module running in system_server, matching the bulletin's "System execution privileges needed". I found no path where an unprivileged app controls `subDirNames`: they derive from installed SDK-library package names, which PM validates. Treat this as hardening of the system_server→installd (root) boundary.

- **Reach path:** system_server → `IInstalld.reconcileSdkData` → `:1067` → loop `:1124` → `create_data_misc_sdk_sandbox_sdk_path` (`utils.cpp:269`) → `createAppDataDirs` (`:1142`).

- **Preconditions:** SDK sandbox enabled. SELinux on installd bounds the targets.

- **Impact:** From system_server: root-level directory creation, ownership changes and relabeling (via `seInfo` restorecon) outside the sdksandbox tree, including areas system_server cannot normally touch. This is an inter-sandbox and SELinux-domain escalation.

- **Fix assessment:** `CHECK_ARGUMENT_FILE_NAME` on each name at the binder boundary, plus `CHECK(is_valid_filename)` in the path builder, closes it. Leads:
  - (medium) Other `IInstalld` methods that take free-form names or paths from system_server. The parallel commit 69b00b67 ("validate moveCompleteApp paths and seInfo against traversal") suggests a sweep is under way. Audit `seInfo` handling in `createAppData`, the `snapshot`/`restore` APIs and `migrateAppData`.
  - (low) `restorecon` with an arbitrary `seInfo` string in `reconcileSdkData` itself.

- **Verification notes:** The commit cites `atest installd_service_test` and the new `ReconcileSdkData_InvalidSubDirNamesFail` test (`../bar`, `baz/..`, empty name, embedded NUL), which now get `EX_ILLEGAL_ARGUMENT`.

---

### CVE-2026-58999 — `CacheItem::purge` truncate/unlink follow symlinks (EoP, High; installd)

- **Fix mapping:** `platform_frameworks_native` 6f600c0b91b4, confirmed by Bug 512106288. Touches `cmds/installd/CacheItem.{cpp,h}`, `CacheTracker.{cpp,h}` and `installd_cache_test.cpp`.

- **Root cause:** `CacheItem::purge` (`CacheItem.cpp:69-131`) rebuilds a path string (`buildPath`). For tombstoned items it calls `truncate(p->fts_path, 0)` (`:92`) or `truncate(path, 0)` (`:122`). Otherwise it calls `unlink`/`rmdir` (`:97`, `:106`, `:112`, `:127`). `truncate()` follows symlinks, and every call re-resolves the full path. The app can (a) swap a regular file for a symlink after the fts classification, or (b) swap any ancestor directory under its own `cache/` for a symlink. Either way, root installd truncates or unlinks arbitrary files.

- **Entry point(s):** `IInstalld.freeCache(uuid, targetFreeBytes, flags)` (`InstalldNativeService.cpp:2348`, item purge at `:2516` in 6f600c0b^) with `FLAG_FREE_CACHE_V2`. `CacheTracker::loadItems` (`CacheTracker.cpp:166-172`) builds items from each app's `cache`/`code_cache`. system_server calls `freeCache` when storage is requested or low. Apps can cause this via the public `StorageManager.allocateBytes()` API, which asks PM to free cache (inference; the Java path was not traced line-by-line here).

- **Attacker model:** An installed app with no permissions. It marks a cache subdirectory as a tombstone (the public `StorageManager.setCacheBehaviorTombstone` API sets `user.cache_tombstone`), plants files, and races symlink swaps. It needs its cache to be selected for purging: over quota, or `DEFY_QUOTA`.

- **Reach path:** system_server `freeStorage` → `IInstalld.freeCache` (`:2348`) → `CacheTracker` → `loadItemsFrom` (`CacheTracker.cpp:99-140`) → `item->purge()` (`:2516`) → `truncate`/`unlink` (`CacheItem.cpp:92-127`).

- **Preconditions:** Free-cache V2 path. SELinux on installd bounds which file types can be truncated or unlinked; cross-app data is likely in reach. Public `android14` through `16` release branches still have path-based purge (inference: the fix is not present in the fetched content; CacheItem was not fetched separately).

- **Impact:** Truncation or deletion of arbitrary installd-writable files, giving cross-app data destruction and possibly integrity attacks (for example truncating another app's databases or config). The fix's added `O_NONBLOCK` also addresses a FIFO-based installd hang (DoS).

- **Fix assessment:** The fix opens from a trusted root (the package dir) with `open_path_recursive`/`open_parent_recursive` using O_NOFOLLOW, and walks with `openat`/`fstatat`/`unlinkat` plus O_NOFOLLOW/O_NONBLOCK truncation. That closes this issue. Leads:
  - (low) Discovery in `loadItemsFrom` is still path-based fts (HEAD `CacheTracker.cpp:103`), but it only stats.
  - (low) `mRoot` is the package data path from `mDataPaths`. Verify that `/data/user/<u>/<pkg>` itself cannot be replaced by the app; its parent is system-owned, so it probably cannot.
  - (medium) Same family: see the `fixupAppData` lead under CVE-2026-55296.

- **Verification notes:** The commit cites `atest installd_cache_test`, with new `FreeCache_Tombstone_Symlink` and an updated `FreeCache_Tombstone`. Post-fix, symlinks inside tombstoned directories are unlinked rather than followed, and empty non-tombstone root directories are deleted.

---

### CVE-2026-59026 — static shared library checks keyed on synthetic package name (EoP, High; frameworks/base PM)

- **Fix mapping:** `platform_frameworks_base` 009ea68d1d53 ("Replace synthetic package name check with manifest package name"), confirmed by Bug 471797571. Touches `InstallPackageHelper.java` and `SharedLibrariesImpl.java` (one line each).

- **Root cause:** Static shared libraries are renamed to the synthetic name `<manifestPkg>_<libVersion>` early in `preparePackage` (`InstallPackageHelper.java:1834-1836`; `PackageManagerService.java:3110-3118`). The index `mStaticLibsByDeclaringPackage` is keyed by the **declaring (manifest) package name** (`SharedLibrariesImpl.java:774-783`; `AndroidPackageUtils.createSharedLibraryForStatic`, `:104-113`, which uses `getManifestPackageName()`). Two lookups use the synthetic name, which never matches:
  - (a) The `InstallPackageHelper.java:1968-1993` block. Here `getStaticLibraryInfos(parsedPackage.getPackageName())` (`:1970-1971`) is always null for static libs. That skips the "same package must declare the same library name" check (`:1979-1984`) and the assignment of `signatureCheckPs` from `getStaticSharedLibLatestVersionSetting` (`:1990-1991`).
  - (b) The fallback in `getStaticSharedLibLatestVersionSetting` (`SharedLibrariesImpl.java:429-439`), used when installing a version lower than all installed ones. It is also used by reconcile (`ReconcilePackageUtils.java:137-142`).
  - Net effect: a static library that (i) reuses an existing static lib's manifest package name but declares a different lib name, or (ii) declares an existing lib name with a version below all installed versions, gets **no signature-continuity check** against the existing package. The commit's test note ("POC... after this change, it fails with a signature match error") agrees.
  - **This is a regression.** 616cc715741 (Feb 2026, Bug 471796956, "[PM] Prevent bypass of static library package name checks") restructured this code. Previously, static libs always went through `getLatestStaticSharedLibraVersion(parsedPackage)`, and the public `android14` through `16` release branches still have that older structure (Gitiles: `getLatestStaticSharedLibraVersion` present, `IPH` lines ~1393/1629/1736).

- **Entry point(s):** `PackageInstaller` session commit (`IPackageInstaller.createSession`/`commit`) of an APK declaring `<static-library>`, also via adb `pm install`.

- **Attacker model:** Someone able to get an APK installed: an installer app with `REQUEST_INSTALL_PACKAGES` plus user confirmation, a silent installer with `INSTALL_PACKAGES`, or adb. The bulletin says no user interaction; that would fit a privileged or store installer delivering an attacker-supplied APK (inference).

- **Reach path:** `PackageInstallerSession` commit → `InstallPackageHelper.installPackagesTraced` → `preparePackage` (`:1723`) → rename (`:1836`) → static-lib block (`:1968-1993`) skipped → `ReconcilePackageUtils.reconcilePackages` → `getStaticSharedLibLatestVersionSetting` (`SharedLibrariesImpl.java:400-441`) returns null → `signatureCheckPs = scannedPackageSetting` (null for a new synthetic name) → signature checks pass vacuously (`ReconcilePackageUtils.java:143-170`).

- **Preconditions:** A victim static shared library must already be installed. Only builds containing 616cc715741 are affected; public A14–A16 release branches appear not to contain it.

- **Impact:** An attacker-signed package becomes registered under the same declaring package as a victim's static library, or as an older version of the victim's library. Concrete downstream abuse was not determinable from the diff. Clients bind with `uses-static-library` certDigest at install time, so injecting into existing clients is not obvious. Candidates to check:
  - (low-medium) identity confusion in APIs that resolve the declaring package (`getLibraryPackage`, `SharedLibrariesImpl.java:307+`, uninstall-by-declaring-package);
  - (low-medium) clients installed later that specify the lower version;
  - (low-medium) static libs that ship as part of an APEX or system image.

- **Fix assessment:** Both synthetic-name lookups are now manifest-name lookups. Leads:
  - (medium) Audit every remaining `getStaticLibraryInfos(` and `mStaticLibsByDeclaringPackage` use for the same synthetic/manifest mix-up, including deletion paths in `SharedLibrariesImpl.java:826-840` and `removeSharedLibrary`.
  - (medium) Re-review the rest of 616cc715741, since it introduced this bug.
  - (low) The SDK-library path (`:1955-1965`) uses `getSdkLibraryName()` and was unchanged.

- **Verification notes:** The commit's test is manual only ("install POC app"). Post-fix, installing a mismatched-cert static library sharing an existing static lib's manifest package fails with a signature mismatch or `INSTALL_FAILED_DUPLICATE_PACKAGE`. `SharedLibrariesImplTest` from 616cc715741 is a starting point for a regression test.

---

### CVE-2026-28646 — developer-verification experiment can lower the per-user verification policy (EoP, High; frameworks/base PackageInstallerService)

- **Fix mapping:** `platform_frameworks_base` 685359a13e54, confirmed by Bug 485379824. Touches `PackageInstallerService.java` and `PackageInstallerServiceTest.java`.
  - **Mismatch:** the bulletin names `setDeveloperVerificationResult`, and no method of that name exists in `PackageInstallerService` at 685359a13e54^. The commit patches `addDeveloperVerificationExperiment`. The bug ID matches, so either the bulletin text is loose (likely) or another fix with this bug ID exists elsewhere. `git log --grep=485379824` from this commit to HEAD over `services/core/java/com/android/server/pm/` returned nothing.

- **Root cause:** `addDeveloperVerificationExperiment(pkg, verificationPolicy, results)` (`PackageInstallerService.java:2172-2184`) checks only that the caller is root/shell (`PackageManagerServiceUtils.isRootOrShell`, `:1260-1262`). It then stores an experiment in `DeveloperVerifierExperimentProvider.addExperiment` (`:48-75`, 10-minute TTL). When any installer later starts a session for that package, `PackageInstallerSession.startDeveloperVerificationSession` (`PackageInstallerSession.java:3346-3361`) **skips the real verifier**. `runNextExperiment` (`DeveloperVerifierExperimentProvider.java:115-183`) applies `onVerificationPolicyOverridden(policy)` (`PackageInstallerSession.java:3508-3518`, which checks only that the value is valid) and then injects the configured result. Pre-fix, this let shell set a policy **less strict** than the per-user policy chosen by the verifier or delegate through `setDeveloperVerificationPolicy` (`:2080-2110`), for example `NONE` when the user is on `BLOCK_FAIL_CLOSED`. Policy constants: NONE=0, FAIL_OPEN=1, FAIL_WARN=2, FAIL_CLOSED=3 (`PackageInstaller.java:920-949`).

- **Entry point(s):** `IPackageInstaller.addDeveloperVerificationExperiment` (binder `package` → `PackageInstallerService`), normally through the `pm` shell command.

- **Attacker model:** adb shell (uid 2000) or root. The experiment applies to **any** installer's later session for that package name (`PackageInstallerSession.java:3353`), so it affects installs that are not adb installs.

- **Reach path:** `IPackageInstaller.addDeveloperVerificationExperiment` (`:2172`) → `DeveloperVerifierController.addExperiment` (`DeveloperVerifierController.java:936-938`) → `ExperimentProvider.addExperiment` (`:48`). Later: an installer's session → `startDeveloperVerificationSession` (`PackageInstallerSession.java:3346`) → `startLocalExperiment` (`DeveloperVerifierController.java:958-960`) → `runNextExperiment` (`:115`).

- **Preconditions:** The developer-verification feature is present (a verifier package is configured). Shell access requires adb/developer options, and the DPM `DISALLOW_DEBUGGING_FEATURES` restriction would block it. The method also exists on public `android16-qpr2-release` (Gitiles: `addDeveloperVerificationExperiment` present), so QPR2 of A16 is likely affected as well.

- **Impact:** A shell user can lower an admin- or verifier-chosen developer-verification policy for an install, for example to let an unverified app through for a user under FAIL_CLOSED.

- **Fix assessment: partial / defense-in-depth.** The new check (post-fix `PackageInstallerService.java:2180-2188`) rejects `verificationPolicy < mDeveloperVerificationPolicyPerUser.get(callerUserId)`. Leads:
  - (**medium-high**) Shell can still configure `STATUS_COMPLETED_WITH_PASS` at an equal or stricter policy. `runNextExperiment` then delivers "verified" without consulting the verifier (`DeveloperVerifierExperimentProvider.java:136-140`), so the verification **result** remains forgeable by shell. If the threat model treats shell as untrusted for this feature, the fix does not close that.
  - (medium) The policy comparison uses the **caller's** user ID, and shell is user 0. Experiments are keyed by package only and apply to sessions in any user, so a stricter policy in a secondary or work profile is not enforced.
  - (low) The check reads the policy at experiment creation. If the user's policy is later raised, the stale experiment (up to 10 minutes) still applies the lower one.
  - (low) There is no validity check on `verificationPolicy` at creation. `onVerificationPolicyOverridden` validates later.

- **Verification notes:** The commit cites `atest PackageInstallerServiceTest` (`testAddDeveloperVerificationExperiment_lessStrictPolicy_throwsException`). Post-fix, `pm` gets `IllegalArgumentException("Cannot override developer verification policy to a less strict one")`.

---

### CVE-2026-28628 — pvmfw `gpt.rs load_and_sync` (no diff recovered)

- **Location note:** There is no `load_and_sync` in `packages/modules/Virtualization` HEAD: `guest/pvmfw/src/gpt.rs` defines `Partition`/`Partitions`/`Header` and `get_by_name`, and `git grep load_and_sync -- guest/pvmfw/src/` finds nothing. The function **does exist** in GBL: `bootable/libbootloader/gbl/libstorage/src/gpt.rs`, `pub(crate) async fn load_and_sync` (around line 698 on public `main`), with `check_header` (:121) and `check_entries` (:210). "Physical EoP" fits a bootloader GPT-restore bug better than pvmfw. **Likely the bulletin's component attribution is off and the bug is in GBL libstorage.** That repo is not cloned here.
- **What to look for in `load_and_sync`:**
  - the restore direction when one copy is invalid (secondary copied over primary at :731-743 and the reverse at :744-765);
  - whether a validly CRC'd but attacker-crafted secondary can overwrite a good primary;
  - `is_consistent` (:773-780), which compares headers only. Entries are covered via `entries_crc`, but check that the `(Ok,Ok)` case with inconsistent headers always restores from primary;
  - the computed secondary entries position (`GPT_MAX_NUM_ENTRIES_SIZE` versus the header's `entries_count`);
  - `block_size` cleared during sync, and the error paths that leave the buffer half-updated.
- **Side note on pvmfw (low confidence, not the CVE):** pvmfw's `Header::is_valid` (`guest/pvmfw/src/gpt.rs:174-181`) does not check header or entries CRCs. `Partition::new` (`:59-63`) does not validate `first_lba <= last_lba` or the range against the disk or usable LBAs. The host controls the instance image in the pVM threat model, so the `vm-instance` partition range could overlap the GPT itself. Worth a quick look by whoever owns pvmfw.

---

## Cross-cutting observations
- The installd fixes are part of a series by the same author: 68002436 (clear*Directory symlink hardening), f221c839, 5e2ee5cc, 69b00b67 (moveCompleteApp/seInfo traversal), plus the three here. The **unfixed fts + `chmod`/`chown` in `fixupAppData` (HEAD `InstalldNativeService.cpp:1517-1610`)** is the clearest remaining sibling.
- Three fixes are marked "autogenerated by MendIt": the apex, avb and PIS ones. Review them for minimal or partial scope; see the 28646 notes.
