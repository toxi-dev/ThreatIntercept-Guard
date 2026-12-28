# ThreatIntercept Guard for Android 0.1.20

Local-first security inspection and opt-in live protection for Android 8+. Quick scan inspects visible installed APKs. Full scan and live protection cover readable shared storage when the user explicitly grants access; private app data, system partitions and inaccessible files remain outside scope. Foreground protection needs visible notifications, can be stopped at any time, and reports exclusions and stale/pending inspection. There is no root, device-admin, accessibility interception or VPN/TLS interception.

The native app includes local SHA-256 and static inspection, updated research indicators, link inspection without visiting URLs, optional Android traffic statistics, recoverable quarantine, and signed app updates. Keep platform security enabled. No match is not a guarantee of safety; Guard does not claim a broad signature engine or guaranteed immediate coverage on Android. No scanned file content, inventory, file hashes or visited URLs are uploaded.

## Current install and use

Download the original-signed Android APK from official GitHub Releases. Android requires consent for the update installer; an update signed with the same original certificate preserves your data. Use Protect to enable readable-storage monitoring and Scan for quick/full/custom inspection. Network provides local aggregate stats and offline link checking. More contains app updates, privacy breach checks and reviewed intelligence. No password, full password hash or scan results leave Guard; an explicit breach check sends only a five-hex-character hash prefix to the provider. You can manually export or import hash-only review packets.

Build with Android SDK 36+, build-tools 36+, JDK 17+ and build.sh. Set ANDROID_JAR for a non-default SDK platform. Use your own keystore for independently built APKs. Never distribute private signing material.

## Historical release notes

References below describe earlier versions and their then-current limits; use the current scope above and latest release notes for current behavior.

## Android 0.1.2
Native dashboard and five-section navigation; opt-in **Settings → Update now** downloads only typed ESET sample hashes and Meta malware hash / historical mobile-app package advisories via HTTPS. Sources are refreshed atomically one at a time; failed or empty feeds leave the previous version untouched. Package-name advisory matches never become file signatures or automatic removals. ESET sources: https://github.com/eset/malware-ioc (BSD-2-Clause); Meta sources: https://github.com/meta/threat-research (MIT). Source records are research indicators and may be old; no real-time or behavior-based detection implied. No file, hash, package inventory, or credentials are uploaded. ESET fetch enumerates only `samples.sha256` entries at an immutable revision. Maximum 350 lists/100,000 unique hashes per ESET fetch. User imports and bundled research signatures remain local. Abuse.ch requires approved authenticated access and is not included.

App updates: `https://raw.githubusercontent.com/toxi-dev/ThreatIntercept-Guard/main/updates/android-v1.json` is the proposed release channel. The check validates a signed JSON payload using the independent pinned RSA3072 release key, enforcing platform/product identity, version code increase, exact official GitHub release URL, digest and size; APK additionally must match Guard package ID, version and original signer before invoking the Android package installer. This requires a published signed manifest and a newer release; no live update channel is claimed before publication. User consent and Android's install-from-source setting are required. No silent updates or automatic internet access at startup.

## Android 0.1.3 full device scan

- **Quick scan** checks readable installed base/split APKs plus app permission and package-advisory metadata; no shared storage grant needed. **Full scan** checks Quick scope and all readable mounted primary/removable shared volumes. **Custom scan** uses Android's Storage Access Framework.
- Full scope is optional: Android 11+ requires a user-enabled All files access setting (`MANAGE_EXTERNAL_STORAGE`); Android 8–10 uses the platform read permission. Guard does not ask for this access during startup and never writes shared files. Revoke using system app settings. No privileged/root/device-admin/accessibility/VPN/hook or bypass. Android/data, Android/obb, app-private directories and system partitions remain outside scope even after permission. Unmounted/denied/unsupported files are reported; `Android/media` is eligible shared storage.
- Streaming file walk does not follow symlinks, skips non-regular objects and protected Android directories, deduplicates canonical volume roots, bounds traversal to 200,000 objects, 64 levels and 256 GiB per shared scan, with 16 GiB single-file limit. Large/inaccessible/unsupported objects are counted as skipped. Cancel anytime between reads. No-match and inventory entries count towards totals without flooding UI. APK scan uses public Android package metadata; app-private contents are not read and permission grants and package names alone are not proof of malware.
- Independent file and app privacy counters, matches, review and excluded counts, bytes scanned; no claim that a finished scan certifies safety. The native UI redesign introduces compact Quick/Full/Custom scan modes, action hero, nav glyphs and useful scan progress. Actual Nord 4 consent/installer flow and visual appearance require on-device validation.
- Scanner fixtures verify harmless dummy shared file traversal, Android/media access, Android/data and Android/obb exclusion, symlink/loop refusal, duplicate roots, cancellation and strict bounded counters. No executable malware sample included.

## Android 0.1.4 live protection and quarantine

Live protection is opt-in. Choose a specific, writable/readable local shared directory via the Android file picker, with approved shared-storage access. Android 13+ notification permission is required so the persistent foreground and detection notifications remain visible. Start and stop explicitly in Guard; a persistent notification offers Stop. No reboot autostart, silent/background startup, device admin, root, accessibility or VPN interception. Android may kill or suspend the process, so this is not guaranteed uninterrupted monitoring. It does not watch private app files or system partitions. New visible package install/replacement broadcasts trigger read-only base/split APK inspection when Android delivers them. No automatic app uninstall.

Folder monitoring uses FileObserver change events for monitored directories, a bounded event queue, initial inspection and 120-second periodic reconciliation. Coverage caps: 512 watchers, 20,000 traversed objects, 4 GiB changed-file read budget per reconciliation and 512 MiB each file; inaccessible, oversized and limited objects are reported. Live monitoring pauses its processing while a manual inspection runs. It checks exact known hashes and header mismatch advisories, not runtime malware behavior. Known trusted source hash hits are strong evidence, not proof of infection. Imported hashes and heuristic advisories remain review-only. EICAR is harmless, alerted but never quarantined.

Review-only is default; optional user-enabled quarantine attempts a verified, recoverable atomic move from the explicitly selected folder to a same-volume Guard app-specific vault. It refuses unsafe paths, symlinks, changed files, excessive size or no same-volume move; no copy-then-delete fallback and no automatic permanent deletion. A private index is journaled before moving. Quarantine is not encrypted against a privileged/root system and may be removed by uninstalling Guard. Restore copy uses Android's Save As dialog and compares its SHA-256 without opening it; original quarantine is retained. Permanent erase requires a separate explicit confirmation and re-verifies the item digest. Review items and notifications stay on-device.

## Android 0.1.7 optional confirmed-file purge

The new auto-purge checkbox is OFF by default at every start. Selecting it separately and confirming the explicit destructive-action warning enables the policy for the selected user-owned shared folder, while the foreground monitor is running. It never directly deletes a shared source file: a verified, recoverable atomic quarantine move must first succeed. Only an exact SHA-256 hit from a trusted bundled/online research signature, not an imported hash, may then be erased from Guard's own vault after a separate current digest/ownership verification. EICAR, unknown files, heuristic review, app package advisories, failed/mismatched quarantine, inaccessible paths, protected folders and installed APKs never qualify. Suspicious files may be retained in quarantine awaiting the user's decision; a failed move leaves the original and alerts the user. If permanent deletion fails, the quarantine copy remains available. Each outcome is shown in a private local alert/history and ordinary Android notification. Manual verified erase and restore-copy remain available. No APK uninstall or direct deletion of system files.

Active policy is shown in the foreground notification and in the in-app status. During monitoring the policy controls are read-only and show the actual active state. A new start resets the automatic-purge checkbox to off. Automatic purge refuses to proceed if protection stopped, notification consent was revoked, or the pre-purge authorization record could not be durably saved. Disabling required notification channels stops monitoring instead of performing silent remediation.

## 0.1.7 interface refresh

New Security centre reports actual live-monitoring state and last local activity; Protect tab groups session metrics, configuration, alerts, reviewable quarantine and app privacy. All earlier scanner limits, notification consent and quarantine/purge safeguards remain unchanged.

## 0.1.7 device monitoring and network activity

No folder picker is required. With explicitly granted storage and notification permissions, Guard monitors readable shared internal/removable volumes and visible APKs, including initial package inventory. A resumable traversal and bounded watchers inspect accessible locations over time; skipped files, watcher limits and Android private/system exclusions are reported. Automatic quarantine is limited to eligible regular files in ordinary personal shared folders on the same volume; confirmed permanent purge remains off by default and requires explicit user choice. Network shows local aggregate RX/TX and active connection state; optional Usage Access enables Android-reported Wi-Fi/mobile and UID totals. This is not packet interception, firewall or VPN and does not upload data.

## Android 0.1.9 Web protection

Network → Web Protection checks a pasted hostname or HTTP(S) URL locally against a validated CERT Polska warning list; it never visits that destination or sends it to a service. Explicit Refresh fetches only the known HTTPS source. A match warns, not a match does not establish safety, and the harmless guard-test.invalid verifies the check path. Failed updates retain the previous list; lists older than seven days are clearly marked stale but last validated matches remain available. Native Android-wide DNS/VPN blocking is not implemented. Existing VPN and Private DNS remain untouched. Compatible Browser Guard extension downloads are offered, but Android Firefox compatibility of that extension has not been qualified.

### 0.1.9 update repair
The application reads its actual installed version code, requests fresh signed release metadata, and shows update availability or a verified current version in More. Network/signature failures are shown explicitly rather than as an up-to-date status.

## 0.1.10 link sharing and feed refresh
Share a single text URL to Check link with Guard: local analysis only, nothing opened or sent. Use Network → Web Protection to opt into Android JobScheduler daily refresh, only on unmetered connections and when battery is not low. Android schedules execution opportunistically; the non-persisted job stops at reboot or force-stop and restores its opted-in schedule when Guard next opens; enabling with an empty/stale list offers an immediate manual refresh. Manual refresh and local checks continue to work. Prior validated list retained on errors. No device-wide traffic interception.

## 0.1.11 foreground protection coverage

The protection dashboard distinguishes initial/pending inspection, exclusions, stale progress and active accessible-storage monitoring. Package install/update events are deduplicated and bounded rather than starting an unbounded inspection queue. Permission revocation is checked even when an on-demand scan temporarily pauses monitoring; no additional permissions are requested. Existing quarantine, consent and local-only inspection behavior is retained.

## 0.1.12 local link inspection
The link checker now displays the actual destination and local warning-list status, and flags user information, HTTP, internationalized hostnames, IP addresses and unusual ports for review. Malformed or ambiguous links do not receive a safety verdict. Links are neither opened nor uploaded. These signals do not prove malicious activity or safety.

## 0.1.13 interface refresh

Updated native mobile presentation. The same Android permission and accessible-storage scope limits apply; the redesign does not add privileged access.

## Privacy and reviewed intelligence

Open **Home → Privacy check** (also in More). The password check uses the official [Have I Been Pwned Pwned Passwords range API](https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange). Each explicitly requested lookup computes SHA-1 locally, clears the entered value before contacting the service, and transmits only a five-hex-character range to the fixed official HTTPS host. It requests padded responses and compares the remainder on the device; malformed, duplicate, incomplete, unpadded or oversized responses are rejected. Zero-count padding is not a match. The input is masked, excluded from autofill and saved instance state, cleared when leaving, and the screen disables screenshots. No password, full hash, suffix or local verdict is intentionally written to disk, sent to the team or logged. A user-chosen keyboard and the network may have independent privacy limitations. The provider can see the source IP and short prefix. No result or an unmatched password is not a guarantee of security. Email/account search opens the official HIBP website with no prefilled address; Guard does not collect identifiers or use paid authenticated APIs.

After a completed file or APK scan, eligible exact-hash findings offer **Review exact fingerprint**. Recording a malicious opinion creates a local user-reported exact hash (not a trusted signature); future previously unmatched files with that exact hash can be flagged for review only. Signed/research matches and independent heuristics remain effective, even when a user records a false-positive or revoked opinion. Learned-only alerts cannot trigger automatic quarantine or deletion. EICAR is excluded. Foreground protection refreshes local reviews along with its periodic definition refresh; inspection remains bounded by Android permissions, watchers, time and coverage limits. This is not AI/behavioral malware detection or private-app access.

Manage reviews under **Reviewed intelligence**. Records are local app-private exact hash, verdict, date, canonical UUID, revision, fixed evidence and confidence. Changes/revocations preserve the ID and increment the revision; identical decisions deduplicate. Export explicitly selected 1–25 records as schema-v1 JSON through Android's create-document picker. No raw file paths, names, samples, accounts, passwords or automatic submission; the chosen document provider may synchronize your destination. The exported file remains under your control. Exported opinions are not independently verified malware verdicts and cannot grant trusted purge authority.

### Import reviewed context from a file

Open **Reviewed intelligence → Import reviewed packet** (or More), select a compatible reviewed-intelligence JSON file, and approve the validated preview. Review import and export run locally and do not contact a server. Guard does not fetch review claims or upload files or evidence. Your chosen Android document provider may synchronize its own files.

Imported claims are stored separately from your local records, limited to 2,000 claim IDs and 25 entries / 24 KiB per packet. Duplicate IDs in a packet, conflicting same-revision data, changed fingerprints for reused IDs, unknown/personal fields, invalid evidence/confidence combinations and EICAR are refused. Stale revisions are ignored and revocations retained; imports never overwrite your local record or turn a claim into a trusted detection. Any local decision for a fingerprint wins over imported-only context. Imported malicious claims can produce a distinct **IMPORTED REVIEW** advisory only for previously unmatched exact fingerprints, never automatic quarantine or deletion. False-positive or revoked opinions cannot bypass independent scanner findings, and no unsigned file is treated as authenticated evidence.

## 0.1.20 update centre

App update checks/downloads have their own progress and cancel controls, remain in More, and do not pause background protection or create an inspection history record. APK verification and Android installer consent are unchanged.

After an interrupted installer-permission flow or app recreation, check again to reuse an exact verified private APK rather than download again. The APK digest, size, version and original signer are rechecked before Android installation handoff. No installation occurs without Android confirmation.

Background inspection caches only unchanged file identities with a complete byte count. Changed files are reconsidered, installed APK cache is bounded, and stale or future timestamps never imply verified coverage.

The security centre gives direct access to local intelligence lookup and source refresh. Reported hash matches require review; Android has no independent engine verdict, so automatic permanent deletion is disabled. User-enabled recoverable quarantine remains available.

The flat security centre presents file access and notification readiness separately. File and alert settings return to an explicit confirmation for the requested scan or monitoring action when access is granted. Denial never starts a scan/service or loops a permission prompt. Quick app scan needs no storage grant. Device administrator status does not bypass Android scoped storage.
