# ThreatIntercept Guard 0.3.17

0.3.1 redesign: native security centre with live protection status, quick/full/custom scan shortcuts, separated last-scan metrics and grouped security modules. No engine, monitoring, quarantine or permission defaults changed.

A fully open-source, local-first endpoint scanner for Windows and Linux. Guard reads every accessible byte of selected regular files, computes SHA-256, applies bounded static file analysis, and integrates with installed malware engines. It is an on-demand scanner with opt-in continuous monitoring of accessible local files, not a kernel-level real-time antivirus. No tool can reliably determine the purpose or maliciousness of every program solely by analyzing bytes.

## Run

- **Windows x64 installer (recommended):** download and run the verified `ThreatIntercept-Guard-0.3.17-Windows-x64-Setup.exe`. The current-user installation adds Guard to the Start menu and Windows installed apps. Uninstall preserves your Guard settings and quarantine. No Windows Authenticode signature is claimed. Verify the publisher-signed manifest and SHA-256; keep Defender enabled.
- **Windows x64 standalone (optional):** extract the entire release archive and double-click `ThreatInterceptGuard.exe`; the `CLI` subfolder contains the terminal app. The standalone runtime is bundled; no Python or administrator privileges needed for basic scans. Unsigned Windows packages may display an unknown-publisher warning. Verify the signed official release manifest and package SHA-256 before use. Do not disable your existing antivirus.
- **Linux x64 standalone:** extract the entire release archive and run `./ThreatInterceptGuard`. The native package is built on Ubuntu 24.04/glibc 2.39. A working X11/XWayland environment is required. Older glibc distributions and ARM should use the portable source package instead. Native CLI: `CLI/ThreatInterceptGuardCLI`.
- **Linux portable source:** extract and run `./launch-guard.sh`; requires Python >=3.10 and Tk (`python3-tk` on Debian/Ubuntu). `./install-linux.sh` adds a per-user app-menu entry without root privileges. Windows source users can run `Launch Guard.cmd` with Python and Tk installed.
- **Any supported Python platform:** `python -m guard --version` or `python -m guard gui`.

## Scan and review

Quick scan inspects common personal folders; full scan covers accessible local volumes; custom lets you choose a file/folder. All readable regular-file bytes are streamed through SHA-256 in 1 MiB blocks. The first 256 KiB are sampled for contextual static analysis. Paths that cannot be accessed, links/reparse points, virtual/system special files, and files that change while reading are marked skipped, errors, or incomplete. No malicious software is executed. No automatic deletion.

`DETECTED` means a confirmed local malware-engine signal or exact harmless standard EICAR test hash. `REVIEW` means a static pattern, privacy issue, third-party exact hash match, or uncertain engine result; these are not confirmed malware. `NO_MATCH` is not a safety guarantee. `HASH_ONLY` explicitly means no broad malware engine is available. Engine file/scan limits may produce incomplete results. Keep your OS's real-time protection enabled.

Quarantine only acts after explicit selection and confirmation on confirmed detections in ordinary personal directories, with stable identity/digest, same filesystem, non-elevated session and link safety checks. It is reversible; restore never overwrites an existing file. Imported feed matches cannot authorize confirmed malware quarantine or permanent deletion; only opt-in reversible review isolation in eligible monitored folders is permitted. Reports/history are local; scan history stores summary counts, not private file paths or hashes. The CLI can explicitly export all individual rows into a new local JSONL file.

## Continuous device protection

Open **Live protection** and select **Turn on protection**. The default **Whole device** scope discovers accessible local fixed/removable volumes automatically, including common Linux disk filesystems and Windows local drives; no mandatory folder picker. It repeatedly walks those volumes in bounded slices with a bounded in-memory identity cache and interleaved checks of Downloads, Desktop and Documents. It validates file identity before and after inspection. Larger devices take longer; there is no guarantee of immediate detection between visits. Network, virtual, unknown, inaccessible, linked/reparse, Guard-private, special-file and offline/cloud-placeholder paths are excluded; mounted local volumes are rediscovered each cycle. Status reports completed sweeps, entries visited, inspections, alerts, skips and errors. It never asserts "fully protected." Local clamd is recommended over slower per-file command-line ClamAV. Keep native OS real-time protection enabled. **Custom personal folders** retains the optional one-to-eight-folder watcher with two stable metadata observations and a 30,000-entry cap. When explicitly enabled, Guard starts one separate, per-user monitoring process. Close the window: the worker keeps cycling and retains alerts locally. Reopen Guard from the app menu or its executable to see the same worker's real state, change settings after stopping it, or select **Stop monitoring**. The worker exits after a safe cancellation point. It does not silently register an OS service, autostart, or request elevation; after logout/reboot, reopen Guard to check whether protection is running and enable it again if needed. An unexpected exit or stale heartbeat is reported as off/unknown, never protected. Keep native OS protection enabled. There is no kernel interception or memory scanning.

Choose one confirmed-threat action per session. In whole-device scope automatic actions still only apply to eligible personal Downloads/Desktop/Documents files; other findings notify only. Nothing moves automatically by default:

- **Notify** (default): read-only, file untouched.
- **Quarantine**: explicitly enable safe, reversible isolation of confirmed real-engine detections.
- **Permanently delete**: a second typed confirmation (`DELETE CONFIRMED`) is required. Guard first moves the confirmed payload into private quarantine and verifies the digest/identity, then deletes that quarantined copy, retaining audit metadata. This is irreversible and an engine false positive could destroy a legitimate file; it does not promise secure erasure on modern storage. The harmless EICAR test is notification-only for all automatic policies.

Optional **Temporarily isolate eligible unconfirmed indicators**: local indicator matches or malware-oriented heuristic signals may be held in reversible quarantine, awaiting your review. Guard notifies you and provides the same local quarantine/restore workflow; it does NOT auto-delete uncertain findings. Privacy-only findings, sensitive/hidden/system paths, linked files, shared-writable paths, non-owned files, different filesystems and elevated sessions are refused for automatic mutation. Windows checks owner SID and rejects broad write/delete DACL grants to unrelated identities; unknown ACL layouts fail closed. Existing quarantines made in earlier versions without recorded confirmation cannot be permanently purged.

Native notifications are requested using a fixed-text Windows native notification balloon or Linux `notify-send` if available, subject to OS settings and focus assist. Guard always retains in-app alerts; locally saved alert records include file path, time, short evidence and action (no contents and no transmission). To restore or permanently delete a selected quarantine item, stop monitoring first. A restore may reintroduce a threat, so use care. Guard never alters or disables OS protection.

## Built-in engine setup (0.3.6)

In **Live protection** or **Updates**, click **Set up / refresh Guard engine**. Guard retrieves the pinned official Cisco Talos ClamAV 1.5.5 portable distribution (Windows x64 ~216 MiB or Linux x64 ~103 MiB), verifies the full archive and each selected runtime file, installs privately without administrator access, and uses official FreshClam to initialize virus definitions. Initial signatures require an additional download and disk space (allow 1.5 GB). Defender and OS settings stay unchanged. Retry the same button to refresh or resume definitions: verified binaries are retained even if the vendor's download is temporarily prevented. Linux needs a compatible x64 glibc system; installed distro ClamAV remains supported, and ARM needs a supported external engine.

A version string alone is not protection: Guard only reports its signature engine ready after the official database loads and a harmless scan passes. High entropy alone and command patterns in plain-text documents or CI configuration remain informational advisories, not malware alerts. Executable script patterns, independent indicators and engine detections still count appropriately; broad-engine detections are never exempted by filename. Incomplete setup remains clearly limited monitoring; local hash/static checks are not broad malware detection. The portable engine currently uses the vendor command-line engine per file, which can be slower than an existing local ClamAV daemon; keep the OS's real-time protection active. CLI: `python -m guard engine-setup --yes`.

## Antivirus engines and threat intelligence

- Install [official ClamAV](https://docs.clamav.net/manual/Installing.html) and its definitions. Guard prefers a known local UNIX clamd socket on Linux (fast); it falls back to trusted installed clamscan (slower). No malware samples or scanned file data are uploaded. `freshclam` is invoked only by explicit update action; native ClamAV verifies official definitions. Refer to [official database documentation](https://docs.clamav.net/manual/Usage/SignatureManagement.html).
- Windows: Guard remains an independent supplementary scanner and monitor; keep Microsoft Defender real-time protection enabled. Guard never registers itself as a Windows Security Center antivirus replacement, changes Defender policy, stops its services, or requests exclusions. A read-only Microsoft Defender status query refreshes every two minutes while Guard is open (or immediately with Refresh Defender status), reports active/passive/EDR mode, real-time, service and definitions separately, and never treats unavailable information as disabled or proof of active protection. Guard does not automatically invoke Defender batch scans; explicit batch scan/update requests in the app require finishing or stopping other Guard work first to avoid overlapping inspections. An explicit elevated batch scan uses Microsoft's documented `MpCmdRun -Scan -ScanType 3 -File <path> -DisableRemediation`. Exit status is not a per-file clean verdict. Existing Defender cloud/sample submission and real-time policies remain active and are not changed. Update Defender definitions using the official installed `MpCmdRun -SignatureUpdate` after confirming; no privilege escalation is automatic. [Microsoft official documentation](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus).
- A local SQLite indicator store supports multiple SHA-256 sources. Import a UTF-8 text file containing one 64-character hexadecimal SHA-256 per line, optionally followed by a tab and a short label. `#` comments are allowed. Imports record provenance, time, source file digest and row count; replacing a source is atomic. Local and community feed hits are **review-only**, never automatic deletion/quarantine.
- **MalwareBazaar** optional refresh downloads metadata for the newest 100 public submissions via the official abuse.ch API. Requires the user's own Auth-Key and acceptance of its [API terms](https://bazaar.abuse.ch/api/). Auth-Key is only held in memory during the request; it is not saved. Never queries any of your device's file hashes, names, contents or other private data, never downloads malware samples, never uploads. This is a recent metadata snapshot, not the entire database. Independently authenticated, curated threat hash lists may also be imported manually. Adding more sources never means all malware can be identified.

## Application updates

Updates contacts the official `toxi-dev/ThreatIntercept-Guard` GitHub release channel on explicit Check for updates or if you enable periodic signed checks. Guard pins the publisher's RSA-3072 public key (DER SHA-256 `9a774eb3401966e5ceab3dbd112dae2b893539da175466e01b968d69e6a889cf`). It verifies SHA-256/PKCS#1 v1.5 signatures of exact UTF-8 manifest payload bytes, strict schema, expected platform, monotonic version/code, exact official GitHub asset URL and signed size/digest. Downloads are streamed to a unique temporary file, verified again on disk, then published without overwriting existing files. On Windows x64, choose Download & install: Guard asks for consent, stops live monitoring safely when necessary, downloads the exact signed Setup EXE into managed private storage, verifies it again while protected against write/delete races, starts the visible installer and closes. The installer upgrades the current-user application and reopens Guard. Enable live monitoring again after restart; existing Microsoft Defender and user profile remain unchanged. No elevation or silent consent bypass. For Linux or a portable archive, extract the verified new package and start it. The manifest channel must actually be published by the maintainer; missing/unavailable/invalid responses are shown as errors, not as “up to date.”

Linux x64 official binary release assumes glibc 2.39 or newer until older systems are qualified. Portable/ARM users should select the corresponding source package manually.

## CLI examples

```
python -m guard scan --quick --all
python -m guard scan /path/to/selected/folder --privacy --report report.jsonl
python -m guard engine
python -m guard update-signatures --yes
python -m guard defender-status
python -m guard update-defender --yes
python -m guard intel-import verified-hashes.txt --name 'Authorized local feed' --confirm
python -m guard intel-list
python -m guard intel-refresh-bazaar --yes
python -m guard intel-remove 'Authorized local feed' --confirm
python -m guard check-app-update --yes
python -m guard check-app-update --yes --download-dir /path/to/personal/downloads
python -m guard quarantine-list
python -m guard monitor --confirm # foreground whole-device monitoring; Ctrl+C to stop
python -m guard monitor-background --confirm # keep working after closing the terminal
python -m guard monitor-status # verified local worker snapshot
python -m guard monitor-stop --confirm # request safe stop; wait until status is off
python -m guard monitor "$HOME/Downloads" --confirm
python -m guard monitor "$HOME/Downloads" --confirmed-action quarantine --isolate-review --confirm
python -m guard monitor-alerts
python -m guard purge <confirmed-quarantine-id> --confirm
```

Exit code 0 = completed without warnings or detections when actual engine coverage is available; 1 = at least one confirmed detection; 2 = review, incomplete, hash-only, or operation error. `--full` may be slow. `--engine none` is explicitly hash-only/static analysis (not a malware-engine verdict).

## Build and verification

Python standard library only for the application; Tk for desktop interface. Frozen packages use PyInstaller 6.22.3. To build a local portable binary, create an isolated Python venv, install pinned PyInstaller from official PyPI, then:

```
pyinstaller --onedir --windowed --noupx --name ThreatInterceptGuard --add-data 'guard/assets:guard/assets' Guard.pyw
pyinstaller --onedir --console --noupx --name ThreatInterceptGuardCLI GuardCLI.py
python -m unittest discover -s tests -v
```

On Windows use `--icon guard/assets/guard.ico --version-file version-info.txt` for GUI metadata. Do not package private signing keys, build logs, or personal scan history. Production signing is done separately; the verification key is public. Tests generate disposable test signing keys with OpenSSL, never include the production private key.

Version 0.3.0 source regression: 43 passed, one platform/sandbox-dependent UNIX socket test skipped. Monitoring synthetic tests verify active background polling and alert delivery via a test notification route, confirmed quarantine and irreversible purge of isolated synthetic payloads, unconfirmed hold/restore, EICAR notification-only, unsafe/shared/link and changed-file refusals, cancellation and traversal caps. No actual malware is used; native notification display is OS-dependent and not exercised on the user’s desktop. Test fixtures are harmless synthetic data, including an independently verified real ClamAV metadata-signature test in 0.1.0 and the standard harmless EICAR test. Real official ClamAV 1.5.5 freshclam database update was verified in isolated cloud (daily, main, bytecode). No sample malware was used. Source tests verify real RSA signatures with disposable keys, reject tampering/rollback/wrong platform/unknown origins, reject corrupt and wrong-size downloads, verify successful and collision-free download, and ensure feed metadata requests contain no local hashes. Actual MalwareBazaar online authentication requires user's key and has not been live-tested. Production signed manifests depend on actual public release publication. The 0.1.0 frozen Windows GUI and CLI passed native smoke tests; 0.3.1 package-specific tests are listed in each package's build manifest. Native Linux graphics could not be visually verified in the headless build cloud; no false claim of graphical verification.

## License

Source: MIT. See `LICENSE`. Bundled distribution runtimes retain their upstream license notices. ClamAV and Defender are separately installed external engines; their licensing and policies remain their own. No bundled malware database, private signing key, or real malware samples.

## 0.3.2 Web protection

Browser Guard uses opt-in local blocking in compatible Firefox and Chromium browsers. Get the signed Firefox XPI or unpacked Chrome package from https://github.com/toxi-dev/ThreatIntercept-Guard/releases/tag/browser-v0.1.0.

The optional local DNS proxy is OFF by default. Refresh the CERT Polska Warning List, enter the IP and exact certificate hostname of an existing trusted DNS-over-TLS resolver, then start. Listening only on 127.0.0.1:5354 (UDP/TCP). Explicitly configure a compatible DNS client to use that address; it never alters system DNS, firewall or VPN. Allowed DNS messages go through certificate-verified TLS on port 853 only, with no plaintext fallback. The proxy responds REFUSED to listed domain/subdomain lookups, SERVFAIL if upstream TLS/response verification fails, and displays aggregate blocked/forwarded/errors counts. A harmless test domain guard-test.invalid is blocked without upstream traffic. Seven-day-old lists are marked stale; last validated list remains active for running proxy until refreshed; no-match does not establish safety. Apps using other DNS resolvers (including their own DoH) or IP addresses bypass the proxy. This is DNS-domain filtering, not content analysis, HTTPS inspection, network firewall, or full device web coverage. No destinations or URLs logged; the resolver necessarily receives allowed DNS requests. The optional local DNS proxy is a foreground Web protection session, not the file-monitor worker. While it is running, Guard refuses window closure. Reconfigure every dependent DNS client, then explicitly Stop proxy; Guard never changes DNS settings for you. Browser extensions continue independently.

The bundled Public Suffix List is MPL-2.0 data from https://publicsuffix.org/list/public_suffix_list.dat, license in guard/assets/PSL-MPL-2.0.txt. CERT Polska list: https://hole.cert.pl/domains/ (limited phishing/abuse scope; not comprehensive). Lists validated and saved atomically; failed updates retain previous data.

## 0.3.3 scheduled web feed updates
Optional while-open auto-refresh, every 24h after success and retry after an hour on failure, with last-known-good retention. It does not change any network configuration or upload browsing data.

## 0.3.4 protection coverage

The overview distinguishes pending files, limited engine/inspection coverage, and an old coverage reading from a completed observation cycle. Newly imported local intelligence re-evaluates unchanged observed files without changing the selected remediation policy. The Threats & quarantine card opens monitoring alerts.

## 0.3.5 local link checker
Use the Link checker page to inspect destinations and note suspicious URL characteristics without visiting or uploading a URL. An indicator or heuristic is not proof; a no-match verdict is not a safety guarantee.

## 0.3.7 interface refresh

Updated native desktop navigation, typography and visual hierarchy. The existing managed engine, scoped monitoring, quarantine and signed updater remain available. Visual changes alone do not add detection coverage.

Manual Windows setup/uninstall refuse to proceed while Guard holds its live-monitor application mutex. Reopen Guard, stop protection and wait until the worker has exited, then close all Guard windows and retry. The in-app installer requests a safe monitor stop and waits for the lifetime lock before download/handoff. The Linux per-user installer similarly refuses active monitoring; versioned files and local profile/alert/quarantine data remain intact. Always stop background protection before replacing/removing portable files yourself.

## Breach check

Breach check uses the official [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange) only when you click Check exposure. Guard hashes the password locally as UTF-8 (SHA-1 solely for API interoperability) and sends the first five hexadecimal characters over direct certificate-verified HTTPS, with Add-Padding: true. A match against the remaining suffix is performed locally; padded zero-count entries are not exposures. The field is masked and immediately cleared, and no password, digest or result is saved to Guard history. The provider can still see the prefix, IP address and timing. Unavailable, invalid, timed-out or rate-limited queries establish no result. A no-match result does not guarantee safety or prove an account has never been compromised.

Account/email lookup is provided as an explicit handoff to the free official [Have I Been Pwned site](https://haveibeenpwned.com/) without pre-filling or sending any email or account identifier. Direct authenticated account lookups require an appropriate API subscription; Guard has no shared key. No account is created, paid for or searched on the user's behalf. Use this check only for an account you own or are authorized to check; no exposure result indicates that a particular account was accessed.

## Background process observations

Whole-device protection has a separate opt-in for lightweight process observation, also available via `monitor-background --confirm --observe-processes`. It snapshots up to 512 accessible processes at intervals of at least 30 seconds, checks at most one new or changed local executable up to 4 MiB per pass, and can query a ready local resident engine on a still smaller bounded file. Unknown and excluded processes are not claimed safe. No private command lines/memory, remote upload, process termination or automatic isolation. The file monitor and Defender remain independent. Metrics are real aggregate counts, not a coverage guarantee.

## Automatic app update checks

In Updates, the optional automatic app update check is off until enabled. While the GUI is open or detached background protection is running, Guard can fetch and verify the same official publisher-signed release manifest every six hours, including shortly after opening if a check is due. A local cross-process lock prevents duplicate requests; temporary failures retry with bounded backoff. Guard submits one native notification per newly verified available version where supported; the OS controls actual notification delivery. The visible status records the last check and distinguishes a failed or unavailable check from a verified result. Turning the option off stops future checks and suppresses results from an in-flight check.

Nothing is downloaded or installed automatically. Only an in-memory result from a verified signed manifest may enter the existing user-consented update flow; a version-only notice saved in Guard's private local settings cannot authorize installation. The existing manual signed check remains available. No telemetry, passwords, paths, local device files or hashes are sent by the automatic check. No OS startup behavior, service, task or system security setting is changed.

Guard also displays a local age indicator for the managed ClamAV daily definition file. File age is not proof of vendor signature freshness. Refresh definitions manually using **Set up / refresh Guard engine** with live protection stopped; automatic definition replacement is intentionally not attempted during active inspection.

### Optional sign-in protection (installed desktop application)
Guard does not register to start when you sign in unless you opt in. The
registration is separate from the current running background session; stop it
in Live protection to end the current session, and disable sign-in protection
to prevent a new session at your next login. It always starts an accessible
local-volume **notification-only** file monitor, with no automatic quarantine,
permanent deletion, or process observation. It runs under your normal account;
administrator/root registration and portable copies are refused. Registration
does not guarantee execution (desktop or Windows startup settings can disable
it). Reopen Guard and check current Live protection coverage.

Windows uses one per-user Run entry for the exact default-installed GUI
executable; upgrades retain that path. Uninstall removes only the original
matching entry and will not delete manually edited entries. Linux uses an
XDG autostart entry for the installed version, updated by the normal Linux
installer when you upgrade. Before manually removing a Linux installation,
run its CLI command below to remove its registration. An intentionally edited
entry remains untouched; manage that entry through the OS startup settings.

CLI from an installed application: 'login-status', 'login-enable --confirm',
'login-disable --confirm'. The Linux launcher and Windows GUI recognize a
fixed login invocation; running it without the matching active registration
does not start protection.

Review database: export or copy selected hash-only records after explicit consent. Share a local JSON packet directly with a trusted reviewer if you choose. Imported context remains review-only; no unreviewed claim or imported record grants quarantine/deletion authority. Guard does not upload review packets automatically.

## 0.3.17 first-launch rendering and responsiveness

The desktop now constructs the initial Security centre before exposing the window, uses opaque native Tk surfaces on Linux and Windows, and never shrinks the unmeasured viewport to a 1px placeholder. Local engine, warning-list and background-state reads start after the first page is constructed; coverage remains unverified until real observations arrive. This does not start, stop, or weaken detached protection. Linux packaging now tests painted content of the exact standalone executable and the installed portable desktop entry under a dedicated X server, not merely whether a process is running.

## 0.3.16 update centre

Signed update check completion keeps the current page and scroll position. Download progress survives page navigation, and controls reflect current operation availability. The overview includes skipped or hash-only scan outcomes in its review/incomplete count.

Verified packages are reused only when they still exactly match a newly checked signed release; Windows rechecks staging ownership and permissions before launch. A mismatched portable file is never overwritten.

The security centre separately reports completed accessible monitoring, pending inspection, limited coverage and stale status. Polling is not instant blocking, and inaccessible files are not assumed safe.

Threats → Intelligence provides local exact SHA-256 lookup, provenance, source snapshot digests, local review context and source management. No hash leaves the device. Source entries may overlap; this is not a ClamAV signature search.

Guard distinguishes a normal administrator-account session from an elevated process using verified Windows token information. Normal sessions are recommended for per-user setup, updates and quarantine. Elevated or unverified access never bypasses safety gates; use Windows Security for ordinary Defender tasks.
