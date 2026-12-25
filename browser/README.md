# ThreatIntercept Guard — Browser Guard 0.1.0

A local-first defensive browser add-on, using the browser's declarative network rules and CERT Polska's public Dangerous websites Warning List, rather than a cloud service that receives every URL you visit. Independently developed, not affiliated with or endorsed by CERT Polska or NASK. This is a separate add-on; it does not scan your computer for malware.

## Chrome / Chromium 120+ (Windows, Linux, macOS)
1. Unzip the **Chrome unpacked ZIP** into a permanent folder.
2. Open `chrome://extensions` in Chromium (Edge: `edge://extensions`).
3. Turn on Developer mode, select **Load unpacked**, and choose the extracted directory containing `manifest.json`.
4. Pin the extension. Open its popup and click Enable protection, confirm opt-in, then wait for the domain count and last successful update. If the count is zero or an error is present, protection is **not ready**.

This is not yet a signed Chrome Web Store release. Do not disable browser security controls. In enterprise-managed browsers, unpacked loading may be disabled.

## Firefox desktop 133+
Download the Mozilla-signed XPI from [Browser Guard 0.1.0](https://github.com/toxi-dev/ThreatIntercept-Guard/releases/tag/browser-v0.1.0).
Open `about:addons`, select the gear menu, choose Install Add-on From File and select the signed XPI. Confirm Firefox's installation prompt. Open the extension popup, enable protection and wait for validated domain rules.
The XPI is signed for unlisted/self-distribution by Mozilla. Android Firefox and packaged Cyphra runtime compatibility have not yet been verified. No signature bypass or browser security weakening is required.
The Chrome unpacked package and MIT source are at the same release page.

## What it does
- Downloads the same public HTTPS active-domain file for every opted-in installation, every 5 minutes. The exact API URL is `https://hole.cert.pl/domains/v2/domains.txt`. No visited URL is included in updates.
- Validates, normalizes, deduplicates and bounds the feed, then atomically replaces browser dynamic rules. Old removed domains are no longer blocked after a valid update; malformed/oversize responses or severe unexpected shrinking preserve existing known-good rules and display an error. If the latest successful update is over 24 hours old, the UI labels protection stale.
- Browser declarative rules redirect main-frame navigation to a local warning page, and block other requests to listed hosts/subdomains. The background script does not read every browser request. No embedded scripts or remote executable code.
- Temporary exceptions for manually specified, currently listed hostnames/subdomains apply only to top-level navigation, not their third-party requests. These last approximately 15 minutes (one-minute alarm granularity and browser scheduling delays can affect expiry), clear on browser restart, and can be revoked manually.
- Manually check a URL or current tab. Local heuristics flag plain HTTP, IP literals, punycode, embedded credentials and unusually nested hosts as cautions only. A nonmatch is not proof of safety.
- Displays actual domain count, last successful update, stale/error status, temporary exceptions and local manual-check/warning-view counts (not all network blocks).

## Limitations
CERT Polska's Warning List covers abuse primarily targeting Polish users; no claim of worldwide comprehensive malware detection. It may contain errors and it changes over time. Domain-based matching can block all subdomains of a listed domain; it cannot judge individual file contents or full URLs at a shared host. Do not treat the list as evidence of criminal activity. False positives are possible. Security software can miss malicious content. No downloads, app files, passwords, DOM contents or browser history are scanned. No native desktop antivirus integration yet. Browser service workers/alarms may delay refresh or exception expiry. If needed, use the immediate Update list or Revoke buttons. Keep existing browser Safe Browsing/other protections enabled.

## Build & test
Python 3 only for packaging: `python3 build.py`. Node.js 20+ for unit tests: `node --test tests/*.test.js`. Builds are deterministic ZIP/XPI from `src/`. See `PRIVACY.md`, `NOTICE.md` and `LICENSE`.

The bundled Public Suffix List snapshot rejects known registry/shared-platform suffixes (including private multi-tenant suffixes) as network blocking targets. The UI shows excluded invalid/shared-suffix entries and deduplication counts. The snapshot is a safety boundary, not a guarantee of absolute domain correctness; update it in future versions using the official source described in NOTICE.md and `node generate-psl.js`. It adds no runtime network requests.
