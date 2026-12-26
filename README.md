# ThreatIntercept Guard

An independent ToxiTech Network project for local-first malware inspection and device privacy. Original code is free and open source (MIT).

## Downloads

| Platform | Latest verified release | Scope |
| --- | --- | --- |
| Windows x64 | [0.3.10](https://github.com/toxi-dev/ThreatIntercept-Guard/releases/tag/v0.3.10) | Recommended Setup EXE and in-app verified malware engine setup; whole accessible-device background monitoring, Defender coexistence, process observation, device health, private breach checks and reviewed intelligence. Hosted Windows native qualification passed; not Authenticode-signed. |
| Linux x64 | [0.3.10](https://github.com/toxi-dev/ThreatIntercept-Guard/releases/tag/v0.3.10) | In-app verified malware engine setup; whole accessible-device background monitoring, process observation, device health, private breach checks, reviewed intelligence and optional DNS filtering. Portable source is available for systems not compatible with the native binary. |
| Android | [0.1.15](https://github.com/toxi-dev/ThreatIntercept-Guard/releases/tag/android-v0.1.15) | Quick/full/custom inspection of readable APKs and shared files, optional all-readable-storage monitoring, local network statistics, URL checker, private breach checks, reviewed intelligence and recoverable quarantine. Android-private and system files remain inaccessible; the URL checker is not a device-wide firewall. |
| Browser Guard | [Browser Guard 0.1.0](https://github.com/toxi-dev/ThreatIntercept-Guard/releases/tag/browser-v0.1.0) | Local browser blocking with opt-in public malicious-domain warning lists. Both native desktop Firefox and Chromium live blocking qualified; Mozilla-signed XPI and unpacked Chromium package available. |

Keep your OS's real-time protection enabled. A clean or no-match scan is not a guarantee of safety; Guard is not a kernel-level real-time antivirus. Monitoring is opt-in and limited to the documented accessible scope.

## Source and build

- [Desktop source (0.3.10)](desktop/README.md), for Windows and Linux; the Windows 0.3.10 binary passed native hosted CI qualification.
- [Android source (0.1.15)](android/README.md), native Android controls, with explicit user consent for storage access and monitoring.
- [Browser source](browser/README.md), local opt-in protection.

Windows users can download the [recommended Setup EXE](https://github.com/toxi-dev/ThreatIntercept-Guard/releases/download/v0.3.10/ThreatIntercept-Guard-0.3.10-Windows-x64-Setup.exe); the portable ZIP remains optional.

The exact source trees and packages are linked on [GitHub Releases](https://github.com/toxi-dev/ThreatIntercept-Guard/releases). See [Security](SECURITY.md) for reporting and handling concerns.

## Updates and privacy

Official desktop and Android update channels use the independent pinned RSA-3072 manifest signature; Android releases retain their original Android signer. Windows Guard can install a verified Setup EXE directly after your explicit approval and reopen the new version. Linux portable downloads remain manually launched. No silent consent bypass. Definitions and third-party data attribution are documented per component. No private signing keys, malware samples, or personal scan history are distributed. Guard does not automatically upload files, file hashes or scan history. Optional password checks send only a five-hex-character hash prefix to the provider. Reviewed hash-only packets stay local unless you explicitly export them. Importing a packet adds review-only context and never grants automatic quarantine or deletion authority.

See [signed update manifests](updates/README.md). Only signed manifests corresponding to exact published GitHub assets belong there.

## License

Original code: [MIT](LICENSE). Third-party components and threat-intelligence data retain the licenses and attribution detailed in the component notices.
