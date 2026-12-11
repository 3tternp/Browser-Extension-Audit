# Browser Extension Audit

Read-only PowerShell audit that lists every browser extension on a computer and flags the **unwanted, unusual or known-malicious** ones. It covers **Google Chrome, Microsoft Edge, Brave, Chromium and Firefox** on **Windows, Linux and macOS**.

It also checks for the **WalletLink** banking-fraud extension (Cleafy, December 2026; D3Lab, June 2026), which Windows malware installs silently by abusing Chrome enterprise policies, and which changes bank-transfer recipients while showing the victim the original details.

Companion to Vairav Technology Security advisory **VTS-SA-2026-1211-WALLETLINK**.

> The script changes nothing, sends no network traffic and needs no internet access. It is a check, not a cleaner. A clean result does not prove a computer is clean.

## What it checks

**Host mode** (default; run as Administrator on Windows or with `sudo` on Linux/macOS to see every user)

| Check | What is flagged |
|---|---|
| Every extension in every profile (Chrome, Chrome Beta/Canary, Edge, Brave, Chromium, Firefox) | Known WalletLink extension ID `gghagmhimhgfeajfdmjkgmmehbokmglg`; names in the WalletLink pattern `Cloud <random string>` |
| How the extension was installed | Unpacked (developer mode), `--load-extension`, installed by other software, CRX file or local web server, folder present but not registered, Firefox add-ons that are sideloaded, temporary or not signed by Mozilla |
| Update source | Missing or non-store update URL (anything other than Chrome Web Store, Edge Add-ons, addons.mozilla.org) |
| Permissions | `debugger`, `nativeMessaging`, `proxy`, `cookies`, `webRequest`, `management`, `clipboardRead`, access to all websites |
| Install date | Installed in the last 30 days (`-RecentDays`) |
| Browser policies (Windows registry HKLM and every loaded user hive; Linux `/etc/.../policies`; macOS Managed Preferences) | `ExtensionInstallSources` allowing `localhost`, `file:` or any site (WalletLink uses `http://localhost:8080/*`); force-installs from non-store URLs; user-level (HKCU) allowlists and force-installs; `ExtensionSettings`; Firefox `ExtensionSettings` and `Extensions.Install` |
| Native messaging hosts (let an extension run a program on the computer) | WalletLink host `com.vn105rkj64.tr7qprrt7g`, random-looking names, hosts that run PowerShell, cmd or scripts, programs in Temp or Downloads |
| External-extension registrations (registry and JSON) | Local CRX files and non-store URLs |
| WalletLink host artefacts | `d3d11.dll` or `client_124578.exe` in the user Temp folder, scripts disguised as documents (`*.pdf.js`, `*.pfd.js`), hashes from the reports |
| Hosts file and DNS cache (Windows) | WalletLink domains |

Each extension gets a score and a level: **CRITICAL** (known malicious), **HIGH**, **MEDIUM**, **LOW** or **INFO**. A store extension with broad access, such as an ad blocker, is normally LOW. An extension that is not from a store and can read every website and its cookies is at least HIGH.

The script also reports whether an allowlist-only policy (`ExtensionInstallBlocklist = *`) is in place, which is the strongest protection against this kind of attack.

**Log mode** (`-LogPath`; any OS)

Searches proxy, DNS, firewall, EDR and mail exports (text, CSV or JSON; plain or `.gz`) for WalletLink domains and subdomains, the IP address, the `ste_jstest2` campaign tag, the extension ID and native host name, file hashes and lure names.

## Usage

```powershell
git clone https://github.com/3tternp/Browser-Extension-Audit.git
cd Browser-Extension-Audit

# Windows (as Administrator), all users, with CSV/JSON reports
powershell -ExecutionPolicy Bypass -File .\Browser-Extension-Audit.ps1 -OutDir C:\IR\extensions

# Show every extension, not only flagged ones; ignore your approved extensions
powershell -ExecutionPolicy Bypass -File .\Browser-Extension-Audit.ps1 -ShowAll -AllowList .\approved.txt
<img width="1905" height="485" alt="image" src="https://github.com/user-attachments/assets/92c30176-ab57-4c41-a5f2-6eed4ce9a65c" />

# Linux or macOS (PowerShell 7)
sudo pwsh ./Browser-Extension-Audit.ps1 -OutDir ./report

# Search exported proxy or DNS logs
pwsh ./Browser-Extension-Audit.ps1 -LogPath ./export/proxy ./export/dns.log.1.gz -OutDir ./report

# Audit a mounted disk image or collected copy of a Windows drive
pwsh ./Browser-Extension-Audit.ps1 -RootPath /mnt/evidence/C -Platform Windows
```

| Parameter | Meaning |
|---|---|
| `-OutDir` | Write `extensions.csv` (full inventory), `findings.csv` and `summary.json` |
| `-ShowAll` | Print every extension, not only MEDIUM and above |
| `-AllowList` | Text or CSV file of approved extension IDs (first column; `#` comments). Known malicious IDs are never suppressed |
| `-RecentDays` | Days that count as a recent install (default 30) |
| `-IncludeBuiltIn` | Also list browser built-in components |
| `-LogPath` | Files or folders of exported logs (switches to log mode) |
| `-HostAndLogs` | With `-LogPath`, run the host audit as well |
| `-RootPath`, `-Platform` | Audit an offline copy laid out like a system drive (registry and DNS checks are skipped) |

For fleet use, run it through your EDR, Intune, SCCM or GPO startup script with `-OutDir` on a share and collect the `summary.json` files. The exit code gives the result.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing notable (LOW and INFO items are inventory) |
| 2 | MEDIUM findings: review |
| 3 | HIGH or CRITICAL findings: investigate. A WalletLink indicator means isolate the computer and treat it as an incident |
| 4 | Error |

## If WalletLink is found

Cleafy advises that removing the extension alone is not enough: the Windows malware that installed it can reinstall it. Isolate the computer, keep evidence, reset online-banking and email passwords from a clean device, ask the bank to check recent transfers, and rebuild the computer.

## Indicators

From [Cleafy: WalletLink, a malicious browser extension adapted for fraud operations](https://www.cleafy.com/cleafy-labs/walletlink-a-malicious-browser-extension-adapted-for-fraud-operations) (December 2026) and [D3Lab: Breaking Out of Chrome's Sandbox, a Native Messaging Backdoor Observed in Italy](https://www.d3lab.net/breaking-out-of-chromes-sandbox-a-native-messaging-backdoor-observed-in-italy/) (22 June 2026).

| Type | Value |
|---|---|
| Extension | `Cloud vn105rkj64` v2.0, ID `gghagmhimhgfeajfdmjkgmmehbokmglg` |
| Native messaging host | `com.vn105rkj64.tr7qprrt7g` |
| C2 domains | `ext2.info`, `sport9green2026.com`, `cnd-lin-2026.com`, `i5m.org`, `cdn2.info`; related `cd-nwlins.site` |
| IP | `2.27.5.53` (resolution of ext2.info seen by D3Lab) |
| C2 request | `POST /time.php?q=ste_jstest2` |
| Policy | `HKCU\Software\Policies\Google\Chrome\ExtensionInstallSources` = `http://localhost:8080/*`; extension ID added to `ExtensionInstallAllowlist` |
| Files | `Fattura-2819889242.pfd.js`, `%TEMP%\client_124578.exe`, `%TEMP%\d3d11.dll` |
| SHA-256 | see `$IOC_Hashes` in the script |

Cleafy writes one domain as `I5m[.]org`. Domain names are not case-sensitive, so this is `i5m.org`; if Cleafy meant a lowercase L (`l5m.org`), add it yourself.

## Tests

```powershell
pwsh ./tests/run-tests.ps1
```

19 offline tests with harmless fixtures (JSON and text only, no malware) for Linux, Windows and macOS layouts, logs and reports. CI runs them on Windows PowerShell 5.1 and PowerShell 7 on Windows, Linux and macOS, plus a live read-only run on each runner.

## License

MIT. Vairav Cyber Threat Intelligence Team.
