# Changelog

## 1.0.0 (11 December 2026)
- First release for Vairav advisory VTS-SA-2026-1211-WALLETLINK (WalletLink malicious browser extension).
- Host mode: inventory of every extension in every user profile of Chrome (stable, Beta, Canary/Unstable), Edge, Brave, Chromium and Firefox on Windows, Linux and macOS.
- Risk scoring: WalletLink extension ID and "Cloud <random>" naming, unpacked / command-line / external installs, non-store or missing update URLs, folders not registered in the profile, unsigned or foreign-installed Firefox add-ons, sensitive permissions, recent installs, linked native messaging hosts.
- Policies: Windows registry (HKLM and every loaded user hive), Linux JSON, macOS managed preferences; flags localhost / file / wildcard install sources, non-store force-installs, user-level (HKCU) allowlists and force-installs.
- Native messaging hosts (registry and JSON), external-extension registrations, WalletLink host artefacts, hosts file and DNS cache.
- Log mode: plain and .gz exports; domains (with subdomains, look-alike safe), IP, campaign tag, extension ID, native host name, hashes and lure names.
- Allow list of approved IDs; CSV and JSON reports; 19 offline tests; CI on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).
