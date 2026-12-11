<#
.SYNOPSIS
  Read-only audit of installed browser extensions (Chrome, Edge, Brave, Chromium, Firefox) for unwanted,
  unusual or known-malicious add-ons, including the WalletLink banking-fraud extension (Cleafy / D3Lab, 2026).

.DESCRIPTION
  Vairav Technology Security advisory VTS-SA-2026-1211-WALLETLINK.

  HOST MODE (default; Windows, Linux or macOS; run as Administrator / root to see every user):
    - Lists every extension in every user profile of Google Chrome, Microsoft Edge, Brave, Chromium and Firefox.
    - Flags: known-malicious IDs and names (WalletLink), unpacked / sideloaded / command-line extensions,
      extensions not installed from the Chrome Web Store, Edge Add-ons or addons.mozilla.org, unknown update URLs,
      risky permissions (debugger, nativeMessaging, cookies, webRequest, proxy, management, all-sites access),
      recent installs, extension folders not registered in the browser, unsigned or foreign-installed Firefox add-ons.
    - Browser policies (registry on Windows, JSON on Linux, managed .plist on macOS): ExtensionInstallForcelist,
      ExtensionInstallAllowlist, ExtensionInstallSources (for example http://localhost:8080/*), ExtensionSettings,
      Firefox ExtensionSettings and Extensions.Install, and user-level (HKCU) extension policies.
    - Native messaging hosts (lets an extension run a program on the computer), external-extension registrations.
    - WalletLink host artefacts: dropped files in Temp, invoice ".pfd.js" lures, hosts file and DNS cache entries.
  LOG MODE (-LogPath; any OS):
    - Searches proxy, DNS, firewall, EDR and mail exports (text/CSV/JSON, plain or .gz) for WalletLink domains,
      IP, C2 request, campaign tag, extension ID, native host name, hashes and lure names.

  The script is read-only: it changes nothing, sends no network traffic and needs no internet access.

.PARAMETER LogPath      Files or folders of exported logs to search (switches to log mode).
.PARAMETER HostAndLogs  With -LogPath, also run the host audit.
.PARAMETER OutDir       Write extensions.csv, findings.csv and summary.json here.
.PARAMETER RecentDays   Extensions installed within this many days are marked as recent (default 30).
.PARAMETER AllowList    Text or CSV file of approved extension IDs (first column; # comments allowed).
.PARAMETER IncludeBuiltIn  Also list browser built-in (component / system) extensions.
.PARAMETER ShowAll      Print every extension in the console, not only flagged ones.
.PARAMETER RootPath     Audit an offline copy or mounted disk image laid out like a system drive (skips registry and DNS).
.PARAMETER Platform     With -RootPath: Windows, Linux or macOS layout (default: the running OS).

.NOTES
  Exit codes: 0 nothing notable, 2 medium findings (review), 3 high or critical findings (investigate), 4 error.
  Indicators: Cleafy "WalletLink" report (Dec 2026) and D3Lab "Breaking Out of Chrome's Sandbox" (22 Jun 2026).
  Version 1.0.0 (11 Dec 2026). License: MIT.
#>
[CmdletBinding()]
param(
    [string[]]$LogPath,
    [switch]$HostAndLogs,
    [string]$OutDir,
    [int]$RecentDays = 30,
    [string]$AllowList,
    [switch]$IncludeBuiltIn,
    [switch]$ShowAll,
    [string]$RootPath,
    [ValidateSet('Auto', 'Windows', 'Linux', 'macOS')][string]$Platform = 'Auto',
    [datetime]$AsOf = (Get-Date)
)

$Version = '1.0.0'
$AdvisoryId = 'VTS-SA-2026-1211-WALLETLINK'

# ================================================================ indicators (Cleafy, D3Lab)
$IOC_ExtIds = @{
    'gghagmhimhgfeajfdmjkgmmehbokmglg' = 'WalletLink extension "Cloud vn105rkj64" v2.0 (D3Lab, 22 Jun 2026)'
}
$IOC_NativeHosts = @{
    'com.vn105rkj64.tr7qprrt7g' = 'WalletLink native messaging host (D3Lab)'
}
# Cleafy: extension names are "Cloud " + a pseudo-random string, e.g. "Cloud vn105rkj64"
$IOC_NamePattern = '^Cloud [a-z0-9]{8,12}$'
$IOC_Domains = [ordered]@{
    'ext2.info'           = 'WalletLink C2 (D3Lab)'
    'cd-nwlins.site'      = 'Domain contacted by the WalletLink installer (D3Lab)'
    'sport9green2026.com' = 'WalletLink C2 (Cleafy)'
    'cnd-lin-2026.com'    = 'WalletLink C2 (Cleafy)'
    'i5m.org'             = 'WalletLink C2 (Cleafy, written "I5m[.]org")'
    'cdn2.info'           = 'WalletLink C2 (Cleafy)'
}
$IOC_IPs = @{ '2.27.5.53' = 'ext2.info resolution seen by D3Lab' }
$IOC_Hashes = @{
    '1a2d3bfcf63ebe6cd09484272fed35cf8f3eac2ddccd69a840cb016ebba1df02' = 'WalletLink Chrome extension (Cleafy)'
    'd05e03173d9c841a28af60f5dda8a7c7a39c0a0d7302ec412ac4638b8f9872a3' = 'WalletLink extension CRX (D3Lab)'
    'b11ef9f11c9bb6228582f38a61f4c04dc7160939d8c5b7ee4e467ffde6317f02' = 'Fattura-2819889242.pfd.js invoice lure (D3Lab)'
    'e77747f06d1d3ee5b8466340a10416874439dd69a7e9cd8653647be7782899b6' = 'client_124578.exe, signed EXE abused for side-loading (D3Lab)'
    '94f333cba95e76e6b8c0f8831bffc446b5f3c90db2c598c6079a98f1a0ef9701' = 'd3d11.dll, side-loaded malicious DLL (D3Lab)'
    '61f07213f2e54c54ec379714fd211c73'                                 = 'Fattura-2819889242.pfd.js (MD5, D3Lab)'
    'd7a2361877b9cd1f4b6ef56f59fb7adec72cc945'                         = 'Fattura-2819889242.pfd.js (SHA-1, D3Lab)'
}
$IOC_StrongStrings = [ordered]@{
    'ste_jstest2'                      = 'WalletLink campaign tag in C2 requests (D3Lab, Cleafy)'
    'gghagmhimhgfeajfdmjkgmmehbokmglg' = 'WalletLink extension ID'
    'com.vn105rkj64.tr7qprrt7g'        = 'WalletLink native messaging host'
    'Cloud vn105rkj64'                 = 'WalletLink extension name'
    'Fattura-2819889242.pfd.js'        = 'WalletLink invoice lure script'
}
$IOC_WeakStrings = [ordered]@{
    'Fattura-26189991026.pdf' = 'WalletLink lure attachment display name'
    'Fattura #2818999851'     = 'WalletLink lure email subject'
    'client_124578.exe'       = 'WalletLink dropped side-loading EXE name'
    '.pfd.js'                 = 'Double extension used by the WalletLink lure'
}

# Store update URLs
$StoreUpdateHosts = @('clients2.google.com', 'update.googleapis.com', 'edge.microsoft.com', 'go-updater.brave.com')
$RiskyPerms = [ordered]@{
    'debugger'           = 25
    'nativeMessaging'    = 10
    'proxy'              = 10
    'cookies'            = 5
    'webRequest'         = 5
    'webRequestBlocking' = 5
    'management'         = 5
    'clipboardRead'      = 5
    'desktopCapture'     = 5
}
$LocationNames = @{
    0 = 'Invalid'; 1 = 'Internal (store or CRX)'; 2 = 'External preferences file'; 3 = 'External registry'
    4 = 'Unpacked (developer mode)'; 5 = 'Component (built-in)'; 6 = 'External preferences (download)'
    7 = 'Policy (download)'; 8 = 'Command line (--load-extension)'; 9 = 'Policy'; 10 = 'External component (built-in)'
}

# ================================================================ helpers
$script:Notes = New-Object System.Collections.Generic.List[string]
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Inventory = New-Object System.Collections.Generic.List[object]
$script:NativeHostsSeen = New-Object System.Collections.Generic.List[object]
$script:AllowIds = @{}

function Get-Level([int]$score) {
    if ($score -ge 100) { return 'CRITICAL' }
    if ($score -ge 60) { return 'HIGH' }
    if ($score -ge 35) { return 'MEDIUM' }
    if ($score -ge 15) { return 'LOW' }
    return 'INFO'
}
$LevelRank = @{ 'CRITICAL' = 4; 'HIGH' = 3; 'MEDIUM' = 2; 'LOW' = 1; 'INFO' = 0 }

function Add-Finding($level, $category, $browser, $user, $item, $detail, $path) {
    $script:Findings.Add([pscustomobject]@{
            Level = $level; Category = $category; Browser = $browser; User = $user
            Item = $item; Detail = $detail; Path = $path
        })
}

function Read-JsonFile([string]$path) {
    # Returns IDictionary / arrays. Chrome preference files can have empty or case-duplicate keys,
    # which ConvertFrom-Json (without -AsHashtable) cannot hold.
    try {
        $text = [System.IO.File]::ReadAllText($path)
    }
    catch { $script:Notes.Add("Cannot read $path ($($_.Exception.Message))"); return $null }
    return (ConvertFrom-JsonText $text $path)
}

function ConvertFrom-JsonText([string]$text, [string]$label) {
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    try {
        if ($PSVersionTable.PSEdition -eq 'Core') {
            return ($text | ConvertFrom-Json -AsHashtable -ErrorAction Stop)
        }
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $ser.MaxJsonLength = [int]::MaxValue
        $ser.RecursionLimit = 1000
        return $ser.DeserializeObject($text)
    }
    catch { $script:Notes.Add("Invalid JSON in $label"); return $null }
}

function J($obj, [string]$key) {
    if ($null -eq $obj) { return $null }
    if ($obj -is [System.Collections.IDictionary]) {
        foreach ($k in $obj.Keys) { if ([string]$k -ceq $key) { return $obj[$k] } }
        return $null
    }
    $p = $obj.PSObject.Properties[$key]
    if ($p) { return $p.Value }
    return $null
}

function As-List($v) {
    if ($null -eq $v) { return @() }
    if ($v -is [string]) { return @($v) }
    if ($v -is [System.Collections.IDictionary]) { return @($v) }
    if ($v -is [System.Collections.IEnumerable]) { return @($v) }
    return @($v)
}

function Get-Keys($obj) {
    if ($obj -is [System.Collections.IDictionary]) { return @($obj.Keys | ForEach-Object { [string]$_ }) }
    return @()
}

function Test-StoreUrl([string]$url) {
    if (-not $url) { return $false }
    try { $u = [uri]$url } catch { return $false }
    if (-not $u.IsAbsoluteUri) { return $false }
    return ($StoreUpdateHosts -contains $u.Host.ToLowerInvariant())
}

function Test-AmoUrl([string]$url) {
    if (-not $url) { return $false }
    try { $u = [uri]$url } catch { return $false }
    if (-not $u.IsAbsoluteUri) { return $false }
    return ($u.Host -match '(^|\.)(addons\.mozilla\.org|addons\.cdn\.mozilla\.net)$')
}

function Test-BroadHost([string[]]$patterns) {
    foreach ($p in $patterns) {
        if ($p -eq '<all_urls>' -or $p -match '^(\*|https?|wss?)://\*/' -or $p -match '^(\*|https?)://\*$') { return $true }
    }
    return $false
}

function Convert-ChromeTime($v) {
    # Chrome stores microseconds since 1601-01-01 UTC as a string
    if ($null -eq $v) { return $null }
    $n = 0L
    if (-not [long]::TryParse([string]$v, [ref]$n)) { return $null }
    if ($n -le 0) { return $null }
    try { return ([datetime]::new(1601, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).AddTicks($n * 10) } catch { return $null }
}

function Convert-EpochMs($v) {
    if ($null -eq $v) { return $null }
    $n = 0L
    if (-not [long]::TryParse([string]$v, [ref]$n)) { return $null }
    if ($n -le 0) { return $null }
    try { return ([datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).AddMilliseconds($n) } catch { return $null }
}

function Get-VersionKey([string]$name) {
    $parts = ($name -replace '_\d+$', '') -split '[^\d]+' | Where-Object { $_ -ne '' } | ForEach-Object { '{0:D10}' -f [long]$_ }
    return ($parts -join '.')
}

function Get-LatestVersionDir([string]$extDir) {
    if (-not (Test-Path -LiteralPath $extDir -PathType Container)) { return $null }
    $d = Get-ChildItem -LiteralPath $extDir -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json') } |
        Sort-Object { Get-VersionKey $_.Name } -Descending | Select-Object -First 1
    if ($d) { return $d.FullName }
    return $null
}

function Resolve-MsgName([string]$name, [string]$extDir, $manifest) {
    if ($name -notmatch '^__MSG_(.+)__$') { return $name }
    $key = $Matches[1]
    $locales = @()
    $dl = J $manifest 'default_locale'
    if ($dl) { $locales += $dl }
    $locales += @('en', 'en_US', 'en_GB')
    foreach ($loc in $locales) {
        $f = Join-Path (Join-Path (Join-Path $extDir '_locales') $loc) 'messages.json'
        if (Test-Path -LiteralPath $f) {
            $m = Read-JsonFile $f
            foreach ($k in (Get-Keys $m)) {
                if ($k -ieq $key) { $msg = J (J $m $k) 'message'; if ($msg) { return $msg } }
            }
        }
    }
    return $name
}

function Get-PathOnRoot([string]$p) {
    # Map an absolute path recorded inside a profile onto -RootPath (offline audits)
    if (-not $RootPath -or -not $p) { return $p }
    $rel = $p -replace '^[A-Za-z]:[\\/]', '' -replace '^/', ''
    return (Join-Path $RootPath $rel)
}

function Test-UserWritable([string]$p) {
    return ($p -match '(?i)([\\/]AppData[\\/]Local[\\/]Temp[\\/]|[\\/]Windows[\\/]Temp[\\/]|[\\/]Downloads[\\/]|[\\/]Users[\\/]Public[\\/]|^/tmp/|^/var/tmp/|^/dev/shm/|[\\/]Desktop[\\/])')
}

# ================================================================ platform and users
$IsWin = $false; $IsMac = $false; $IsLin = $false
if ($Platform -eq 'Auto') {
    if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) { $IsWin = $true }
    elseif ($IsMacOS) { $IsMac = $true }
    else { $IsLin = $true }
}
elseif ($Platform -eq 'Windows') { $IsWin = $true }
elseif ($Platform -eq 'macOS') { $IsMac = $true }
else { $IsLin = $true }
$PlatformName = if ($IsWin) { 'Windows' } elseif ($IsMac) { 'macOS' } else { 'Linux' }
$Live = -not $RootPath
$LiveWindows = $Live -and $IsWin -and ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)

function Get-SysRoot {
    if ($RootPath) { return $RootPath }
    if ($IsWin) { if ($env:SystemDrive) { return ($env:SystemDrive + '\') } return 'C:\' }
    return '/'
}

function Get-UserHomes {
    $root = Get-SysRoot
    $list = @()
    if ($IsWin) {
        $base = Join-Path $root 'Users'
        $skip = @('Public', 'Default', 'Default User', 'All Users', 'defaultuser0', 'WDAGUtilityAccount')
        $list = Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $skip -notcontains $_.Name }
    }
    elseif ($IsMac) {
        $list = Get-ChildItem -LiteralPath (Join-Path $root 'Users') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('Shared', 'Guest') -and $_.Name -notlike '.*' }
    }
    else {
        $list = @(Get-ChildItem -LiteralPath (Join-Path $root 'home') -Directory -ErrorAction SilentlyContinue)
        $r = Join-Path $root 'root'
        if (Test-Path -LiteralPath $r) { $list += Get-Item -LiteralPath $r -ErrorAction SilentlyContinue }
    }
    foreach ($h in $list) { [pscustomobject]@{ User = $h.Name; Home = $h.FullName } }
}

function Get-ChromiumRoots([string]$userHome) {
    $defs = @()
    if ($IsWin) {
        $l = Join-Path $userHome 'AppData\Local'
        $defs = @(
            @('Chrome', "$l\Google\Chrome\User Data"), @('Chrome Beta', "$l\Google\Chrome Beta\User Data"),
            @('Chrome Canary', "$l\Google\Chrome SxS\User Data"), @('Edge', "$l\Microsoft\Edge\User Data"),
            @('Edge Beta', "$l\Microsoft\Edge Beta\User Data"), @('Brave', "$l\BraveSoftware\Brave-Browser\User Data"),
            @('Chromium', "$l\Chromium\User Data"))
    }
    elseif ($IsMac) {
        $a = Join-Path $userHome 'Library/Application Support'
        $defs = @(
            @('Chrome', "$a/Google/Chrome"), @('Chrome Beta', "$a/Google/Chrome Beta"), @('Chrome Canary', "$a/Google/Chrome Canary"),
            @('Edge', "$a/Microsoft Edge"), @('Brave', "$a/BraveSoftware/Brave-Browser"), @('Chromium', "$a/Chromium"))
    }
    else {
        $c = Join-Path $userHome '.config'
        $defs = @(
            @('Chrome', "$c/google-chrome"), @('Chrome Beta', "$c/google-chrome-beta"), @('Chrome Unstable', "$c/google-chrome-unstable"),
            @('Edge', "$c/microsoft-edge"), @('Brave', "$c/BraveSoftware/Brave-Browser"), @('Chromium', "$c/chromium"),
            @('Chromium (snap)', "$userHome/snap/chromium/common/chromium"))
    }
    foreach ($d in $defs) {
        if (Test-Path -LiteralPath $d[1] -PathType Container) { [pscustomobject]@{ Browser = $d[0]; Dir = $d[1] } }
    }
}

function Get-FirefoxProfiles([string]$userHome) {
    $bases = @()
    if ($IsWin) { $bases = @((Join-Path $userHome 'AppData\Roaming\Mozilla\Firefox\Profiles')) }
    elseif ($IsMac) { $bases = @((Join-Path $userHome 'Library/Application Support/Firefox/Profiles')) }
    else { $bases = @((Join-Path $userHome '.mozilla/firefox'), (Join-Path $userHome 'snap/firefox/common/.mozilla/firefox'), (Join-Path $userHome '.var/app/org.mozilla.firefox/.mozilla/firefox')) }
    foreach ($b in $bases) {
        Get-ChildItem -LiteralPath $b -Directory -ErrorAction SilentlyContinue |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'extensions.json') } |
            ForEach-Object { [pscustomobject]@{ Browser = 'Firefox'; Dir = $_.FullName } }
    }
}

# ================================================================ Chromium extensions
function Get-ChromiumExtensions($userName, $browser, [string]$userDataDir) {
    $profiles = Get-ChildItem -LiteralPath $userDataDir -Directory -ErrorAction SilentlyContinue |
        Where-Object { (Test-Path -LiteralPath (Join-Path $_.FullName 'Preferences')) -or (Test-Path -LiteralPath (Join-Path $_.FullName 'Secure Preferences')) }
    foreach ($prof in $profiles) {
        $settings = @{}
        foreach ($pf in @('Secure Preferences', 'Preferences')) {
            $f = Join-Path $prof.FullName $pf
            if (-not (Test-Path -LiteralPath $f)) { continue }
            $j = Read-JsonFile $f
            $s = J (J $j 'extensions') 'settings'
            foreach ($id in (Get-Keys $s)) {
                $rec = J $s $id
                if (-not $settings.ContainsKey($id) -or ($null -eq (J $settings[$id] 'location') -and $null -ne (J $rec 'location'))) { $settings[$id] = $rec }
            }
        }
        $extRoot = Join-Path $prof.FullName 'Extensions'
        $onDisk = @{}
        Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^[a-p]{32}$' } | ForEach-Object { $onDisk[$_.Name] = $_.FullName }

        foreach ($id in @($settings.Keys)) {
            $rec = $settings[$id]
            $loc = J $rec 'location'
            $locN = -1
            if ($null -ne $loc) { $locN = [int]$loc }
            $dir = $null
            $p = J $rec 'path'
            if ($p -and ($locN -eq 4 -or $locN -eq 8 -or [System.IO.Path]::IsPathRooted([string]$p) -or ([string]$p -match '^[A-Za-z]:\\'))) {
                $cand = Get-PathOnRoot ([string]$p)
                if (Test-Path -LiteralPath $cand -PathType Container) { $dir = $cand }
            }
            elseif ($p) {
                $cand = Join-Path $extRoot ([string]$p)
                if (Test-Path -LiteralPath (Join-Path $cand 'manifest.json')) { $dir = $cand }
            }
            if (-not $dir) { $dir = Get-LatestVersionDir (Join-Path $extRoot $id) }
            $manifest = $null
            if ($dir) { $manifest = Read-JsonFile (Join-Path $dir 'manifest.json') }
            if (-not $manifest) { $manifest = J $rec 'manifest' }
            if ($locN -lt 0 -and -not $manifest -and -not $onDisk.ContainsKey($id)) { continue }   # stale pref entry
            $builtin = ($locN -eq 5 -or $locN -eq 10)
            if ($builtin -and -not $IncludeBuiltIn) { continue }
            Add-ChromiumRecord $userName $browser $prof.Name $id $rec $locN $manifest $dir $false
        }
        foreach ($id in $onDisk.Keys) {
            if ($settings.ContainsKey($id)) { continue }
            $dir = Get-LatestVersionDir $onDisk[$id]
            $manifest = $null
            if ($dir) { $manifest = Read-JsonFile (Join-Path $dir 'manifest.json') }
            Add-ChromiumRecord $userName $browser $prof.Name $id $null -1 $manifest $onDisk[$id] $true
        }
    }
}

function Add-ChromiumRecord($userName, $browser, $profName, $id, $rec, [int]$locN, $manifest, $dir, [bool]$orphan) {
    $score = 0
    $reasons = New-Object System.Collections.Generic.List[string]
    $name = [string](J $manifest 'name')
    if ($name -and $dir) { $name = Resolve-MsgName $name $dir $manifest }
    if (-not $name) { $name = '(unknown)' }
    $ver = [string](J $manifest 'version')
    $upd = [string](J $manifest 'update_url')
    $fromStore = J $rec 'from_webstore'
    $perms = @(As-List (J $manifest 'permissions') | Where-Object { $_ -is [string] })
    $hosts = @(As-List (J $manifest 'host_permissions') | Where-Object { $_ -is [string] })
    $hosts += @($perms | Where-Object { $_ -match '://|^<all_urls>$' })
    foreach ($cs in (As-List (J $manifest 'content_scripts'))) { $hosts += @(As-List (J $cs 'matches') | Where-Object { $_ -is [string] }) }
    $hosts = @($hosts | Select-Object -Unique)
    $apiPerms = @($perms | Where-Object { $_ -notmatch '://|^<all_urls>$' })
    $installed = Convert-ChromeTime (J $rec 'first_install_time')
    if (-not $installed) { $installed = Convert-ChromeTime (J $rec 'install_time') }
    $dr = J $rec 'disable_reasons'
    $state = J $rec 'state'
    $enabled = $true
    if ($null -ne $dr) { foreach ($x in (As-List $dr)) { if ([string]$x -ne '0' -and [string]$x -ne '') { $enabled = $false } } }
    if ($null -ne $state -and [string]$state -eq '0') { $enabled = $false }

    $isStore = Test-StoreUrl $upd
    $source = 'Unknown'
    switch ($locN) {
        1 { if ($isStore -or $fromStore -eq $true) { $source = 'Web store' } else { $source = 'CRX file / non-store' } }
        { $_ -in 2, 3, 6 } { $source = 'Installed by other software (external)' }
        4 { $source = 'Unpacked (developer mode)' }
        { $_ -in 7, 9 } { $source = 'Browser policy' }
        8 { $source = 'Command line (--load-extension)' }
        { $_ -in 5, 10 } { $source = 'Built-in' }
    }
    if ($orphan) { $source = 'Folder only (not registered)' }

    if ($IOC_ExtIds.ContainsKey($id)) { $score += 100; $reasons.Add("Known malicious ID: $($IOC_ExtIds[$id])") }
    if ($name -cmatch $IOC_NamePattern -or $name -match '^Cloud [A-Za-z0-9]{8,12}$') { $score += 50; $reasons.Add('Name matches the WalletLink pattern "Cloud <random string>"') }
    $sideloaded = $false
    if ($locN -eq 4) { $score += 40; $sideloaded = $true; $reasons.Add('Loaded unpacked (developer mode or sideloaded)') }
    if ($locN -eq 8) { $score += 40; $sideloaded = $true; $reasons.Add('Loaded with the --load-extension command-line switch') }
    if ($locN -in 2, 3, 6) { $score += 15; $reasons.Add('Installed by other software (external install)') }
    if ($orphan) { $score += 15; $reasons.Add('Extension folder exists but is not registered in the profile') }
    $builtin = ($locN -eq 5 -or $locN -eq 10)
    if (-not $builtin -and $locN -notin 4, 8) {
        if ($upd -and -not $isStore) { $score += 30; $sideloaded = $true; $reasons.Add("Updates from a non-store URL: $upd") }
        elseif (-not $upd -and $manifest -and $fromStore -ne $true) { $score += 30; $sideloaded = $true; $reasons.Add('No web-store update URL (not installed from Chrome Web Store or Edge Add-ons)') }
    }
    if (-not $manifest) { $score += 10; $reasons.Add('Manifest missing or unreadable') }
    $flaggedPerms = @()
    foreach ($rp in $RiskyPerms.Keys) { if ($apiPerms -contains $rp) { $score += $RiskyPerms[$rp]; $flaggedPerms += $rp } }
    $broad = Test-BroadHost $hosts
    if ($broad) { $score += 10; $flaggedPerms += 'all-sites access' }
    if ($flaggedPerms.Count) { $reasons.Add('Sensitive permissions: ' + ($flaggedPerms -join ', ')) }
    if ($sideloaded -and $broad -and ($apiPerms | Where-Object { $_ -in 'debugger', 'cookies', 'webRequest', 'nativeMessaging', 'proxy' })) {
        if ($score -lt 60) { $score = 60 }
        $reasons.Add('Not from a store and can read or change every website it opens')
    }
    $recent = $false
    if ($installed -and ($AsOf.ToUniversalTime() - $installed).TotalDays -le $RecentDays -and ($AsOf.ToUniversalTime() - $installed).TotalDays -ge -1) {
        $recent = $true; $score += 10; $reasons.Add("Installed in the last $RecentDays days")
    }
    if ($builtin) { $score = 0; $reasons.Clear(); $reasons.Add('Browser built-in component') }
    if ($script:AllowIds.ContainsKey($id) -and -not $IOC_ExtIds.ContainsKey($id)) { $score = 0; $reasons.Clear(); $reasons.Add('Approved in allow list') }

    $script:Inventory.Add([pscustomobject]@{
            Browser = $browser; User = $userName; Profile = $profName; Id = $id; Name = $name; Version = $ver
            Enabled = $enabled; Source = $source; Location = $(if ($locN -ge 0) { "$locN " + $LocationNames[$locN] } else { '' })
            FromWebStore = $fromStore; UpdateUrl = $upd; Installed = $(if ($installed) { $installed.ToString('yyyy-MM-dd HH:mm') + 'Z' } else { '' })
            Recent = $recent; Permissions = ($apiPerms -join ' '); HostAccess = (($hosts | Select-Object -First 12) -join ' ')
            Score = $score; Level = (Get-Level $score); Reasons = ($reasons -join '; '); Path = $dir
            NativeHosts = ''
        })
}

# ================================================================ Firefox extensions
function Get-FirefoxExtensions($userName, [string]$profDir) {
    $j = Read-JsonFile (Join-Path $profDir 'extensions.json')
    $profName = Split-Path -Leaf $profDir
    foreach ($a in (As-List (J $j 'addons'))) {
        if ((J $a 'type') -ne 'extension') { continue }
        $loc = [string](J $a 'location')
        $builtin = ($loc -in @('app-builtin', 'app-system-defaults', 'app-system-addons', 'app-builtin-addons')) -or ((J $a 'isBuiltin') -eq $true) -or ((J $a 'isSystem') -eq $true)
        if ($builtin -and -not $IncludeBuiltIn) { continue }
        $id = [string](J $a 'id')
        $name = [string](J (J $a 'defaultLocale') 'name')
        if (-not $name) { $name = $id }
        $up = J $a 'userPermissions'
        $perms = @(As-List (J $up 'permissions') | Where-Object { $_ -is [string] })
        $origins = @(As-List (J $up 'origins') | Where-Object { $_ -is [string] })
        $src = [string](J $a 'sourceURI')
        $signed = J $a 'signedState'
        $foreign = J $a 'foreignInstall'
        $installed = Convert-EpochMs (J $a 'installDate')
        $active = J $a 'active'
        $score = 0
        $reasons = New-Object System.Collections.Generic.List[string]
        $notStore = $false
        if ($IOC_ExtIds.ContainsKey($id)) { $score += 100; $reasons.Add('Known malicious ID') }
        if ($name -match '^Cloud [A-Za-z0-9]{8,12}$') { $score += 50; $reasons.Add('Name matches the WalletLink pattern "Cloud <random string>"') }
        if ($loc -eq 'temporary') { $score += 40; $notStore = $true; $reasons.Add('Temporarily loaded add-on (about:debugging)') }
        if ($foreign -eq $true) { $score += 30; $notStore = $true; $reasons.Add('Installed by another program (sideloaded)') }
        if (-not $builtin -and $loc -and $loc -ne 'app-profile' -and $loc -ne 'temporary') { $score += 15; $reasons.Add("Installed outside the profile ($loc)") }
        if (-not $builtin -and $null -ne $signed -and [int]$signed -lt 2) { $score += 30; $notStore = $true; $reasons.Add("Not signed by Mozilla (signedState $signed)") }
        if (-not $builtin -and $src -and -not (Test-AmoUrl $src)) { $score += 20; $notStore = $true; $reasons.Add("Installed from outside addons.mozilla.org: $src") }
        $flagged = @()
        foreach ($rp in $RiskyPerms.Keys) { if ($perms -contains $rp) { $score += $RiskyPerms[$rp]; $flagged += $rp } }
        $broad = Test-BroadHost $origins
        if ($broad) { $score += 10; $flagged += 'all-sites access' }
        if ($flagged.Count) { $reasons.Add('Sensitive permissions: ' + ($flagged -join ', ')) }
        if ($notStore -and $broad -and ($perms | Where-Object { $_ -in 'cookies', 'webRequest', 'nativeMessaging', 'proxy' })) {
            if ($score -lt 60) { $score = 60 }; $reasons.Add('Not from addons.mozilla.org and can read or change every website it opens')
        }
        $recent = $false
        if ($installed -and ($AsOf.ToUniversalTime() - $installed).TotalDays -le $RecentDays -and ($AsOf.ToUniversalTime() - $installed).TotalDays -ge -1) { $recent = $true; $score += 10; $reasons.Add("Installed in the last $RecentDays days") }
        if ($builtin) { $score = 0; $reasons.Clear(); $reasons.Add('Browser built-in') }
        if ($script:AllowIds.ContainsKey($id) -and -not $IOC_ExtIds.ContainsKey($id)) { $score = 0; $reasons.Clear(); $reasons.Add('Approved in allow list') }
        $script:Inventory.Add([pscustomobject]@{
                Browser = 'Firefox'; User = $userName; Profile = $profName; Id = $id; Name = $name; Version = [string](J $a 'version')
                Enabled = ($active -ne $false); Source = $(if ($builtin) { 'Built-in' } elseif ($notStore) { 'Non-store / sideloaded' } else { 'addons.mozilla.org' })
                Location = $loc; FromWebStore = (Test-AmoUrl $src); UpdateUrl = [string](J $a 'updateURL')
                Installed = $(if ($installed) { $installed.ToString('yyyy-MM-dd HH:mm') + 'Z' } else { '' }); Recent = $recent
                Permissions = ($perms -join ' '); HostAccess = (($origins | Select-Object -First 12) -join ' ')
                Score = $score; Level = (Get-Level $score); Reasons = ($reasons -join '; '); Path = [string](J $a 'path'); NativeHosts = ''
            })
    }
}

# ================================================================ native messaging hosts
function Test-NativeHost($browser, $scope, [string]$hostName, [string]$manifestPath) {
    $m = $null
    $real = $manifestPath
    if ($manifestPath -and -not (Test-Path -LiteralPath $real)) { $real = Get-PathOnRoot $manifestPath }
    if ($manifestPath -and (Test-Path -LiteralPath $real)) { $m = Read-JsonFile $real }
    $exe = [string](J $m 'path')
    $origins = @(As-List (J $m 'allowed_origins')) + @(As-List (J $m 'allowed_extensions'))
    $ids = @()
    foreach ($o in $origins) {
        if ([string]$o -match '^chrome-extension://([a-p]{32})/?') { $ids += $Matches[1] } elseif ($o) { $ids += [string]$o }
    }
    $script:NativeHostsSeen.Add([pscustomobject]@{ Browser = $browser; Scope = $scope; Name = $hostName; Manifest = $manifestPath; Exe = $exe; Ids = $ids })
    $score = 0; $why = @()
    if ($IOC_NativeHosts.ContainsKey($hostName)) { $score += 100; $why += "Known malicious host: $($IOC_NativeHosts[$hostName])" }
    foreach ($i in $ids) { if ($IOC_ExtIds.ContainsKey($i)) { $score += 100; $why += "Serves known malicious extension $i" } }
    if ($hostName -match '^com\.[a-z0-9]{8,12}\.[a-z0-9]{8,12}$' -and $hostName -match '\d') { $score += 35; $why += 'Random-looking host name (WalletLink style)' }
    if ($exe -match '(?i)(powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32)' -or $exe -match '(?i)\.(ps1|bat|cmd|vbs|js|jse|hta)$') { $score += 35; $why += "Runs a script interpreter: $exe" }
    if ($exe -and (Test-UserWritable $exe)) { $score += 25; $why += "Program in a user-writable folder: $exe" }
    if ($manifestPath -and -not $m) { $score += 10; $why += 'Manifest missing or unreadable' }
    if ($scope -like 'User*' -and $manifestPath -and (Test-UserWritable $manifestPath)) { $score += 10; $why += 'Manifest in a temporary or download folder' }
    $lvl = Get-Level $score
    if ($score -ge 15) { Add-Finding $lvl 'Native messaging host' $browser $scope $hostName ($why -join '; ') $manifestPath }
}

function Get-NativeHostsFiles([string]$userName, [string]$userHome) {
    $dirs = @()
    if ($IsMac) {
        $a = Join-Path $userHome 'Library/Application Support'
        $dirs = @(@('Chrome', "$a/Google/Chrome/NativeMessagingHosts"), @('Edge', "$a/Microsoft Edge/NativeMessagingHosts"), @('Brave', "$a/BraveSoftware/Brave-Browser/NativeMessagingHosts"), @('Chromium', "$a/Chromium/NativeMessagingHosts"), @('Firefox', "$a/Mozilla/NativeMessagingHosts"))
    }
    elseif ($IsLin) {
        $dirs = @(@('Chrome', "$userHome/.config/google-chrome/NativeMessagingHosts"), @('Edge', "$userHome/.config/microsoft-edge/NativeMessagingHosts"), @('Brave', "$userHome/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"), @('Chromium', "$userHome/.config/chromium/NativeMessagingHosts"), @('Firefox', "$userHome/.mozilla/native-messaging-hosts"))
    }
    foreach ($d in $dirs) {
        Get-ChildItem -LiteralPath $d[1] -Filter '*.json' -File -ErrorAction SilentlyContinue | ForEach-Object { Test-NativeHost $d[0] "User:$userName" $_.BaseName $_.FullName }
    }
}

function Get-SystemNativeHostsFiles {
    $root = Get-SysRoot
    $dirs = @()
    if ($IsMac) { $dirs = @(@('Chrome', 'Library/Google/Chrome/NativeMessagingHosts'), @('Edge', 'Library/Microsoft/Edge/NativeMessagingHosts'), @('Brave', 'Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts'), @('Chromium', 'Library/Application Support/Chromium/NativeMessagingHosts'), @('Firefox', 'Library/Application Support/Mozilla/NativeMessagingHosts')) }
    elseif ($IsLin) { $dirs = @(@('Chrome', 'etc/opt/chrome/native-messaging-hosts'), @('Edge', 'etc/opt/edge/native-messaging-hosts'), @('Brave', 'etc/opt/brave.com/brave/native-messaging-hosts'), @('Chromium', 'etc/chromium/native-messaging-hosts'), @('Firefox', 'usr/lib/mozilla/native-messaging-hosts'), @('Firefox', 'usr/lib64/mozilla/native-messaging-hosts')) }
    foreach ($d in $dirs) {
        Get-ChildItem -LiteralPath (Join-Path $root $d[1]) -Filter '*.json' -File -ErrorAction SilentlyContinue | ForEach-Object { Test-NativeHost $d[0] 'Machine' $_.BaseName $_.FullName }
    }
}

# ================================================================ policies
function Test-PolicySet($browser, $scope, $source, $forcelist, $allowlist, $sources, $settings, $blocklist) {
    $isUser = ($scope -like 'User*')
    $isFirefox = ($browser -eq 'Firefox')
    foreach ($s in (As-List $sources)) {
        $s = [string]$s
        if (-not $s) { continue }
        if ($s -match '(?i)^(https?|\*)://(localhost|127\.|\[::1\]|0\.0\.0\.0)' -or $s -match '(?i)^file:') {
            Add-Finding 'HIGH' 'Policy: install source' $browser $scope $s 'Extensions may be installed from a local web server or file. WalletLink uses http://localhost:8080/* to install itself silently.' $source
        }
        elseif ($s -match '^\*$|^\*://\*/|^https?://\*/') {
            Add-Finding 'HIGH' 'Policy: install source' $browser $scope $s 'Extensions may be installed from any website.' $source
        }
        elseif ($s -match '(?i)^http://') {
            Add-Finding 'MEDIUM' 'Policy: install source' $browser $scope $s 'Extra install source over plain HTTP. Confirm IT set this.' $source
        }
        else {
            Add-Finding $(if ($isUser) { 'MEDIUM' } else { 'LOW' }) 'Policy: install source' $browser $scope $s 'Extra extension install source. Confirm IT set this.' $source
        }
    }
    foreach ($e in (As-List $forcelist)) {
        $e = [string]$e
        if (-not $e) { continue }
        $parts = $e -split ';', 2
        $id = $parts[0].Trim()
        $url = ''
        if ($parts.Count -gt 1) { $url = $parts[1].Trim() }
        if ($IOC_ExtIds.ContainsKey($id)) { Add-Finding 'CRITICAL' 'Policy: force-install' $browser $scope $e "Known malicious extension force-installed: $($IOC_ExtIds[$id])" $source; continue }
        if ($script:AllowIds.ContainsKey($id)) { continue }
        if ($url -and -not (Test-StoreUrl $url)) { Add-Finding 'HIGH' 'Policy: force-install' $browser $scope $e "Force-installed from a non-store update URL: $url" $source }
        elseif ($isUser) { Add-Finding 'MEDIUM' 'Policy: force-install' $browser $scope $e 'Force-installed by a user-level policy (HKCU). Enterprise policy is normally machine-wide. Confirm IT set this.' $source }
        else { Add-Finding 'LOW' 'Policy: force-install' $browser $scope $e 'Force-installed by machine policy. Confirm it is on your approved list.' $source }
    }
    foreach ($id in (As-List $allowlist)) {
        $id = [string]$id
        if (-not $id) { continue }
        if ($IOC_ExtIds.ContainsKey($id)) { Add-Finding 'CRITICAL' 'Policy: allowlist' $browser $scope $id "Known malicious extension allowlisted: $($IOC_ExtIds[$id])" $source }
        elseif ($isUser -and -not $script:AllowIds.ContainsKey($id)) { Add-Finding 'MEDIUM' 'Policy: allowlist' $browser $scope $id 'Extension allowlisted by a user-level policy. WalletLink adds its ID to ExtensionInstallAllowlist under HKCU. Confirm IT set this.' $source }
    }
    if ($settings -is [System.Collections.IDictionary]) {
        foreach ($k in (Get-Keys $settings)) {
            $v = J $settings $k
            $mode = [string](J $v 'installation_mode')
            $url = [string](J $v 'update_url')
            if ($isFirefox) { $url = [string](J $v 'install_url') }
            $isrc = As-List (J $v 'install_sources')
            if ($isrc.Count) { Test-PolicySet $browser $scope "$source (ExtensionSettings[$k].install_sources)" @() @() $isrc $null @() }
            if ($IOC_ExtIds.ContainsKey($k)) { Add-Finding 'CRITICAL' 'Policy: ExtensionSettings' $browser $scope $k "Known malicious extension in ExtensionSettings ($mode)" $source; continue }
            if ($mode -in 'force_installed', 'normal_installed') {
                if ($script:AllowIds.ContainsKey($k)) { continue }
                $ok = $(if ($isFirefox) { Test-AmoUrl $url } else { (-not $url) -or (Test-StoreUrl $url) })
                if (-not $ok) { Add-Finding 'HIGH' 'Policy: ExtensionSettings' $browser $scope $k "$mode from a non-store URL: $url" $source }
                elseif ($isUser) { Add-Finding 'MEDIUM' 'Policy: ExtensionSettings' $browser $scope $k "$mode by a user-level policy. Confirm IT set this." $source }
                else { Add-Finding 'LOW' 'Policy: ExtensionSettings' $browser $scope $k "$mode by machine policy. Confirm it is approved." $source }
            }
        }
    }
    $bl = @(As-List $blocklist | ForEach-Object { [string]$_ })
    $script:PolicyPosture.Add([pscustomobject]@{ Browser = $browser; Scope = $scope; Source = $source; BlockAllByDefault = ($bl -contains '*') -or (([string](J (J $settings '*') 'installation_mode')) -eq 'blocked') })
}
$script:PolicyPosture = New-Object System.Collections.Generic.List[object]

function Get-JsonPolicies {
    $root = Get-SysRoot
    $sets = @()
    if ($IsLin) {
        $sets = @(@('Chrome', 'etc/opt/chrome/policies'), @('Chromium', 'etc/chromium/policies'), @('Edge', 'etc/opt/edge/policies'), @('Brave', 'etc/brave/policies'))
        foreach ($s in $sets) {
            foreach ($sub in 'managed', 'recommended') {
                Get-ChildItem -LiteralPath (Join-Path (Join-Path $root $s[1]) $sub) -Filter '*.json' -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $j = Read-JsonFile $_.FullName
                    Test-PolicySet $s[0] 'Machine' $_.FullName (J $j 'ExtensionInstallForcelist') ((As-List (J $j 'ExtensionInstallAllowlist')) + (As-List (J $j 'ExtensionInstallWhitelist'))) (J $j 'ExtensionInstallSources') (J $j 'ExtensionSettings') ((As-List (J $j 'ExtensionInstallBlocklist')) + (As-List (J $j 'ExtensionInstallBlacklist')))
                }
            }
        }
        foreach ($fp in 'etc/firefox/policies/policies.json', 'usr/lib/firefox/distribution/policies.json', 'usr/lib64/firefox/distribution/policies.json', 'opt/firefox/distribution/policies.json') {
            $f = Join-Path $root $fp
            if (Test-Path -LiteralPath $f) { Test-FirefoxPolicy 'Machine' $f (J (Read-JsonFile $f) 'policies') }
        }
    }
    elseif ($IsMac) {
        $mp = Join-Path $root 'Library/Managed Preferences'
        $files = @(Get-ChildItem -LiteralPath $mp -Recurse -File -Filter '*.plist' -ErrorAction SilentlyContinue)
        $map = @{ 'com.google.Chrome' = 'Chrome'; 'com.microsoft.Edge' = 'Edge'; 'com.brave.Browser' = 'Brave'; 'org.chromium.Chromium' = 'Chromium'; 'org.mozilla.firefox' = 'Firefox' }
        foreach ($f in $files) {
            if (-not $map.ContainsKey($f.BaseName)) { continue }
            $j = Read-Plist $f.FullName
            if (-not $j) { continue }
            $scope = 'Machine'
            if ($f.Directory.FullName -ne (Get-Item -LiteralPath $mp).FullName) { $scope = 'User:' + $f.Directory.Name }
            if ($map[$f.BaseName] -eq 'Firefox') { Test-FirefoxPolicy $scope $f.FullName $j; continue }
            Test-PolicySet $map[$f.BaseName] $scope $f.FullName (J $j 'ExtensionInstallForcelist') ((As-List (J $j 'ExtensionInstallAllowlist')) + (As-List (J $j 'ExtensionInstallWhitelist'))) (J $j 'ExtensionInstallSources') (J $j 'ExtensionSettings') (J $j 'ExtensionInstallBlocklist')
        }
    }
}

function Read-Plist([string]$path) {
    if ($path -match '\.json$') { return (Read-JsonFile $path) }
    $raw = $null
    try { $raw = [System.IO.File]::ReadAllText($path) } catch { return $null }
    if ($raw.TrimStart().StartsWith('{')) { return (ConvertFrom-JsonText $raw $path) }
    $plutil = Get-Command plutil -ErrorAction SilentlyContinue
    if (-not $plutil) { $script:Notes.Add("plutil not available; cannot read $path"); return $null }
    try {
        $out = & $plutil.Source -convert json -o - -- $path 2>$null | Out-String
        return (ConvertFrom-JsonText $out $path)
    }
    catch { $script:Notes.Add("Cannot convert $path"); return $null }
}

function Test-FirefoxPolicy($scope, $source, $pol) {
    if (-not $pol) { return }
    $es = J $pol 'ExtensionSettings'
    if ($es -is [string]) { $es = ConvertFrom-JsonText $es $source }
    $inst = As-List (J (J $pol 'Extensions') 'Install')
    foreach ($u in $inst) {
        $u = [string]$u
        if (-not $u) { continue }
        if (Test-AmoUrl $u) { Add-Finding 'LOW' 'Policy: Firefox Extensions.Install' 'Firefox' $scope $u 'Installed by policy from addons.mozilla.org. Confirm it is approved.' $source }
        else { Add-Finding 'HIGH' 'Policy: Firefox Extensions.Install' 'Firefox' $scope $u 'Installed by policy from outside addons.mozilla.org.' $source }
    }
    Test-PolicySet 'Firefox' $scope $source @() @() @() $es @()
}

# Windows registry ------------------------------------------------
function Get-RegValues([string]$key) {
    $out = @()
    if (-not (Test-Path -LiteralPath $key)) { return $out }
    $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
    if (-not $item) { return $out }
    foreach ($n in $item.GetValueNames()) { $out += [string]$item.GetValue($n) }
    return $out
}

function Get-RegRoots {
    $roots = @([pscustomobject]@{ Scope = 'Machine'; Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE' })
    foreach ($k in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        if ($k.PSChildName -notmatch '^S-1-5-21-[\d-]+$') { continue }
        $nm = $k.PSChildName
        try { $nm = (New-Object System.Security.Principal.SecurityIdentifier($k.PSChildName)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
        $roots += [pscustomobject]@{ Scope = "User:$nm"; Path = "Registry::HKEY_USERS\$($k.PSChildName)\SOFTWARE" }
    }
    return $roots
}

function Get-RegistryPolicies {
    $browsers = @(@('Chrome', 'Google\Chrome'), @('Edge', 'Microsoft\Edge'), @('Brave', 'BraveSoftware\Brave'), @('Chromium', 'Chromium'))
    foreach ($r in (Get-RegRoots)) {
        foreach ($b in $browsers) {
            $k = "$($r.Path)\Policies\$($b[1])"
            if (-not (Test-Path -LiteralPath $k)) { continue }
            $settings = $null
            $es = (Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).ExtensionSettings
            if ($es) { $settings = ConvertFrom-JsonText ([string]$es) "$k\ExtensionSettings" }
            Test-PolicySet $b[0] $r.Scope ($k -replace '^Registry::', '') (Get-RegValues "$k\ExtensionInstallForcelist") ((Get-RegValues "$k\ExtensionInstallAllowlist") + (Get-RegValues "$k\ExtensionInstallWhitelist")) (Get-RegValues "$k\ExtensionInstallSources") $settings ((Get-RegValues "$k\ExtensionInstallBlocklist") + (Get-RegValues "$k\ExtensionInstallBlacklist"))
        }
        $fk = "$($r.Path)\Policies\Mozilla\Firefox"
        if (Test-Path -LiteralPath $fk) {
            $pol = @{}
            $es = (Get-ItemProperty -LiteralPath $fk -ErrorAction SilentlyContinue).ExtensionSettings
            if ($es) { $pol['ExtensionSettings'] = [string]$es }
            $pol['Extensions'] = @{ 'Install' = (Get-RegValues "$fk\Extensions\Install") }
            Test-FirefoxPolicy $r.Scope ($fk -replace '^Registry::', '') $pol
        }
    }
}

function Get-RegistryNativeHosts {
    $subs = @(@('Chrome', 'Google\Chrome\NativeMessagingHosts'), @('Edge', 'Microsoft\Edge\NativeMessagingHosts'), @('Brave', 'BraveSoftware\Brave-Browser\NativeMessagingHosts'), @('Chromium', 'Chromium\NativeMessagingHosts'), @('Firefox', 'Mozilla\NativeMessagingHosts'))
    $roots = @(Get-RegRoots)
    $roots += [pscustomobject]@{ Scope = 'Machine (32-bit)'; Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node' }
    foreach ($r in $roots) {
        foreach ($s in $subs) {
            foreach ($k in (Get-ChildItem -LiteralPath "$($r.Path)\$($s[1])" -ErrorAction SilentlyContinue)) {
                $mp = [string]$k.GetValue('')
                Test-NativeHost $s[0] $r.Scope $k.PSChildName $mp
            }
        }
    }
}

function Get-RegistryExternalExtensions {
    $subs = @(@('Chrome', 'Google\Chrome\Extensions'), @('Edge', 'Microsoft\Edge\Extensions'), @('Brave', 'BraveSoftware\Brave-Browser\Extensions'), @('Chromium', 'Chromium\Extensions'))
    $roots = @(Get-RegRoots)
    $roots += [pscustomobject]@{ Scope = 'Machine (32-bit)'; Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node' }
    foreach ($r in $roots) {
        foreach ($s in $subs) {
            foreach ($k in (Get-ChildItem -LiteralPath "$($r.Path)\$($s[1])" -ErrorAction SilentlyContinue)) {
                Test-ExternalExtension $s[0] $r.Scope $k.PSChildName ([string]$k.GetValue('update_url')) ([string]$k.GetValue('path')) ($k.Name)
            }
        }
    }
}

function Test-ExternalExtension($browser, $scope, $id, $url, $crxPath, $source) {
    if ($IOC_ExtIds.ContainsKey($id)) { Add-Finding 'CRITICAL' 'External extension' $browser $scope $id "Known malicious extension registered for external install: $($IOC_ExtIds[$id])" $source; return }
    if ($script:AllowIds.ContainsKey($id)) { return }
    if ($crxPath) { Add-Finding 'HIGH' 'External extension' $browser $scope $id "Installed from a local CRX file: $crxPath" $source }
    elseif ($url -and -not (Test-StoreUrl $url)) { Add-Finding 'HIGH' 'External extension' $browser $scope $id "External install from a non-store URL: $url" $source }
    else { Add-Finding 'LOW' 'External extension' $browser $scope $id 'Registered for install by other software (store URL). Confirm it is wanted.' $source }
}

function Get-FileExternalExtensions {
    $root = Get-SysRoot
    $dirs = @()
    if ($IsLin) { $dirs = @(@('Chrome', 'usr/share/google-chrome/extensions'), @('Chrome', 'opt/google/chrome/extensions'), @('Chromium', 'usr/share/chromium/extensions'), @('Edge', 'usr/share/microsoft-edge/extensions')) }
    elseif ($IsMac) { $dirs = @(@('Chrome', 'Library/Application Support/Google/Chrome/External Extensions'), @('Edge', 'Library/Application Support/Microsoft/Edge/External Extensions')) }
    foreach ($d in $dirs) {
        Get-ChildItem -LiteralPath (Join-Path $root $d[1]) -Filter '*.json' -File -ErrorAction SilentlyContinue | ForEach-Object {
            $j = Read-JsonFile $_.FullName
            Test-ExternalExtension $d[0] 'Machine' $_.BaseName ([string](J $j 'external_update_url')) ([string](J $j 'external_crx')) $_.FullName
        }
    }
}

# ================================================================ WalletLink host artefacts
function Get-Sha256([string]$f) {
    try { return (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() } catch { return $null }
}

function Test-HostArtefacts($userName, [string]$userHome) {
    $temp = $(if ($IsWin) { Join-Path $userHome 'AppData\Local\Temp' } else { $null })
    if ($temp -and (Test-Path -LiteralPath $temp)) {
        foreach ($n in 'client_124578.exe', 'd3d11.dll') {
            $f = Join-Path $temp $n
            if (Test-Path -LiteralPath $f) {
                $h = Get-Sha256 $f
                if ($h -and $IOC_Hashes.ContainsKey($h)) { Add-Finding 'CRITICAL' 'WalletLink file' 'Windows' $userName $n "SHA-256 match: $($IOC_Hashes[$h])" $f }
                elseif ($n -eq 'd3d11.dll') { Add-Finding 'HIGH' 'WalletLink file' 'Windows' $userName $n 'd3d11.dll in the user Temp folder (WalletLink side-loading DLL name; the real one lives in System32)' $f }
                else { Add-Finding 'MEDIUM' 'WalletLink file' 'Windows' $userName $n 'File name used by the WalletLink dropper; hash differs' $f }
            }
        }
    }
    $places = @('Downloads', 'Desktop', 'Documents')
    if ($IsWin) { $places += 'AppData\Local\Temp' }
    foreach ($p in $places) {
        $d = Join-Path $userHome $p
        Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)\.(pdf|pfd|doc|docx|xls|xlsx|jpg|png)\.(js|jse|vbs|wsf|hta|cmd|bat)$' -or $_.Name -like 'Fattura-*.js' } | ForEach-Object {
            $h = Get-Sha256 $_.FullName
            if ($h -and $IOC_Hashes.ContainsKey($h)) { Add-Finding 'CRITICAL' 'WalletLink file' $PlatformName $userName $_.Name "SHA-256 match: $($IOC_Hashes[$h])" $_.FullName }
            else { Add-Finding 'HIGH' 'Suspicious script' $PlatformName $userName $_.Name 'Script disguised as a document (double extension, WalletLink lure style)' $_.FullName }
        }
    }
}

function Test-HostsAndDns {
    $root = Get-SysRoot
    $hf = $(if ($IsWin) { Join-Path $root 'Windows\System32\drivers\etc\hosts' } else { Join-Path $root 'etc/hosts' })
    if (Test-Path -LiteralPath $hf) {
        $lines = Get-Content -LiteralPath $hf -ErrorAction SilentlyContinue
        foreach ($l in $lines) {
            if ($l -match '^\s*#') { continue }
            foreach ($d in $IOC_Domains.Keys) { if ($l -match ('(?i)(^|[^a-z0-9.-])([a-z0-9-]+\.)*' + [regex]::Escape($d) + '($|[^a-z0-9-])')) { Add-Finding 'MEDIUM' 'Hosts file' $PlatformName 'Machine' $d "Hosts file entry: $($l.Trim())" $hf } }
        }
    }
    if ($LiveWindows -and (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue)) {
        try {
            foreach ($e in (Get-DnsClientCache -ErrorAction Stop)) {
                $n = [string]$e.Entry
                foreach ($d in $IOC_Domains.Keys) { if ($n -ieq $d -or $n -like "*.$d") { Add-Finding 'CRITICAL' 'DNS cache' 'Windows' 'Machine' $n "Recently resolved WalletLink domain: $($IOC_Domains[$d])" '' } }
                if ($IOC_IPs.ContainsKey([string]$e.Data)) { Add-Finding 'HIGH' 'DNS cache' 'Windows' 'Machine' $n "Resolved to WalletLink IP $($e.Data)" '' }
            }
        }
        catch { $script:Notes.Add('DNS cache not readable') }
    }
}

# ================================================================ log mode
function Search-Logs([string[]]$paths) {
    $files = @()
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p -PathType Container) { $files += Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } }
        elseif (Test-Path -LiteralPath $p) { $files += (Resolve-Path -LiteralPath $p).ProviderPath }
        else { $script:Notes.Add("Log path not found: $p") }
    }
    $rx = @()
    foreach ($d in $IOC_Domains.Keys) { $rx += [pscustomobject]@{ R = [regex]::new('(?<![a-z0-9.-])(?:[a-z0-9-]+\.)*' + [regex]::Escape($d) + '(?![a-z0-9-])', 'IgnoreCase'); Level = 'CRITICAL'; Item = $d; Why = $IOC_Domains[$d] } }
    foreach ($i in $IOC_IPs.Keys) { $rx += [pscustomobject]@{ R = [regex]::new('(?<![\d.])' + [regex]::Escape($i) + '(?![\d])'); Level = 'HIGH'; Item = $i; Why = $IOC_IPs[$i] } }
    foreach ($h in $IOC_Hashes.Keys) { $rx += [pscustomobject]@{ R = [regex]::new('(?<![0-9a-f])' + $h + '(?![0-9a-f])', 'IgnoreCase'); Level = 'CRITICAL'; Item = $h; Why = $IOC_Hashes[$h] } }
    foreach ($s in $IOC_StrongStrings.Keys) { $rx += [pscustomobject]@{ R = [regex]::new([regex]::Escape($s), 'IgnoreCase'); Level = 'CRITICAL'; Item = $s; Why = $IOC_StrongStrings[$s] } }
    foreach ($s in $IOC_WeakStrings.Keys) { $rx += [pscustomobject]@{ R = [regex]::new([regex]::Escape($s), 'IgnoreCase'); Level = 'MEDIUM'; Item = $s; Why = $IOC_WeakStrings[$s] } }
    $pre = [regex]::new('(?i)ext2|cd-nwlins|sport9green|cnd-lin-2026|i5m\.org|cdn2|2\.27\.5\.53|ste_jstest2|gghagmhimhgfeajfdmjkgmmehbokmglg|vn105rkj64|fattura|client_124578|\.pfd\.js|' + (($IOC_Hashes.Keys | ForEach-Object { $_.Substring(0, 16) }) -join '|'))
    $count = 0
    foreach ($f in $files) {
        $count++
        $reader = $null; $fs = $null; $gz = $null
        try {
            $fs = [System.IO.File]::OpenRead($f)
            if ($f -match '\.gz$') { $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress); $reader = New-Object System.IO.StreamReader($gz) }
            else { $reader = New-Object System.IO.StreamReader($fs) }
            $ln = 0
            while ($null -ne ($line = $reader.ReadLine())) {
                $ln++
                if (-not $pre.IsMatch($line)) { continue }
                $dec = $line
                try { $dec = [uri]::UnescapeDataString($line) } catch { }
                foreach ($r in $rx) {
                    if ($r.R.IsMatch($line) -or ($dec -ne $line -and $r.R.IsMatch($dec))) {
                        $snip = $line.Trim()
                        if ($snip.Length -gt 220) { $snip = $snip.Substring(0, 220) + '...' }
                        Add-Finding $r.Level 'Log match' '' '' $r.Item "$($r.Why) | line $ln | $snip" $f
                    }
                }
            }
        }
        catch { $script:Notes.Add("Cannot read log $f ($($_.Exception.Message))") }
        finally { if ($reader) { $reader.Dispose() }; if ($gz) { $gz.Dispose() }; if ($fs) { $fs.Dispose() } }
    }
    return $count
}

# ================================================================ main
function Invoke-Main {
    $started = Get-Date
    Write-Host "Browser Extension Audit $Version  |  Vairav advisory $AdvisoryId  |  read-only" -ForegroundColor Cyan
    if ($AllowList) {
        if (-not (Test-Path -LiteralPath $AllowList)) { Write-Host "Allow list not found: $AllowList" -ForegroundColor Red; return 4 }
        foreach ($l in (Get-Content -LiteralPath $AllowList)) {
            $v = ($l -split '[,;\t]')[0].Trim().Trim('"')
            if ($v -and -not $v.StartsWith('#')) { $script:AllowIds[$v] = $true }
        }
        Write-Host "Allow list: $($script:AllowIds.Count) approved IDs"
    }
    $runHost = (-not $LogPath) -or $HostAndLogs
    $users = @()
    $logFiles = 0
    if ($runHost) {
        if ($RootPath -and -not (Test-Path -LiteralPath $RootPath -PathType Container)) { Write-Host "RootPath not found: $RootPath" -ForegroundColor Red; return 4 }
        Write-Host "Host audit: $PlatformName$(if ($RootPath) { " (offline copy at $RootPath)" })"
        $users = @(Get-UserHomes)
        if (-not $users.Count) { $script:Notes.Add('No user home folders found') }
        foreach ($u in $users) {
            $any = $false
            foreach ($r in (Get-ChromiumRoots $u.Home)) { $any = $true; Get-ChromiumExtensions $u.User $r.Browser $r.Dir }
            foreach ($p in (Get-FirefoxProfiles $u.Home)) { $any = $true; Get-FirefoxExtensions $u.User $p.Dir }
            Get-NativeHostsFiles $u.User $u.Home
            Test-HostArtefacts $u.User $u.Home
            if (-not $any) {
                try { $null = Get-ChildItem -LiteralPath $u.Home -Force -ErrorAction Stop | Select-Object -First 1 }
                catch { $script:Notes.Add("Could not read $($u.Home): run as Administrator/root to audit every user") }
            }
        }
        Get-SystemNativeHostsFiles
        Get-FileExternalExtensions
        Get-JsonPolicies
        if ($LiveWindows) {
            Get-RegistryPolicies
            Get-RegistryNativeHosts
            Get-RegistryExternalExtensions
        }
        elseif ($IsWin) { $script:Notes.Add('Offline Windows layout: registry policies, native messaging host registrations and DNS cache not checked') }
        Test-HostsAndDns

        # link native hosts to extensions
        foreach ($inv in $script:Inventory) {
            $hostsFor = @($script:NativeHostsSeen | Where-Object { $_.Ids -contains $inv.Id })
            if ($hostsFor.Count) {
                $inv.NativeHosts = (($hostsFor | ForEach-Object { $_.Name } | Select-Object -Unique) -join ' ')
                if ($inv.Reasons -notmatch 'allow list|built-in') {
                    $add = $(if ($inv.Source -match 'store|addons\.mozilla') { 10 } else { 20 })
                    $inv.Score += $add
                    $inv.Reasons = (@($inv.Reasons, "Can run a program on the computer through native messaging host $($inv.NativeHosts)") | Where-Object { $_ }) -join '; '
                    $inv.Level = Get-Level $inv.Score
                }
            }
        }
        foreach ($inv in $script:Inventory) {
            if ($LevelRank[$inv.Level] -ge 1) {
                Add-Finding $inv.Level 'Extension' $inv.Browser $inv.User "$($inv.Name) [$($inv.Id)]" "$($inv.Source). $($inv.Reasons)" $inv.Path
            }
        }
    }
    if ($LogPath) {
        $logFiles = Search-Logs $LogPath
        Write-Host "Log search: $logFiles file(s)"
    }

    # ---- output
    $sorted = @($script:Findings | Sort-Object @{ e = { $LevelRank[$_.Level] }; Descending = $true }, Category, Browser, User)
    $counts = [ordered]@{}
    foreach ($l in 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW') { $counts[$l] = @($sorted | Where-Object { $_.Level -eq $l }).Count }
    if ($runHost) {
        Write-Host ''
        $byBrowser = $script:Inventory | Group-Object Browser | ForEach-Object { "$($_.Name): $($_.Count)" }
        Write-Host ("Extensions found: {0} ({1}) in {2} user folder(s)" -f $script:Inventory.Count, ($byBrowser -join ', '), $users.Count)
        $show = $(if ($ShowAll) { $script:Inventory } else { $script:Inventory | Where-Object { $LevelRank[$_.Level] -ge 2 } })
        if (@($show).Count) {
            $show | Sort-Object @{ e = { $_.Score }; Descending = $true } | Format-Table -AutoSize -Wrap Level, Browser, User, Profile, Name, Id, Source, Enabled | Out-String -Width 220 | Write-Host
        }
        $posture = @($script:PolicyPosture | Where-Object { $_.BlockAllByDefault })
        if ($posture.Count) { Write-Host ('Allowlist-only policy (block all by default) found for: ' + (($posture | ForEach-Object { $_.Browser } | Select-Object -Unique) -join ', ')) -ForegroundColor Green }
        else { Write-Host 'No "block all extensions except approved ones" policy found (ExtensionInstallBlocklist = *). Consider one.' -ForegroundColor Yellow }
    }
    Write-Host ''
    Write-Host ("Findings: CRITICAL {0}  HIGH {1}  MEDIUM {2}  LOW {3}" -f $counts.CRITICAL, $counts.HIGH, $counts.MEDIUM, $counts.LOW)
    foreach ($f in ($sorted | Where-Object { $LevelRank[$_.Level] -ge 2 })) {
        $c = $(switch ($f.Level) { 'CRITICAL' { 'Red' } 'HIGH' { 'Red' } default { 'Yellow' } })
        $who = (@($f.Browser, $f.User, $f.Item) | Where-Object { $_ }) -join ' | '
        Write-Host ("[{0}] {1}: {2}" -f $f.Level, $f.Category, $who) -ForegroundColor $c
        Write-Host ("        {0}" -f $f.Detail)
        if ($f.Path) { Write-Host ("        {0}" -f $f.Path) }
    }
    foreach ($n in ($script:Notes | Select-Object -Unique)) { Write-Host "Note: $n" -ForegroundColor DarkYellow }

    $exit = 0
    if ($counts.CRITICAL + $counts.HIGH -gt 0) { $exit = 3 } elseif ($counts.MEDIUM -gt 0) { $exit = 2 }
    $verdict = @{ 0 = 'Nothing notable found'; 2 = 'Review the MEDIUM findings'; 3 = 'HIGH or CRITICAL findings: investigate, and treat known WalletLink indicators as an incident' }[$exit]
    Write-Host ''
    Write-Host "Result: $verdict (exit $exit)" -ForegroundColor $(if ($exit -eq 3) { 'Red' } elseif ($exit -eq 2) { 'Yellow' } else { 'Green' })

    if ($OutDir) {
        try {
            if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
            $script:Inventory | Sort-Object @{ e = { $_.Score }; Descending = $true } | Export-Csv -LiteralPath (Join-Path $OutDir 'extensions.csv') -NoTypeInformation -Encoding UTF8
            $sorted | Export-Csv -LiteralPath (Join-Path $OutDir 'findings.csv') -NoTypeInformation -Encoding UTF8
            $summary = [ordered]@{
                tool = 'Browser-Extension-Audit'; version = $Version; advisory = $AdvisoryId
                computer = $(if ($RootPath) { "offline:$RootPath" } else { [Environment]::MachineName }); platform = $PlatformName
                started = $started.ToString('o'); finished = (Get-Date).ToString('o')
                users = $users.Count; extensions = $script:Inventory.Count; log_files = $logFiles
                findings = $counts; exit_code = $exit; verdict = $verdict
                allowlist_only_policy = @($script:PolicyPosture | Where-Object { $_.BlockAllByDefault } | ForEach-Object { $_.Browser } | Select-Object -Unique)
                notes = @($script:Notes | Select-Object -Unique)
            }
            ($summary | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath (Join-Path $OutDir 'summary.json') -Encoding UTF8
            Write-Host "Reports written to $OutDir (extensions.csv, findings.csv, summary.json)"
        }
        catch { Write-Host "Could not write reports: $($_.Exception.Message)" -ForegroundColor Red; return 4 }
    }
    return $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    try { $code = Invoke-Main | Select-Object -Last 1 }
    catch { Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red; Write-Host $_.ScriptStackTrace; $code = 4 }
    exit $code
}
