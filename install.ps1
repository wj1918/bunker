# bunker installer for Windows: download the signed bunker.exe and put it on your PATH.
#
#   irm https://raw.githubusercontent.com/wj1918/bunker/main/install.ps1 | iex
#
# Pin a version (default: latest) or install from your own mirror:
#
#   $env:BUNKER_VERSION = '0.2.0'; irm .../install.ps1 | iex
#   $env:BUNKER_BASE_URL = 'http://host:port'; irm http://host:port/install.ps1 | iex
#
# Downloads are made by curl.exe when Windows has it (10 1803 and later): it
# uses HTTPS_PROXY / HTTP_PROXY, which PowerShell's own downloads ignore, and
# retries once with best-effort revocation checking when the network blocks
# revocation checks (CRYPT_E_REVOCATION_OFFLINE, common behind a proxy).
# Without curl.exe, Invoke-WebRequest is used.
#
# Downloads the release zip, verifies its SHA-256 against SHA256SUMS.txt and
# the Authenticode signature of bunker.exe, and installs it to
# %LOCALAPPDATA%\Programs\Bunker, which it adds to your user PATH. No
# administrator rights needed.
#
# If you have no config yet, it writes %USERPROFILE%\.bunker\config.yaml with
# `bunker init lan` (or `loopback` when there is no single LAN interface). As
# a normal user the DNS server is written off (--no-dns); from an elevated
# (administrator) PowerShell it is on, as with winget. An existing config is
# never touched.
#
# Env: BUNKER_REPO (default wj1918/bunker), BUNKER_VERSION, BUNKER_BASE_URL,
#      BUNKER_INSTALL_DIR, BUNKER_NO_MODIFY_PATH=1 (leave PATH alone),
#      BUNKER_CONFIG (write the config there), BUNKER_NO_INIT=1 (write none).
# Works in Windows PowerShell 5.1 and PowerShell 7.
#
# Everything runs inside a function and reports errors with throw, never exit:
# `irm | iex` runs in your own PowerShell window, and exit would close it.

function Install-Bunker {
    [CmdletBinding()]
    param(
        [string]$Version = $env:BUNKER_VERSION,
        [string]$Repo = $env:BUNKER_REPO,
        [string]$BaseUrl = $env:BUNKER_BASE_URL,
        [string]$InstallDir = $env:BUNKER_INSTALL_DIR,
        [switch]$NoModifyPath = ($env:BUNKER_NO_MODIFY_PATH -eq '1'),
        [string]$ConfigPath = $env:BUNKER_CONFIG,
        [switch]$NoInit = ($env:BUNKER_NO_INIT -eq '1')
    )
    $ErrorActionPreference = 'Stop'
    # Invoke-WebRequest's progress bar makes Windows PowerShell 5.1 downloads crawl.
    $ProgressPreference = 'SilentlyContinue'
    if (-not $Version) { $Version = 'latest' }
    if (-not $Repo) { $Repo = 'wj1918/bunker' }
    if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\Bunker' }
    $Sums = 'SHA256SUMS.txt'

    function Say([string]$m) { Write-Host "bunker: $m" }

    # Download $Url to $OutFile; throws with the reason on failure. curl.exe
    # is named in full: in Windows PowerShell 5.1, `curl` is an alias of
    # Invoke-WebRequest.
    $curl = Get-Command curl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    function Save-Url([string]$Url, [string]$OutFile) {
        if (-not $curl) {
            Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
            return
        }
        # curl reports on stderr, which 5.1 turns into a fatal error under Stop.
        $ErrorActionPreference = 'Continue'
        $err = & $curl.Source -fsSL $Url -o $OutFile 2>&1 | ForEach-Object { "$_" } | Out-String
        $rc = $LASTEXITCODE
        # CRYPT_E_NO_REVOCATION_CHECK / CRYPT_E_REVOCATION_OFFLINE: the network
        # blocks revocation checks. Best effort still rejects a certificate
        # known to be revoked; it only tolerates an unreachable server.
        if ($rc -ne 0 -and $err -match '0x8009201[23]') {
            Say 'this network blocks certificate revocation checks; retrying with best-effort checking ...'
            $err2 = & $curl.Source -fsSL --ssl-revoke-best-effort $Url -o $OutFile 2>&1 | ForEach-Object { "$_" } | Out-String
            $rc = $LASTEXITCODE
            if ($rc -ne 0) { $err = $err.Trim() + ' / ' + $err2.Trim() }
        }
        $ErrorActionPreference = 'Stop'
        if ($rc -ne 0) {
            Remove-Item -Force -Path $OutFile -ErrorAction SilentlyContinue
            throw "curl exit $rc`: $($err.Trim())"
        }
    }

    # ---- platform: the release has one Windows build, x86_64 ----
    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'bunker-install: this installer is for Windows; on Linux use install.sh' }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'bunker-install: 64-bit Windows is required (only x86_64 is published)' }
    $arch = $env:PROCESSOR_ARCHITEW6432; if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    if ($arch -eq 'ARM64') { Say 'note: this is ARM64 Windows; the x86_64 build runs under emulation' }

    # Windows PowerShell 5.1 may default to TLS 1.0, which GitHub refuses.
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

    # ---- release URL (BaseUrl overrides it, e.g. a local test mirror) ----
    if ($BaseUrl) { $base = $BaseUrl.TrimEnd('/') }
    elseif ($Version -eq 'latest') { $base = "https://github.com/$Repo/releases/latest/download" }
    else {
        $tag = if ($Version.StartsWith('v')) { $Version } else { "v$Version" }
        $base = "https://github.com/$Repo/releases/download/$tag"
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('bunker-install-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        # The asset name carries the version (bunker-vX.Y.Z-x86_64-pc-windows-msvc.zip),
        # so read it from the checksum file rather than guessing it.
        Say "fetching checksums from $Repo ($Version) ..."
        $sumsFile = Join-Path $tmp $Sums
        try { Save-Url "$base/$Sums" $sumsFile }
        catch { throw "bunker-install: download failed: $base/$Sums ($($_.Exception.Message))" }
        $sumsText = [IO.File]::ReadAllText($sumsFile)

        $entry = $null
        foreach ($line in ($sumsText -split "`r?`n")) {
            if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(bunker-\S*-x86_64-pc-windows-msvc\.zip)\s*$') {
                $entry = [pscustomobject]@{ Hash = $Matches[1].ToUpperInvariant(); Name = $Matches[2] }
                break
            }
        }
        if (-not $entry) { throw "bunker-install: no Windows x86_64 zip listed in $Sums; is a Windows build published for this release?" }

        $zip = Join-Path $tmp $entry.Name
        Say "downloading $($entry.Name) ..."
        try { Save-Url "$base/$($entry.Name)" $zip }
        catch { throw "bunker-install: download failed: $base/$($entry.Name) ($($_.Exception.Message))" }

        Say 'verifying SHA-256 ...'
        $got = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToUpperInvariant()
        if ($got -ne $entry.Hash) { throw "bunker-install: checksum verification FAILED for $($entry.Name) (expected $($entry.Hash), got $got); not installing" }

        $unz = Join-Path $tmp 'unzip'
        Expand-Archive -Path $zip -DestinationPath $unz -Force
        $exe = Get-ChildItem -Path $unz -Recurse -Filter bunker.exe | Select-Object -First 1
        if (-not $exe) { throw "bunker-install: $($entry.Name) has no bunker.exe" }

        # Release builds are signed (Azure Trusted Signing). A broken signature
        # means the file was changed; no signature at all is a local or test build.
        $sig = Get-AuthenticodeSignature -FilePath $exe.FullName
        switch ($sig.Status) {
            'Valid' { Say "signature OK: $($sig.SignerCertificate.Subject)" }
            'NotSigned' { Say 'warning: bunker.exe is not signed (a local or test build?)' }
            default { throw "bunker-install: bunker.exe signature is $($sig.Status): $($sig.StatusMessage); not installing" }
        }

        # ---- install: replace bunker.exe, unless that copy is running ----
        $dest = Join-Path $InstallDir 'bunker.exe'
        $running = Get-Process -Name bunker -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -and ($_.Path -ieq $dest) }
        if ($running) { throw "bunker-install: $dest is running (PID $(($running | ForEach-Object Id) -join ', ')); stop it first, then run the installer again" }
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Copy-Item -Path $exe.FullName -Destination $dest -Force
        Say "installed $dest"
        try { & $dest --version } catch { }
    }
    finally {
        Remove-Item -Recurse -Force -Path $tmp -ErrorAction SilentlyContinue
    }

    # ---- PATH: add the folder to the user PATH (registry) and this window ----
    # The registry value is read raw and written back as REG_EXPAND_SZ:
    # [Environment]::GetEnvironmentVariable('Path','User') expands entries like
    # %USERPROFILE%\..., and writing that back would expand them for good.
    $norm = { param($p) [Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') }
    $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $userPath = [string]$envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $inUser = @($userPath -split ';' | Where-Object { $_ } | ForEach-Object { & $norm $_ }) -icontains (& $norm $InstallDir)
        if ($NoModifyPath) {
            if (-not $inUser) { Say "note: $InstallDir is not on your PATH (BUNKER_NO_MODIFY_PATH=1, so it was left alone)" }
        } elseif (-not $inUser) {
            $new = if ($userPath) { $userPath.TrimEnd(';') + ';' + $InstallDir } else { $InstallDir }
            $envKey.SetValue('Path', $new, [Microsoft.Win32.RegistryValueKind]::ExpandString)
            # Setting (and clearing) any user variable this way broadcasts
            # WM_SETTINGCHANGE, so terminals opened from now on see the new PATH.
            [Environment]::SetEnvironmentVariable('BUNKER_INSTALL_PATH_CHANGED', '1', 'User')
            [Environment]::SetEnvironmentVariable('BUNKER_INSTALL_PATH_CHANGED', $null, 'User')
            Say "added $InstallDir to your user PATH (new terminals pick it up)"
        }
    } finally { $envKey.Close() }
    if (-not $NoModifyPath -and -not (@($env:Path -split ';' | ForEach-Object { & $norm $_ }) -icontains (& $norm $InstallDir))) {
        $env:Path = $env:Path.TrimEnd(';') + ';' + $InstallDir
    }

    # Another bunker.exe earlier on PATH (Scoop, winget) would run instead.
    $first = Get-Command bunker.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($first -and ($first.Source -ine $dest)) { Say "note: 'bunker' runs $($first.Source) first; remove that copy or call $dest directly" }

    # Plain `bunker` once it is on PATH: that reads the same in PowerShell and
    # cmd. Otherwise the full path, in the form for the shell we run in.
    $onPath = $first -and ($first.Source -ieq $dest)
    $run = if ($onPath -or (-not $NoModifyPath)) { 'bunker' } else { "& '$dest'" }

    # ---- config: write one if there is none; never touch an existing one ----
    # A normal user gets the DNS server switched off (--no-dns); an elevated
    # administrator gets it on, as a winget install does. `lan` first; on a
    # machine with no single LAN interface, `loopback`.
    $conf = if ($ConfigPath) { $ConfigPath } else { Join-Path $env:USERPROFILE '.bunker\config.yaml' }
    # [string[]]: an `if` unwraps a one-item array to a string, and splatting
    # a string passes it one character at a time.
    [string[]]$cArg = if ($ConfigPath) { '-c', $ConfigPath } else { @() }
    $made = $null
    if (Test-Path $conf) {
        Say "keeping your config $conf"
    } elseif ($NoInit) {
        Say "no config written (BUNKER_NO_INIT=1)"
    } else {
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
        [string[]]$dnsArg = if ($admin) { @() } else { '--no-dns' }
        $out = ''
        foreach ($mode in 'lan', 'loopback') {
            # `bunker init` reports on stderr, which 5.1 turns into a fatal
            # error under Stop.
            $ErrorActionPreference = 'Continue'
            $out = & $dest init $mode @dnsArg @cArg 2>&1 | ForEach-Object { "$_" } | Out-String
            $rc = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            if ($rc -eq 0) { $made = $mode; break }
        }
        if ($made) {
            $how = if ($admin) { 'DNS server on (administrator)' } else { 'DNS server off: not administrator' }
            Say "wrote $conf ($made, $how)"
        } else {
            Say "warning: could not write a config, so write one yourself (below). bunker said: $(($out.Trim() -split "`r?`n")[0])"
        }
    }

    Write-Host ''
    if ($run -eq 'bunker') { Write-Host "bunker.exe is $dest; if 'bunker' is not found, open a new terminal." }
    $cs = if ($ConfigPath) { " -c `"$ConfigPath`"" } else { '' }
    if (-not (Test-Path $conf)) { Write-Host "Config:    $run init lan$cs          # write $conf (loopback|lan|custom)" }
    elseif ($made -and $dnsArg) { Write-Host "DNS:       off; to serve DNS too, set dns.enabled: true in $conf" }
    Write-Host "Check it:  $run dryrun$cs"
    Write-Host "Firewall:  $run firewall add$cs      # to serve the LAN (one UAC prompt)"
    Write-Host "Run it:    $run$cs                   # runs $conf"
    Write-Host "At login:  $run startup add$cs"
}

# One clear line on failure instead of PowerShell's error record. A caller can
# read $global:BunkerInstallFailed for an exit code; here, an exit would close
# your window.
$global:BunkerInstallFailed = $false
try { Install-Bunker }
catch {
    $global:BunkerInstallFailed = $true
    Write-Host ($_.Exception.Message) -ForegroundColor Red
}
