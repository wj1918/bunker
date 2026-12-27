@echo off
rem bunker installer for the Windows command prompt:
rem
rem   curl --ssl-revoke-best-effort -fsSL https://raw.githubusercontent.com/wj1918/bunker/main/install.cmd -o install.cmd && install.cmd && del install.cmd
rem   install.cmd 0.2.0      pin a version (default: latest)
rem
rem No PowerShell: only what Windows 10 1803 and later ship. curl.exe downloads
rem the release zip and SHA256SUMS.txt (it uses HTTPS_PROXY / HTTP_PROXY),
rem certutil checks the zip's SHA-256 and tar unpacks it. bunker.exe goes to
rem %LOCALAPPDATA%\Programs\Bunker and, with no config yet, `bunker init` writes
rem %USERPROFILE%\.bunker\config.yaml. Your PATH is never changed: run bunker.exe
rem by its full path, or add the folder to PATH yourself.
rem The command prompt can't check an Authenticode signature: the zip is
rem trusted on its SHA-256 from the release. install.ps1 checks the signature too.
rem
rem --ssl-revoke-best-effort: where a proxy is the only way out, Windows can't
rem reach the servers it asks whether a certificate was revoked, and curl fails
rem with CRYPT_E_REVOCATION_OFFLINE. Best effort tolerates an unreachable
rem revocation server, as browsers do, but still rejects a certificate known to
rem be revoked. The downloads below retry that way only on that error.
rem
rem Env: BUNKER_REPO (default wj1918/bunker), BUNKER_VERSION, BUNKER_BASE_URL
rem      (a mirror holding the zip and SHA256SUMS.txt), BUNKER_INSTALL_DIR,
rem      BUNKER_CONFIG, BUNKER_NO_INIT=1.
setlocal EnableExtensions DisableDelayedExpansion

rem ---- version: latest, or X.Y.Z / vX.Y.Z (-suffix allowed) ----
set "B_TARGET=%~1"
if "%B_TARGET%"=="" set "B_TARGET=%BUNKER_VERSION%"
if "%B_TARGET%"=="" set "B_TARGET=latest"
if /i "%B_TARGET%"=="latest" goto :target_ok
rem Any character outside this set leaves a token, and is refused before the
rem value reaches a command line.
for /f "delims=0123456789.-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" %%c in ("%B_TARGET%") do goto :bad_target
echo %B_TARGET%| findstr /r /x /c:"v*[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*" /c:"v*[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*-[0-9a-zA-Z.]*" >nul
if errorlevel 1 goto :bad_target
goto :target_ok
:bad_target
echo Usage: install.cmd [latest^|VERSION]   e.g. install.cmd 0.2.0 1>&2
exit /b 1
:target_ok

rem ---- platform: the release has one Windows build, x86_64 ----
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" goto :arch_ok
if /i "%PROCESSOR_ARCHITEW6432%"=="AMD64" goto :arch_ok
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" goto :arch_arm
if /i "%PROCESSOR_ARCHITEW6432%"=="ARM64" goto :arch_arm
echo bunker: 64-bit Windows is required; only x86_64 is published 1>&2
exit /b 1
:arch_arm
echo bunker: note: this is ARM64 Windows; the x86_64 build runs under emulation
:arch_ok

for %%t in (curl.exe certutil.exe tar.exe) do (
  where %%t >nul 2>&1 || (echo bunker: %%t is required ^(Windows 10 1803 or later^) 1>&2 & exit /b 1)
)

rem ---- where from, where to ----
set "B_REPO=%BUNKER_REPO%"
if "%B_REPO%"=="" set "B_REPO=wj1918/bunker"
set "B_TAG=%B_TARGET%"
if /i not "%B_TAG:~0,1%"=="v" set "B_TAG=v%B_TAG%"
if /i "%B_TARGET%"=="latest" (set "B_BASE=https://github.com/%B_REPO%/releases/latest/download") else (set "B_BASE=https://github.com/%B_REPO%/releases/download/%B_TAG%")
if defined BUNKER_BASE_URL set "B_BASE=%BUNKER_BASE_URL%"
if "%B_BASE:~-1%"=="/" set "B_BASE=%B_BASE:~0,-1%"
set "B_DIR=%BUNKER_INSTALL_DIR%"
if "%B_DIR%"=="" set "B_DIR=%LOCALAPPDATA%\Programs\Bunker"
if "%B_DIR:~-1%"=="\" set "B_DIR=%B_DIR:~0,-1%"
set "B_DEST=%B_DIR%\bunker.exe"
set "B_TMP=%TEMP%\bunker-install-%RANDOM%%RANDOM%"
mkdir "%B_TMP%" || exit /b 1

rem ---- checksums: the asset name carries the version, so read it from there ----
echo bunker: fetching checksums from %B_REPO% (%B_TARGET%) ...
call :download "%B_BASE%/SHA256SUMS.txt" "%B_TMP%\SHA256SUMS.txt" || goto :fail
set "B_HASH="
set "B_ZIP="
for /f "usebackq tokens=1,2" %%a in (`findstr /r /c:"bunker-.*-x86_64-pc-windows-msvc\.zip" "%B_TMP%\SHA256SUMS.txt"`) do (
  if not defined B_ZIP (
    set "B_HASH=%%a"
    set "B_ZIP=%%b"
  )
)
if not defined B_ZIP (
  echo bunker: no Windows x86_64 zip listed in SHA256SUMS.txt; is a Windows build published for this release? 1>&2
  goto :fail
)
if "%B_ZIP:~0,1%"=="*" set "B_ZIP=%B_ZIP:~1%"
rem The name goes into a URL and a path, the hash into a comparison: both
rem must be what a release writes, nothing a mirror could slip in.
for /f "delims=0123456789.-_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" %%c in ("%B_ZIP%") do goto :bad_sums
for /f "delims=0123456789abcdefABCDEF" %%c in ("%B_HASH%") do goto :bad_sums
if "%B_HASH:~63,1%"=="" goto :bad_sums
if not "%B_HASH:~64,1%"=="" goto :bad_sums
goto :sums_ok
:bad_sums
echo bunker: SHA256SUMS.txt has an unexpected Windows zip line; not installing 1>&2
goto :fail
:sums_ok

echo bunker: downloading %B_ZIP% ...
call :download "%B_BASE%/%B_ZIP%" "%B_TMP%\%B_ZIP%" || goto :fail

echo bunker: verifying SHA-256 ...
set "B_GOT="
for /f "skip=1 delims=" %%h in ('certutil -hashfile "%B_TMP%\%B_ZIP%" SHA256') do (
  if not defined B_GOT set "B_GOT=%%h"
)
rem Older certutil prints the hash with a space between the bytes.
if defined B_GOT set "B_GOT=%B_GOT: =%"
if /i not "%B_GOT%"=="%B_HASH%" (
  echo bunker: checksum verification FAILED for %B_ZIP% ^(expected %B_HASH%, got %B_GOT%^); not installing 1>&2
  goto :fail
)

mkdir "%B_TMP%\unzip"
tar -xf "%B_TMP%\%B_ZIP%" -C "%B_TMP%\unzip" || (echo bunker: could not unpack %B_ZIP% 1>&2 & goto :fail)
set "B_EXE="
for /r "%B_TMP%\unzip" %%f in (bunker.exe) do if exist "%%f" set "B_EXE=%%f"
if not defined B_EXE (
  echo bunker: %B_ZIP% has no bunker.exe 1>&2
  goto :fail
)

rem ---- install: replace bunker.exe; Windows refuses while that copy runs ----
if not exist "%B_DIR%" mkdir "%B_DIR%" || goto :fail
copy /y "%B_EXE%" "%B_DEST%" >nul 2>&1
if errorlevel 1 (
  echo bunker: could not write %B_DEST%; if that bunker.exe is running, stop it and run the installer again 1>&2
  goto :fail
)
echo bunker: installed %B_DEST%
"%B_DEST%" --version
rd /s /q "%B_TMP%" >nul 2>&1

rem ---- PATH is left alone. Say how `bunker` resolves now. ----
rem Another bunker.exe on PATH (Scoop, winget) runs when you type `bunker`.
set "B_FIRST="
for /f "delims=" %%w in ('where bunker.exe 2^>nul') do if not defined B_FIRST set "B_FIRST=%%w"
if defined B_FIRST if /i not "%B_FIRST%"=="%B_DEST%" echo bunker: note: 'bunker' runs %B_FIRST%, not this copy; call "%B_DEST%" directly

rem Plain `bunker` if PATH already finds this copy, else the full path, quoted.
set "B_ONPATH="
if /i "%B_FIRST%"=="%B_DEST%" set "B_ONPATH=1"
if defined B_ONPATH (set "B_RUN=bunker") else (set B_RUN="%B_DEST%")

rem ---- config: write one if there is none; never touch an existing one ----
rem A normal user gets the DNS server off (--no-dns): binding port 53 needs
rem an administrator. `lan` first; with no single LAN interface, `loopback`.
set "B_CONF=%BUNKER_CONFIG%"
if "%B_CONF%"=="" set "B_CONF=%USERPROFILE%\.bunker\config.yaml"
set "B_CARG="
if defined BUNKER_CONFIG set B_CARG=-c "%BUNKER_CONFIG%"
set "B_MADE="
set "B_DNSARG=--no-dns"
if exist "%B_CONF%" (
  echo bunker: keeping your config %B_CONF%
  goto :config_done
)
if "%BUNKER_NO_INIT%"=="1" (
  echo bunker: no config written ^(BUNKER_NO_INIT=1^)
  goto :config_done
)
net session >nul 2>&1 && set "B_DNSARG="
for %%m in (lan loopback) do (
  if not defined B_MADE (
    "%B_DEST%" init %%m %B_DNSARG% %B_CARG% >nul 2>&1 && set "B_MADE=%%m"
  )
)
if not defined B_MADE (
  echo bunker: warning: could not write a config; write one yourself ^(below^)
  goto :config_done
)
if defined B_DNSARG (echo bunker: wrote %B_CONF% ^(%B_MADE%, DNS server off: not administrator^)) else (echo bunker: wrote %B_CONF% ^(%B_MADE%, DNS server on: administrator^))
:config_done

echo(
if not defined B_ONPATH echo PATH was not changed. To type plain 'bunker', add %B_DIR% to your PATH yourself.
if not exist "%B_CONF%" echo Config:    %B_RUN% init lan %B_CARG%          # write %B_CONF% (loopback^|lan^|custom)
if defined B_MADE if defined B_DNSARG echo DNS:       off; to serve DNS too, set dns.enabled: true in %B_CONF%
echo Check it:  %B_RUN% dryrun %B_CARG%
echo Firewall:  %B_RUN% firewall add %B_CARG%      # to serve the LAN (one UAC prompt)
echo Run it:    %B_RUN% %B_CARG%                   # runs %B_CONF%
echo At login:  %B_RUN% startup add %B_CARG%

endlocal
exit /b 0

:fail
if defined B_TMP rd /s /q "%B_TMP%" >nul 2>&1
echo bunker: install failed 1>&2
exit /b 1

rem ==========================================================================

rem :download URL FILE - curl.exe, then once more with best-effort revocation
rem checking if, and only if, the first try failed on CRYPT_E_NO_REVOCATION_CHECK
rem (0x80092012) or CRYPT_E_REVOCATION_OFFLINE (0x80092013).
:download
curl.exe -fsSL "%~1" -o "%~2" 2>"%~2.err"
if not errorlevel 1 goto :download_ok
findstr /i /c:"0x80092012" /c:"0x80092013" "%~2.err" >nul
if errorlevel 1 goto :download_failed
echo bunker: this network blocks certificate revocation checks; retrying with best-effort checking ... 1>&2
curl.exe -fsSL --ssl-revoke-best-effort "%~1" -o "%~2"
if errorlevel 1 goto :download_failed
:download_ok
del "%~2.err" >nul 2>&1
exit /b 0
:download_failed
type "%~2.err" 1>&2
del "%~2.err" >nul 2>&1
del "%~2" >nul 2>&1
echo bunker: download failed: %~1 1>&2
exit /b 1
