@echo off
rem bunker installer for the Windows command prompt:
rem
rem   curl -fsSL https://raw.githubusercontent.com/wj1918/bunker/main/install.cmd -o install.cmd && install.cmd && del install.cmd
rem   install.cmd 0.2.0      pin a version (default: latest)
rem
rem It runs install.ps1 (the PowerShell installer) in a new PowerShell, which
rem downloads the signed bunker.exe, verifies it, installs it to
rem %LOCALAPPDATA%\Programs\Bunker and adds that to your user PATH. The same
rem environment variables apply (BUNKER_VERSION, BUNKER_BASE_URL, ...). With
rem BUNKER_BASE_URL set, install.ps1 is fetched from that mirror too.
setlocal
if not "%~1"=="" set "BUNKER_VERSION=%~1"
set "BUNKER_PS1=https://raw.githubusercontent.com/wj1918/bunker/main/install.ps1"
if defined BUNKER_BASE_URL set "BUNKER_PS1=%BUNKER_BASE_URL%/install.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; irm $env:BUNKER_PS1 | iex; if ($global:BunkerInstallFailed) { exit 1 }"
if errorlevel 1 (
  echo bunker: install failed 1>&2
  exit /b 1
)
endlocal
exit /b 0
