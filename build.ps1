# Builds Side Deck. Needs only Inno Setup 6; the C# compiler is part of Windows.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1         compile, test, make the installer
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Dev    only compile, to build\VolumeMixer.exe
#
# release\  what to send: SideDeckSetup.exe and its checksum
# build\    everything else: the bare EXE, the tests, and an installer for a separate test copy
param([switch]$Dev)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-Compile([string]$Out, [string[]]$Options) {
  # Everything in web\ goes into the EXE.
  $resources = Get-ChildItem web -File | ForEach-Object { "/resource:$($_.FullName),$($_.Name)" }
  & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /warn:4 /warnaserror+ /optimize+ /platform:anycpu `
    "/out:$Out" /win32icon:web\app_icon.ico /r:System.Web.Extensions.dll /r:System.Drawing.dll /r:System.Xml.dll `
    $resources $Options
  if ($LASTEXITCODE) { throw "Compiling $Out failed" }
}

$odd = Get-ChildItem web -Recurse -File -Force | Where-Object { $_.Extension -notin '.html', '.json', '.png', '.ico' }
if ($odd) { $odd.FullName; throw 'Unexpected file in web\, which ships in the EXE - refusing to build.' }

Write-Host '== Compile ==' -ForegroundColor Cyan
New-Item -ItemType Directory -Force build, release | Out-Null
Invoke-Compile build\VolumeMixer.exe '/target:winexe', '/main:VolumeMixer.Program', 'src\*.cs'
if ($Dev) { return }
Invoke-Compile build\Tests.exe '/target:exe', '/main:VolumeMixer.Tests', 'src\*.cs', 'tests\*.cs'

Write-Host '== Tests ==' -ForegroundColor Cyan
& .\build\Tests.exe
if ($LASTEXITCODE) { throw 'Tests failed - not packaging.' }

Write-Host '== Installers ==' -ForegroundColor Cyan
$iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe" |
  Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 (ISCC.exe) not found.' }
$version = [Diagnostics.FileVersionInfo]::GetVersionInfo("$PSScriptRoot\build\VolumeMixer.exe").FileVersion -replace '\.\d+$'
$jobs = @('/Q', "/DAppVersion=$version", 'installer\VolumeMixer.iss'), @('/Q', "/DAppVersion=$version", '/DTESTMODE=1', 'installer\VolumeMixer.iss') | ForEach-Object {
  $p = Start-Process $iscc -ArgumentList $_ -PassThru -NoNewWindow
  $null = $p.Handle          # keep the handle so ExitCode is readable after exit
  $p
}
foreach ($p in $jobs) { $p.WaitForExit(); if ($p.ExitCode) { throw "Inno Setup failed ($($p.ExitCode))" } }

$sum = (Get-FileHash release\SideDeckSetup.exe -Algorithm SHA256).Hash.ToLower()
[IO.File]::WriteAllText("$PSScriptRoot\release\SHA256SUMS.txt", "$sum  SideDeckSetup.exe`n")
Write-Host "`nReady to send: release\SideDeckSetup.exe (version $version)`nSHA-256 $sum" -ForegroundColor Green
