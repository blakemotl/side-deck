# Publishes a new version. Run it in a normal terminal, with 1Password unlocked.
#
#   .\release.ps1 -NewKey            once: makes the update key and stores it in 1Password
#   .\release.ps1 2.1.0              sets the version, tags it and pushes; GitHub then builds the installer
#   .\release.ps1 2.1.0 -Publish     signs GitHub's installer; from then on PCs offer the update
#
# Try GitHub's installer on this PC before -Publish: that signature is what PCs trust.
# Losing the key means existing installs can't be updated any more, only reinstalled by hand.
param([string]$Version, [switch]$Publish, [switch]$NewKey)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$keyName = 'Side Deck update key'
$source = "$PSScriptRoot\src\Update.cs"
$program = "$PSScriptRoot\src\Program.cs"

function Read-Setting($Name) { [regex]::Match([IO.File]::ReadAllText($source), "$Name = `"([^`"]*)`"").Groups[1].Value }
function Invoke-Git { & git $args; if ($LASTEXITCODE) { throw "git $($args[0]) failed" } }
function Open-Key($Blob, $Format) { New-Object Security.Cryptography.ECDsaCng ([Security.Cryptography.CngKey]::Import($Blob, $Format)) }
$publicFormat = [Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob
$privateFormat = [Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob

if ($NewKey) {
  if (Read-Setting PublicKey) { throw 'There already is an update key. Installs that trust it would stop accepting updates.' }
  $options = New-Object Security.Cryptography.CngKeyCreationParameters
  $options.ExportPolicy = 'AllowPlaintextExport'
  $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $options)   # memory only
  "-----BEGIN PRIVATE KEY-----`n$([Convert]::ToBase64String($key.Export($privateFormat)))`n-----END PRIVATE KEY-----" |
    op document create - --title $keyName --file-name side-deck-update-key.pem | Out-Null
  if ($LASTEXITCODE) { throw '1Password did not store the key, so nothing was changed.' }
  $public = [Convert]::ToBase64String($key.Export($publicFormat))
  [IO.File]::WriteAllText($source, [IO.File]::ReadAllText($source).Replace('PublicKey = ""', "PublicKey = `"$public`""))
  Write-Host "Stored in 1Password as '$keyName'. The public half is now in src\Update.cs: commit that change." -ForegroundColor Green
  return
}

if ($Version -notmatch '^\d{1,4}\.\d{1,4}\.\d{1,4}$') { throw 'Give a version such as 2.1.0' }
$repository = Read-Setting Repository
$public = Read-Setting PublicKey
if (-not $repository -or -not $public) { throw 'Set Repository in src\Update.cs and run .\release.ps1 -NewKey first.' }
if (git status --porcelain) { throw 'Commit your changes first.' }
if ((git branch --show-current) -ne 'main') { throw 'Switch to the main branch first.' }

if (-not $Publish) {
  if (git tag --list "v$Version") { throw "v$Version already exists." }
  $text = [IO.File]::ReadAllText($program)
  [IO.File]::WriteAllText($program, ($text -replace '(Assembly(File)?Version)\("[\d.]+"\)', "`$1(`"$Version.0`")"))
  if (git status --porcelain) { Invoke-Git commit --all --message "Version $Version" }
  Invoke-Git tag --annotate "v$Version" --message "Version $Version"
  Invoke-Git push origin main "v$Version"
  Write-Host "Pushed. GitHub takes a few minutes: https://github.com/$repository/actions" -ForegroundColor Green
  Write-Host "Then install https://github.com/$repository/releases/download/v$Version/SideDeckSetup.exe here, try it, and run: .\release.ps1 $Version -Publish"
  return
}

$installer = Join-Path ([IO.Path]::GetTempPath()) "SideDeckSetup-$([guid]::NewGuid().ToString('N')).exe"
try {
  Invoke-WebRequest "https://github.com/$repository/releases/download/v$Version/SideDeckSetup.exe" -OutFile $installer -UseBasicParsing
  $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($installer)
  $built = "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart)"
  if ($built -ne $Version) { throw "That installer says it is version $built." }
  $size = (Get-Item $installer).Length
  $sha256 = (Get-FileHash $installer -Algorithm SHA256).Hash.ToLower()
} finally { Remove-Item $installer -ErrorAction SilentlyContinue }

$answer = Read-Host "Offer version $Version to every PC?`nSHA-256 $sha256`nThis should match the file you tried. Type yes to sign it"
if ($answer -ne 'yes') { return }
$pem = (op document get $keyName) -join ''
if ($LASTEXITCODE) { throw '1Password did not return the key.' }
$bytes = [Text.Encoding]::ASCII.GetBytes("volume-mixer-update`n$Version`n$sha256`n$size")      # same text as Release.Signed
$sha = [Security.Cryptography.HashAlgorithmName]::SHA256
$signature = (Open-Key ([Convert]::FromBase64String(($pem -replace '-----[A-Z ]+-----|\s'))) $privateFormat).SignData($bytes, $sha)
if (-not (Open-Key ([Convert]::FromBase64String($public)) $publicFormat).VerifyData($bytes, $signature, $sha)) { throw 'The key in 1Password is not the one this version of the mixer trusts.' }

$json = [ordered]@{ version = $Version; sha256 = $sha256; size = $size; signature = [Convert]::ToBase64String($signature) } | ConvertTo-Json
[IO.File]::WriteAllText("$PSScriptRoot\update.json", $json.Replace("`r", '') + "`n")
Invoke-Git add update.json
Invoke-Git commit --message "Offer version $Version"
Invoke-Git push origin main
Write-Host "Done. PCs will offer version $Version within a day." -ForegroundColor Green
