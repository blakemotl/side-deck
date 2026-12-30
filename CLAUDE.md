# Side Deck — Claude Context

## What this is

**Side Deck** was called Volume Mixer until December 2026. Only names people see changed. The folder, EXE, task, `AppId`, credential namespace, key names and code namespace keep the old name on purpose: changing them would break existing installs. Text people see says "Side Deck", not "the mixer".

A web page, served by this Windows PC, that controls per-app volume from a phone or tablet. One C# EXE (about 200 KB) on **.NET Framework 4.8**, which ships with Windows: TLS, crypto and the runtime are patched by Windows Update. That's the reason for 2.0 (earlier versions bundled Python and OpenSSL, which nothing updated). **Don't add NuGet packages or bundled runtimes.**

Access is via Tailscale (default) or the home network. The server runs as a scheduled task named `VolumeMixer` that starts the installed EXE directly (no console window, no PowerShell).

## Build, test, deploy

- `build.ps1` uses the compiler in `C:\Windows\Microsoft.NET\Framework64\v4.0.30319`. It only knows **C# 5**: no `$""`, `?.`, `nameof`, expression bodies or `out var`. No SDK is needed.
- `build.ps1`: compile → tests (about 12s, must pass) → installers. `release\` gets the one to send plus its checksum; `build\` gets the bare EXE, `Tests.exe` and the test installer. `-Dev` only compiles.
- **Editing this folder doesn't change the running mixer.** Deploy by running `release\SideDeckSetup.exe` from a normal terminal: installs started inside the Claude desktop app can land in a private copy of AppData/HKCU.
- Installed at `%LOCALAPPDATA%\Programs\VolumeMixer`, with `config.env`, `server.log`, `server.url`, `home_cert\` and the `*.ts.net` certificate next to the EXE.
- Restart: `Stop-ScheduledTask VolumeMixer; Start-ScheduledTask VolumeMixer`.

Dev runs must stay away from the real port, credentials and Discord. Use `localhost`: listening on other addresses raises a firewall prompt.

```powershell
.\build.ps1 -Dev
$env:BIND_MODE="localhost"; $env:PORT="5098"; $env:PASSWORD="devtest123"; $env:DISCORD_RPC="off"; $env:CREDENTIAL_NAMESPACE="volume-mixer-test"
.\build\VolumeMixer.exe
```

## Source map

| File | What |
|---|---|
| `src/Program.cs` | Startup, single instance, listener watchdog, certificate renewal, session watcher |
| `src/App.cs` | Routes, sign-in, request rules, API, server push |
| `src/Http.cs` | HTTP parser and server, session cookie signer, `Hub` (latest value per event) |
| `src/Tls.cs` | PEM loading, key storage (CNG), the Home network certificate |
| `src/Net.cs` | Own addresses, Tailscale address and command line |
| `src/Audio.cs` | Audio sessions (COM), volume, process and window lookups |
| `src/AppInfo.cs` | App names and icons |
| `src/Discord.cs` | Optional Discord panel over its local pipe |
| `src/Setup.cs` | Commands the installer runs: logon task, firewall rule, Public network check |
| `src/Update.cs` | Update check, signature check, running the installer |
| `src/Core.cs` | `config.env`, log, JSON, Credential Manager, password hashing |
| `web/` | Embedded in the EXE. **Every file there is shipped.** |
| `tests/` | Runs all at once; `Tests.exe Name` runs matching ones. 127.0.0.2 plays "another device" |

## Audio, names, icons

- One card per program (by path), or per Store package, preferring its main app over helpers (Apple Music plays through `AMPLibraryAgent.exe`). `SetVolume` changes every session of that program or package.
- Skipped: programs under the Windows folder, expired sessions, pid 0. A session that disappears briefly is kept for 2s. The watcher polls every 0.5s, publishes changes, and republishes every 5s so the page's guesses correct themselves. After 3 errors in a row it publishes an empty list.
- Anti-cheat games may hide their path: the card then uses the window title and has no icon.
- WSL's sound (`msrdc.exe` in WSL's folder, "RemoteApp Audio") is shown as "Linux (WSL)".
- Name order: session display name (ignored if it's a path or .exe) → Store package → Steam record → ProductName → FileDescription → window title → process name. ProductName comes first because games often have a technical FileDescription ("lotroclient64 (WIN 64)").
- Icons: Store logo → Steam cache → EXE → icon file or launcher nearby. PNG/JPEG files are passed to the browser untouched (checked by first bytes, max 256 KB). Failures aren't cached, "no icon" is.

### Frontend (`web/index.html`)

- Single file, no framework, no build step, no JS libraries. `EventSource('/api/events')` for server→page, `fetch` POSTs for page→server (`postLatest()` keeps one request in flight per target, newest value wins). A watchdog reconnects if nothing arrives for 25s (phones sleeping).
- **`mergeAndRender(newSessions)`** — merges server state with `pendingUpdates` (unsent drag changes), then calls `renderSessions()`.
- **`renderSessions()`** — diffs DOM against session list by `data-pid`. Removes cards for gone PIDs, creates cards for new PIDs, calls `updateCard()` for existing ones.
- **`updateCard(card, s)`** — updates volume fill, label, mute button icon, muted class, and icon (if icon becomes available after initial render).
- **`createCard(s)`** — builds the card HTML. Discord sessions get a chevron expand button instead of a mute button; the `data-pid` is on the wrapper div, not the card itself.
- **`initDrag(card, pid)`** — pointer event drag handler. Distinguishes horizontal drag (volume) from vertical swipe (scroll) using a 12px dead zone and a 1.2× axis ratio.
- Volume/mute changes are sent via `POST /api/volume` (Discord: `POST /api/discord`). Pending changes are buffered in `pendingUpdates` to prevent server state from reverting the UI during drag.
- `escapeHtml()` is required on every name put into `innerHTML`: app names, Discord user names, sound and server names. (Discord names were once missed, which let another Discord user run script in the page.).

## Request rules (`App.Handle`, in order)

`Host` must be this PC's name or address, an `ALLOWED_HOSTS` entry or the tailnet name (stops DNS rebinding, else 421) → Home network mode over plain HTTP gives other devices only setup steps and the public certificate → a POST's `Origin` must match the host, and be https when the request was (403) → static files → route table → sign-in.

- Limits: 64 connections, 32 KB headers, 64 KB bodies, 10s for the TLS handshake, 30s idle, 16 event streams. No chunked requests.
- Session cookie `vm_session`: HMAC-signed, 30 days, tied to the password hash, so changing the password signs everyone out. `Secure` when the request came over TLS.
- Page scripts are allowed by hash (CSP), computed when the page is served. Inline event handlers won't work. Don't add `'unsafe-inline'` for scripts.
- `Referrer-Policy` must stay `same-origin`: with `no-referrer`, Chromium sends `Origin: null` on our own forms and sign-in breaks.

## Passwords and credentials

- Credential Manager, as `NAME@<namespace>`. `Credentials.Get` returns null only for "not found" and throws otherwise. Never treat a read error as missing: that once overwrote the production `SECRET_KEY`.
- Only a PBKDF2 hash (`PASSWORD_HASH`) is stored. Versions before 2.0 stored `PASSWORD`; the first start converts and deletes it. Rolling back to 1.x therefore needs a new password.
- First-time `/setup` is only accepted from this PC. 5 failed sign-ins per address per 5 minutes.
- Windows loses credential changes made at the same moment without an error (seen in stress tests). `Credentials.Change` takes turns, reads back and retries: don't write credentials any other way.
- Test installs use the namespace `volume-mixer-test`.

## Network modes and TLS

- `BIND_MODE`: `tailscale` (default), `lan` ("Home network" in the UI), `localhost`. Anything else stops the mixer: a wrong guess could expose it.
- SChannel needs private keys in a Windows key container, so keys are stored under named CNG keys (`VolumeMixer <kind> <namespace> ...`), pruned when replaced and removed by `--remove-keys` on uninstall. It sends intermediate certificates only if they're in the user's CA store, so `LoadPem` adds them.
- TLS 1.2 and 1.3 (1.3 needs Windows 11). Without the `TargetFramework` 4.8 attribute in `Program.cs`, .NET falls back to old TLS behaviour.
- **Tailscale**: `tailscale cert` at startup and every 12h, retried every 10 minutes after a failure, swapped in without a restart. Timeout 180s: an expired certificate needs a full round trip.
- **Home network**: a private certificate for `<pc>.local`. A throwaway authority signs five overlapping 800-day certificates (iOS allows at most 825 days; about 10 years in total) and its key only ever exists in memory. A PC rename or a lost `home_cert` folder or key means every device must trust a new one, so read errors must never trigger a new certificate. If it can't be made, other devices are refused: never fall back to plain HTTP. One port serves both: the server peeks at the first byte.
- A user-supplied `.crt` + `.key` pair next to the EXE wins, except `*.ts.net.crt` outside Tailscale mode.

## Staying reachable

- The watchdog re-opens the listener after 2 failed checks 10s apart: it stopped accepting (sleep), or Tailscale's address changed or arrived late. A successful connect isn't proof, since Windows completes connections for a stuck listener; `IsAccepting` checks that the accept loop picked it up.
- `Stop()` drops all connections first: with an exclusive bind, Windows refuses to re-open while old ones live.
- Tailscale mode without Tailscale: the mixer runs on `http://localhost` at once, `/connect` says what's missing, and the watchdog (every 2s then) moves to the Tailscale address when it appears. Never wait silently: whoever installed it sees nothing happen.
- Don't launch console programs from scheduled tasks: they flash a window even when "hidden".

## Discord

Discord's access token lasts 7 days. `DISCORD_REFRESH_TOKEN` renews it silently; the permission prompt appears only if there is no refresh token or Discord calls it invalid (`invalid_grant`), never because of a network problem, and at most once a day (or per mixer start) if declined or ignored.

Every request has a deadline and a reader thread owns the pipe, so a frozen Discord only drops the connection (retried every 5s). The pipe's server must be a Discord process. IDs are digits only, avatars must match Discord's hash format.

## Updates (`src/Update.cs`, `release.ps1`, `.github/workflows`)

- Flow: `release.ps1 X.Y.Z` tags and pushes → GitHub builds, tests and creates the release → the publisher tries that installer → `release.ps1 X.Y.Z -Publish` signs its hash and pushes `update.json` → mixers read that file daily and offer it → a signed-in person taps Update.
- `update.json` holds version, SHA-256, size and an ECDSA P-256 signature. The private key is only in 1Password, never on GitHub or in a workflow. A new key would lock out every existing install.
- Only newer versions are accepted, so an old signed file can't cause a downgrade. A signed-in client can only trigger the offered version, never choose a URL or file.
- The installer runs as a child of the mixer. That works because ending a scheduled task doesn't end the programs it started (tested on Windows 11).
- Off while `Repository` or `PublicKey` is empty, or with `UPDATE_CHECK=off`. Pages reload themselves when the server's version changes.
- The version lives in `src/Program.cs`; the installer gets it from the built EXE. Workflow actions are pinned by commit.

## Installer

- Per user, no admin. `src/Setup.cs` creates the logon task (installing user, least privilege) and the firewall rule through COM. **No PowerShell, cmd, netsh or schtasks, and nothing hidden**: Defender blocked an install that used them ("defense evasion"; the exact trigger wasn't confirmed). `[InstallDelete]` removes the `_internal` folder of 1.x.
- Test build (`/DTESTMODE=1`): `VolumeMixerTest`, `localhost:5099`, password `devtest123`, its own `AppId` (Inno reuses the folder of the same `AppId`) and namespace.
- `network.iss`: Home network / Tailscale page, edits only the `BIND_MODE` line, and adds the firewall rule (this EXE, its port, local subnet, Private/Domain; Public only if the user confirms). It runs before the task starts: a mixer listening without a rule triggers Windows' own prompt, and dismissing that leaves Block rules that beat Allow. `/NETWORK=home|tailscale` and `/NOFIREWALL` for silent installs.
- One question, then it installs. Set text and selections before a page shows (`ShouldSkipPage`), and don't add `PrepareToInstall` or turn `CloseApplications` on: each briefly shows an extra page. `StopMixer` closes running copies by path, so it never touches another install.
- Uninstall removes the keys, certificates and logs. Not code-signed yet.
