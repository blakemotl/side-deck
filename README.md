# Side Deck

Control Windows per-app volume from your phone, tablet, or any browser on your network.

## Install on another PC (recommended)

1. Download `SideDeckSetup.exe` and `SHA256SUMS.txt` from the [Releases page](https://github.com/blakemotl/side-deck/releases), or build it yourself (see below).
2. On the target PC, check the hash before running it (the installer isn't code-signed yet):
   ```powershell
   (Get-FileHash .\SideDeckSetup.exe -Algorithm SHA256).Hash
   ```
3. Run it and choose how you'll connect:
   - **Home network**: devices on the same network. Nothing else to install. Windows asks for admin approval once, for a firewall rule limited to the local network.
   - **Tailscale**: also works away from home. No admin approval needed, but Tailscale must be on this PC and on each device.
4. **On that PC**, set a password when the mixer opens. First-time setup is only accepted from the PC itself. It then shows how to connect your iPad or phone.

To change your choice later, run the installer again.

Nothing else is needed on the target PC. It's one small EXE that uses .NET Framework 4.8, which is part of Windows 10 (1903 and later) and Windows 11 and is updated by Windows Update. It installs per-user and registers the `VolumeMixer` logon task.

Silent install: `SideDeckSetup.exe /VERYSILENT /NETWORK=home` (or `/NETWORK=tailscale`). Add `/NOFIREWALL` to manage the firewall rule yourself. Without `/NETWORK`, upgrades keep their mode and new installs use Tailscale.

## Add an iPad or iPhone (Home network)

Each device does this once, on the same network as the PC:

1. On the PC, open `http://localhost:5000/connect`. It shows the address to use and the certificate's fingerprint.
2. On the device, open `http://<pc-name>.local:5000` in Safari and follow the steps: download the certificate, check its fingerprint against the PC, install it, then switch it on under Settings > General > About > Certificate Trust Settings.
3. Open `https://<pc-name>.local:5000`, sign in, and add it to the Home Screen.

Renaming the PC or reinstalling after an uninstall makes a new certificate, so devices have to repeat this. Otherwise it lasts about 10 years.

## Updates

Once a day the mixer looks at this project's GitHub page for a new version. If there is one, the page offers it, and anyone signed in can install it with one tap. Settings, password and certificates are kept, and the page comes back by itself after a few seconds.

Only versions signed with the publisher's key are accepted. The check sends nothing about you or the PC, though GitHub sees its internet address, as with any website. To turn it off, set `UPDATE_CHECK=off` in `config.env`.

### Publishing a version

1. `.\release.ps1 2.1.0` sets the version, tags it and pushes. GitHub builds and tests it and adds the installer to the Releases page.
2. Install that one yourself and try it.
3. `.\release.ps1 2.1.0 -Publish` signs it with the key from 1Password. PCs start offering it within a day.

The first time, `.\release.ps1 -NewKey` makes the key.

## Build it yourself

Needs only [Inno Setup 6](https://jrsoftware.org/isinfo.php); the C# compiler comes with Windows. This compiles, runs the tests and puts the installer in `release`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

---

## Configuration (`config.env`)

Create or edit `config.env` next to `VolumeMixer.exe` (`%LOCALAPPDATA%\Programs\VolumeMixer`). Restart the task for changes to take effect.

```env
# Bind mode: tailscale | lan | localhost
BIND_MODE=lan

# Port
PORT=5000

# Extra host names the browser may use to reach this PC (comma-separated), e.g. a LAN DNS name.
# This PC's own names/IPs and its Tailscale name are always allowed.
# ALLOWED_HOSTS=mixer.home.lan

# Turn off the Discord integration
# DISCORD_RPC=off

# Don't check for new versions
# UPDATE_CHECK=off
```

Environment variables with the same names win over `config.env`. A setting that isn't valid, such as a misspelt `BIND_MODE`, stops the mixer from starting; the reason is in `server.log`.

### Password

On first visit the app shows a setup page where you create a password. Only a salted hash of it is kept, in **Windows Credential Manager**. To change it, open `/password`, or follow the link on the `/connect` page. Every other device then has to sign in again.

The session signing key (`SECRET_KEY`) is also generated automatically on first start and stored in Credential Manager.

### Restart after config changes

```powershell
Stop-ScheduledTask  -TaskName VolumeMixer
Start-ScheduledTask -TaskName VolumeMixer
```

---

## Bind modes

| Mode | Binds to | Use when |
|------|----------|----------|
| `lan` | All interfaces | Home network: other devices on your local network, over HTTPS |
| `tailscale` | Tailscale IP only | Accessing over your tailnet |
| `localhost` | `127.0.0.1` only | This PC only |

Every mode needs a password.

In `lan` mode, other devices only get setup steps and the public certificate over plain HTTP. The sign-in page and the mixer need HTTPS. The PC itself uses `http://localhost:5000`.

---

## Authentication

Everything needs a sign-in, at `/login`.

- Logins last 30 days. Five wrong passwords from one address lock it out for 5 minutes.
- Until a password is set, the app stays in setup mode, and only the PC itself can set one.

---

## HTTPS / TLS

**Home network (`lan`):** the mixer makes its own certificate for `<pc-name>.local` on first start, in the `home_cert` folder. The key that signs it is destroyed straight away, so trusting the certificate on a device doesn't let anyone imitate other sites. If the certificate can't be created, other devices are refused rather than served unencrypted.

**Tailscale:**
Set `BIND_MODE=tailscale`. The server runs `tailscale cert` at startup and every 12 hours, and swaps in the renewed cert without a restart. HTTPS certificates must be enabled for your tailnet in the Tailscale admin console.

**Bring your own cert:**
Drop a `.crt` + `.key` file pair next to `VolumeMixer.exe`. The server uses it at startup instead of making its own.

---

## Firewall (LAN mode)

The installer adds this rule for Home network. To add it yourself, in an admin terminal:

```
netsh advfirewall firewall add rule name="Side Deck" dir=in action=allow protocol=TCP localport=5000 remoteip=localsubnet
```

---

## Notes

- Only apps currently outputting audio appear (Windows only exposes active sessions).
- The page updates automatically when apps start or stop playing audio.
- Discord voice channel member volumes require a Discord application. Set `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` as environment variables and run `VolumeMixer.exe --store-discord` once to save them in Credential Manager. With 1Password: `op run --env-file=.op.env -- "$env:LOCALAPPDATA\Programs\VolumeMixer\VolumeMixer.exe" --store-discord`. Then restart the task.

## Licence

[MIT](LICENSE)
