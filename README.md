# Side Deck

Control the volume of each app on your Windows PC from any device with a web browser. It does the job of a Stream Deck or desktop mixer, using a tablet, phone or computer you already have.

Below, "the PC" is the Windows computer whose volume you control, and "device" is whatever you control it from.

## Install

The PC needs Windows 10 (version 1903 or later) or Windows 11. Devices need only a browser, plus Tailscale if you choose that.

1. On the PC, download `SideDeckSetup.exe` from the [Releases page](https://github.com/blakemotl/side-deck/releases) and run it. Windows may warn about an unknown publisher, because the installer isn't code-signed.
2. Choose how devices will connect:
   - **Home network:** for devices on the same network as the PC. Windows asks for admin approval once, to add a firewall rule for the local network.
   - **Tailscale:** also works away from home. The PC and each device need [Tailscale](https://tailscale.com), signed in to the same account.
3. When Side Deck opens on the PC, set a password. It then shows how to connect a device.

To change how devices connect, run the installer again.

To check the download, compare the result of this command with `SHA256SUMS.txt` on the same page:

```powershell
(Get-FileHash .\SideDeckSetup.exe -Algorithm SHA256).Hash
```

## Connect a device

To see the address to use, open Side Deck from the PC's Start menu and add `/connect` to the address in the browser.

**Tailscale:** open that address on the device and sign in.

**Home network:** each device has to trust the PC's certificate once, which keeps the connection encrypted.

1. On the device, open `http://<pc-name>.local:5000` and follow the steps to install the certificate. They're written for iPhone and iPad. On other devices, download the certificate from that page and add it as a trusted authority in the system or browser settings.
2. Before trusting it, check that its fingerprint matches the one on the PC's `/connect` page.
3. Open `https://<pc-name>.local:5000` and sign in.

The certificate lasts about 10 years. Renaming the PC, or uninstalling and reinstalling, makes a new one that every device has to trust again.

On a phone or tablet, add the page to the Home Screen to use it like an app.

## Good to know

- Only apps that are playing sound, or did recently, are listed. The list updates by itself.
- Volumes for people in a Discord voice channel are optional: see [Discord](#discord).

## Updates

Side Deck checks this GitHub page for a new version once a day and offers it on the page. Anyone signed in can install it with one tap. Your settings, password and certificates are kept.

It only accepts versions signed with the publisher's key. The check sends nothing about you or the PC, though GitHub sees its internet address, as with any website.

## Settings

Settings are in `config.env`, in `%LOCALAPPDATA%\Programs\VolumeMixer`. Side Deck used to be called Volume Mixer, and its folder, program and startup task still use that name.

| Setting | Default | What it does |
|---|---|---|
| `BIND_MODE` | `tailscale` | Who can connect: `lan` (Home network), `tailscale`, or `localhost` (only the PC itself) |
| `PORT` | `5000` | The port in the address |
| `ALLOWED_HOSTS` | | Extra names for reaching the PC, separated by commas, such as `pc.home.lan` |
| `DISCORD_RPC` | `on` | `off` turns off the Discord panel |
| `UPDATE_CHECK` | `on` | `off` stops checking for new versions |

Restart Side Deck after a change:

```powershell
Stop-ScheduledTask VolumeMixer; Start-ScheduledTask VolumeMixer
```

If it doesn't start, `server.log` in the same folder says why. Environment variables with the same names override the file.

### Password

To change it, add `/password` to Side Deck's address. Every other device then has to sign in again.

### Discord

This needs your own [Discord application](https://discord.com/developers/applications). Set `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` as environment variables, save them once with this command, then restart Side Deck:

```powershell
& "$env:LOCALAPPDATA\Programs\VolumeMixer\VolumeMixer.exe" --store-discord
```

### Your own certificate

Put a matching `.crt` and `.key` file in the folder above, and Side Deck uses them instead of its own certificate.

### Install without questions

```powershell
.\SideDeckSetup.exe /VERYSILENT /NETWORK=home
```

Use `/NETWORK=tailscale` for Tailscale. Without `/NETWORK`, an upgrade keeps its current choice and a new install uses Tailscale. `/NOFIREWALL` leaves the firewall alone. To add the rule yourself, run this in an admin terminal:

```powershell
netsh advfirewall firewall add rule name="Side Deck" dir=in action=allow protocol=TCP localport=5000 remoteip=localsubnet
```

## Security

- **Sign-in:** every mode needs a password, and only the PC itself can set the first one. Five wrong passwords from one address lock it out for 5 minutes. Sign-ins last 30 days.
- **Storage:** only a salted hash of the password is kept, in Windows Credential Manager.
- **Home network:** over plain HTTP, devices get only the setup steps and the public certificate. Everything else needs HTTPS. The key that signed the certificate is destroyed right away, so trusting it doesn't let anyone imitate other websites.
- **Tailscale:** Side Deck is reachable only through Tailscale. For an `https://` address, turn on HTTPS Certificates in the Tailscale admin console. Side Deck gets and renews the certificate itself.
- **Few parts to patch:** it's one small program that runs without admin rights and uses the .NET Framework built into Windows, which Windows Update keeps current.

## Development

Building needs Windows and [Inno Setup 6](https://jrsoftware.org/isinfo.php). This compiles, runs the tests and puts the installer in `release`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

To publish a version:

1. `.\release.ps1 2.1.0` sets the version and pushes it. GitHub builds, tests and posts the installer.
2. Install that one and try it.
3. `.\release.ps1 2.1.0 -Publish` signs it with the key in 1Password. PCs offer it within a day.

`.\release.ps1 -NewKey` made that key, and is only needed once.

## License

[MIT](LICENSE)
