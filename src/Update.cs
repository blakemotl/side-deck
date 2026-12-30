// Updates: notice a new release, and install it when someone who is signed in asks.
//
// A release counts only if update.json carries a signature by the key below. The private half
// stays with the publisher, never on GitHub, so control of the GitHub account isn't enough to
// get code onto people's PCs. See release.ps1.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VolumeMixer
{
    static class UpdateSource
    {
        // Both are needed; while either is empty, updates are off.
        public static readonly string Repository = "blakemotl/side-deck";
        public static readonly string PublicKey = "RUNTMSAAAACbfRO/uUPjPeARd3f+MjbrxQ2sUEb1DO5R6cVHTY8EZlgx3tE9XD+5JBsC2Fz/cDcQ/QaQ1HIJXEzCPE3NTVR3";       // written by release.ps1 -NewKey

        public static string Manifest { get { return "https://raw.githubusercontent.com/" + Repository + "/main/update.json"; } }
        public static string Installer(string version) { return "https://github.com/" + Repository + "/releases/download/v" + version + "/SideDeckSetup.exe"; }
        public static string Notes(string version) { return "https://github.com/" + Repository + "/releases/tag/v" + version; }
    }

    /// <summary>What a valid update.json says.</summary>
    sealed class Release
    {
        public string Version, Sha256;
        public int Size;

        /// <summary>The text that gets signed. release.ps1 builds the same one.</summary>
        public static string Signed(string version, string sha256, int size)
        {
            return "volume-mixer-update\n" + version + "\n" + sha256 + "\n" + size.ToString(CultureInfo.InvariantCulture);
        }

        /// <summary>Null unless everything is well-formed and the signature is right.</summary>
        public static Release Verify(string json, string publicKey)
        {
            try
            {
                object data = Json.Parse(json), size = Json.Get(data, "size");
                string version = Json.Str(data, "version") ?? "", sha256 = Json.Str(data, "sha256") ?? "", signature = Json.Str(data, "signature") ?? "";
                if (!Regex.IsMatch(version, @"^\d{1,4}\.\d{1,4}\.\d{1,4}\z") || !Regex.IsMatch(sha256, @"^[0-9a-f]{64}\z") || !(size is int)) return null;
                using (var key = CngKey.Import(Convert.FromBase64String(publicKey), CngKeyBlobFormat.EccPublicBlob))
                using (var ec = new ECDsaCng(key))
                    return ec.VerifyData(Encoding.ASCII.GetBytes(Signed(version, sha256, (int)size)), Convert.FromBase64String(signature), HashAlgorithmName.SHA256)
                        ? new Release { Version = version, Sha256 = sha256, Size = (int)size } : null;
            }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
            catch (FormatException) { return null; }
            catch (CryptographicException) { return null; }
        }
    }

    sealed class Updater
    {
        const int MaxInstaller = 50 * 1024 * 1024, DayMs = 24 * 3600 * 1000;
        readonly string _current, _publicKey, _folder;
        readonly Hub _hub;
        readonly object _gate = new object();
        Release _release;
        string _phase = "idle", _error;

        // Replaced in tests.
        public Func<string, int, byte[]> Fetch = Download;
        public Func<string, int> RunInstaller = Install;

        public Updater(string current, string publicKey, string folder, Hub hub)
        {
            _current = current;
            _publicKey = publicKey;
            _folder = folder;
            _hub = hub;
        }

        /// <summary>Checks a minute after start, then once a day at a slightly random time.</summary>
        public void Run()
        {
            var random = new Random();
            Thread.Sleep(60000);
            while (true)
            {
                CleanUp();
                Check();
                Thread.Sleep(DayMs + random.Next(3600 * 1000));
            }
        }

        void CleanUp()
        {
            lock (_gate) if (_phase != "idle") return;
            try { if (Directory.Exists(_folder)) Directory.Delete(_folder, true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }          // the installer that started us may still be closing
        }

        public void Check()
        {
            Release found;
            try { found = Release.Verify(Encoding.UTF8.GetString(Fetch(UpdateSource.Manifest, 4096)), _publicKey); }
            catch (Exception e) { Log.Error("update_check", e); return; }         // offline, most likely
            if (found == null) { Log.Error("update_check", new InvalidDataException("update.json has no valid signature")); return; }
            // Only ever newer: an old, once valid update.json can't take a PC back to an old version.
            if (Version.Parse(found.Version) <= Version.Parse(_current)) return;
            lock (_gate) { if (_phase == "idle" || _phase == "failed") _release = found; }
            Publish();
        }

        public object State()
        {
            lock (_gate)
                return new
                {
                    current = _current, available = _release == null ? null : _release.Version, phase = _phase, error = _error,
                    notes = _release == null ? null : UpdateSource.Notes(_release.Version),
                };
        }

        void Publish() { _hub.Publish("update", State()); }

        void Set(string phase, string error = null)
        {
            lock (_gate) { _phase = phase; _error = error; }
            Publish();
        }

        /// <summary>Starts installing the offered release. False if there is none or it's already under way.</summary>
        public bool Start()
        {
            Release release;
            lock (_gate)
            {
                if (_release == null || (_phase != "idle" && _phase != "failed")) return false;
                release = _release;
                _phase = "downloading";
                _error = null;
            }
            Publish();
            new Thread(() => Apply(release)) { IsBackground = true, Name = "update" }.Start();
            return true;
        }

        void Apply(Release release)
        {
            try
            {
                Log.Write("Updating to " + release.Version);
                byte[] data = Fetch(UpdateSource.Installer(release.Version), Math.Min(MaxInstaller, release.Size));
                if (data.Length != release.Size || Bytes.Hex(Bytes.Sha256(data)).ToLowerInvariant() != release.Sha256)
                    throw new InvalidDataException("The download isn't the signed file, so it wasn't installed.");
                Directory.CreateDirectory(_folder);
                string file = Path.Combine(_folder, "SideDeckSetup.exe");
                File.WriteAllBytes(file, data);
                Set("installing");
                // Held open so nothing can change the file between this check and the end of the install.
                using (var held = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var sha = SHA256.Create())
                {
                    if (Bytes.Hex(sha.ComputeHash(held)).ToLowerInvariant() != release.Sha256) throw new InvalidDataException("The installer was changed on disk, so it wasn't run.");
                    int code = RunInstaller(file);
                    // The installer stops this program before it replaces it, so getting here means it gave up.
                    throw new IOException("The installer stopped with code " + code + ".");
                }
            }
            catch (Exception e)
            {
                Log.Error("update", e, true);
                Set("failed", e is WebException ? "Check this PC's internet connection." : e.Message);
            }
        }

        /// <summary>Runs the installer silently. It keeps the settings and starts the new version. The
        /// firewall rule is already in place, or was declined, so it shouldn't ask about that again.</summary>
        static int Install(string file)
        {
            using (var p = Process.Start(new ProcessStartInfo(file, "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /NOFIREWALL") { UseShellExecute = false }))
            {
                p.WaitForExit();
                return p.ExitCode;
            }
        }

        static byte[] Download(string url, int max)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.UserAgent = "SideDeck";                       // says nothing about this PC
            request.Timeout = request.ReadWriteTimeout = 30000;
            using (var response = request.GetResponse())
            using (var body = response.GetResponseStream())
            using (var all = new MemoryStream())
            {
                var buffer = new byte[65536];
                int n;
                while ((n = body.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (all.Length + n > max) throw new InvalidDataException("The download is larger than expected.");
                    all.Write(buffer, 0, n);
                }
                return all.ToArray();
            }
        }
    }
}
