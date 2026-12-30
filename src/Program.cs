// Startup, and keeping the mixer reachable through sleep, network changes and renewals.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Threading;

[assembly: AssemblyTitle("Side Deck")]
[assembly: AssemblyProduct("Side Deck")]
[assembly: AssemblyVersion("2.0.0.0")]
[assembly: AssemblyFileVersion("2.0.0.0")]
[assembly: TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]

namespace VolumeMixer
{
    static class Program
    {
        static int Main(string[] args)
        {
            CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
            int? setup = Setup.Run(args);
            if (setup != null) return setup.Value;
            string dir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            Config config;
            try { config = Config.Load(dir, Environment.GetEnvironmentVariable); }
            catch (Exception e)
            {
                Log.Open(dir);
                Log.Write("Not started: " + e.Message);
                return 1;
            }
            if (args.Contains("--remove-keys"))                  // used by the uninstaller
            {
                Keys.DeleteAll(config.Namespace);
                return 0;
            }
            if (args.Contains("--store-discord"))                // op run --env-file=.op.env -- VolumeMixer.exe --store-discord
            {
                if (config.DiscordId.Length == 0 || config.DiscordSecret.Length == 0) return 1;
                Credentials.Set(config.Namespace, "DISCORD_CLIENT_ID", config.DiscordId);
                Credentials.Set(config.Namespace, "DISCORD_CLIENT_SECRET", config.DiscordSecret);
                return 0;
            }

            // One server per port. A second launch, such as the Start menu shortcut while the
            // mixer is already running, opens it in the browser instead.
            string urlFile = Path.Combine(dir, "server.url");
            bool first;
            using (var single = new Mutex(true, @"Local\VolumeMixer-" + config.Port, out first))
            {
                if (!first) { OpenBrowser(urlFile); return 0; }
                Log.Open(dir);
                try { File.Delete(urlFile); } catch (IOException) { }
                AppDomain.CurrentDomain.UnhandledException += (s, e) => Log.Write("Crashed: " + e.ExceptionObject);
                new Host(config, urlFile).Run();
                GC.KeepAlive(single);
            }
            return 0;
        }

        static void OpenBrowser(string urlFile)
        {
            for (int i = 0; i < 240; i++)                        // a first Tailscale certificate can take 3 minutes
            {
                try
                {
                    string url = File.ReadAllText(urlFile).Trim();
                    if (Regex.IsMatch(url, @"^https?://[A-Za-z0-9.\-]+:\d+/(connect)?\z")) { Process.Start(url); return; }
                }
                catch (IOException) { }
                Thread.Sleep(1000);
            }
        }
    }

    sealed class Host
    {
        const int WatchdogMs = 10000, RenewMs = 12 * 3600 * 1000, RetryMs = 600 * 1000, WaitingMs = 2000;
        readonly Config _config;
        readonly string _urlFile;
        readonly Hub _hub = new Hub();
        readonly IAudio _audio = new WindowsAudio();
        readonly App _app;
        volatile HttpServer _server;
        string _tailnetName;
        bool _renewed, _asked;

        public Host(Config config, string urlFile)
        {
            _config = config;
            _urlFile = urlFile;
            if (!config.DiscordEnabled) config.DiscordId = "";
            else if (config.DiscordId.Length == 0)
                try
                {
                    config.DiscordId = Credentials.Get(config.Namespace, "DISCORD_CLIENT_ID") ?? "";
                    config.DiscordSecret = Credentials.Get(config.Namespace, "DISCORD_CLIENT_SECRET") ?? "";
                }
                catch (Exception e) { Log.Error("discord_credentials", e, true); }
            var discord = config.DiscordId.Length > 0 ? new DiscordService(config, _hub) : null;

            string secret = SecretKey();
            // If the password can't be read this throws and the mixer stops. Carrying on would mean
            // first-time setup, which lets a new password replace the real one.
            var password = new PasswordStore(config.Namespace, config.Password, secret);
            _app = new App(config, secret, password, _audio, discord, _hub);
            if (discord != null) Start("discord", discord.Run);
            bool updates = config.UpdateCheck && UpdateSource.Repository.Length > 0 && UpdateSource.PublicKey.Length > 0;
            if (updates)
            {
                _app.Updates = new Updater(App.Version, UpdateSource.PublicKey, Path.Combine(config.AppDir, "update"), _hub);
                Start("updates", _app.Updates.Run);
            }
            // Pages reload themselves when this version changes.
            _hub.Publish("update", updates ? _app.Updates.State() : new { current = App.Version, available = (string)null });
            Log.Write("Version " + App.Version + ", update check " + (updates ? "on" : "off") + ", Discord " + (discord != null ? "enabled" : "off") + ", password " + (password.IsSet ? "set" : "not set yet"));
        }

        string SecretKey()
        {
            if (_config.SecretKey.Length > 0) return _config.SecretKey;
            string key;
            try { key = Credentials.Get(_config.Namespace, "SECRET_KEY"); }
            catch (Exception e)
            {
                Log.Error("secret_key", e, true);                // couldn't read: never overwrite the stored one
                return Bytes.Hex(Bytes.Random(32));
            }
            if (key == null) Credentials.Set(_config.Namespace, "SECRET_KEY", key = Bytes.Hex(Bytes.Random(32)));
            return key;
        }

        static void Start(string name, ThreadStart work) { new Thread(work) { IsBackground = true, Name = name }.Start(); }

        public void Run()
        {
            Start("sessions", WatchSessions);
            Start("watchdog", Watchdog);
            Start("certificate", RenewCertificate);
            string lastProblem = null;
            while (true)
            {
                HttpServer server;
                try { server = Open(); }
                catch (SocketException e)
                {
                    if (e.Message != lastProblem) Log.Error("listen on port " + _config.Port, e, true);     // once, not every retry
                    lastProblem = e.Message;
                    Thread.Sleep(2000);
                    continue;
                }
                lastProblem = null;
                _server = server;
                server.Ended.WaitOne();
                _server = null;
                server.Stop();                                   // pages reconnect by themselves
            }
        }

        HttpServer Open()
        {
            Net.ForgetAddresses();
            var tailscale = _config.Mode == Config.Tailscale ? Net.TailscaleAddress() : null;
            var address = _config.Mode == Config.Lan ? IPAddress.Any : tailscale ?? IPAddress.Loopback;
            // Without Tailscale, run on this PC only and say why. The watchdog moves over once it connects.
            var reach = new Reach { Bound = address, NoTailscale = _config.Mode == Config.Tailscale && tailscale == null };
            X509Certificate2 certificate = null;                 // Tailscale's certificate doesn't cover "localhost"
            if (reach.NoTailscale) reach.TailscaleInstalled = TailscaleCli.Installed;
            else { certificate = Certificate(reach, !_asked); _asked = true; }
            // In Home network mode this PC itself uses plain http://localhost, which never leaves the
            // PC, and other devices get setup steps over HTTP. App.Handle enforces the difference.
            _app.Reach = reach;
            var server = new HttpServer(address, _config.Port, _app.Handle, certificate, _config.Mode == Config.Lan);

            string host = tailscale != null
                ? (certificate != null && reach.TailnetName != null ? reach.TailnetName : address.ToString()) : "localhost";
            string url = (certificate != null && _config.Mode != Config.Lan ? "https://" : "http://") + host + ":" + _config.Port + (reach.NoTailscale ? "/connect" : "/");
            Log.Write("Running in " + _config.Mode + " mode on " + address + ":" + _config.Port + ", " +
                      (reach.NoTailscale ? "waiting for Tailscale" : certificate != null ? "encrypted" : "not encrypted") + ", open " + url);
            // For the Start menu shortcut. Must be an address of this PC, so first-time setup sees a local visitor.
            try { File.WriteAllText(_urlFile, url); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            return server;
        }

        /// <summary>The certificate for the current mode, or null. Problems are logged, not thrown.</summary>
        X509Certificate2 Certificate(Reach reach, bool renew)
        {
            X509Certificate2 cert = null;
            try
            {
                if (_config.Mode == Config.Tailscale)
                {
                    _tailnetName = _tailnetName ?? TailscaleCli.HostName();
                    reach.TailnetName = _tailnetName;
                    if (_tailnetName != null)
                    {
                        string crt = Path.Combine(_config.AppDir, _tailnetName + ".crt"), key = Path.ChangeExtension(crt, null) + ".key";
                        if (renew || !File.Exists(crt))
                            try { TailscaleCli.FetchCertificate(_tailnetName, crt, key); _renewed = true; }
                            catch (Exception e) { _renewed = false; reach.CertificateError = e.Message; Log.Error("certificate", e, true); }
                        if (File.Exists(crt) && File.Exists(key)) cert = Tls.LoadPem(crt, key, _config.Namespace);
                    }
                }
                cert = cert ?? Supplied();
                if (cert == null && _config.Mode == Config.Lan)
                {
                    reach.Home = HomeCert.Ensure(Path.Combine(_config.AppDir, "home_cert"), Net.HomeHost(), _config.Namespace, DateTime.Now);
                    cert = reach.Home.Current(DateTime.Now);
                }
                if (cert != null && _config.Mode != Config.Lan) Keys.Prune("tls", _config.Namespace, Tls.KeyName(cert));
                if (cert != null && cert.NotAfter < DateTime.Now) Log.Write("The certificate expired on " + cert.NotAfter.ToString("yyyy-MM-dd") + "; browsers will refuse it");
            }
            catch (Exception e)
            {
                // Without a certificate, Home network mode refuses other devices: see App.PlainHttp.
                cert = null;
                reach.Home = null;
                reach.CertificateError = e.Message;
                Log.Error("certificate", e, true);
            }
            reach.Encrypted = cert != null;
            reach.CertificateExpires = cert == null ? (DateTime?)null : cert.NotAfter;
            return cert;
        }

        /// <summary>A NAME.crt + NAME.key pair the user put next to the program. Tailscale's own files
        /// don't count: they don't match the address used in other modes, and nothing renews them there.</summary>
        X509Certificate2 Supplied()
        {
            string crt = Directory.GetFiles(_config.AppDir, "*.crt").OrderBy(f => f, StringComparer.Ordinal)
                .FirstOrDefault(f => !f.EndsWith(".ts.net.crt", StringComparison.OrdinalIgnoreCase) && File.Exists(Path.ChangeExtension(f, ".key")));
            return crt == null ? null : Tls.LoadPem(crt, Path.ChangeExtension(crt, ".key"), _config.Namespace);
        }

        // Tailscale: renews and swaps in the new certificate without a restart. Home network: moves to
        // the next pre-made certificate when it's due, or retries if it couldn't be made earlier.
        void RenewCertificate()
        {
            while (true)
            {
                var server = _server;
                bool missing = _config.Mode == Config.Tailscale ? !_renewed : _config.Mode == Config.Lan && (server == null || server.Certificate == null);
                Thread.Sleep(missing ? RetryMs : RenewMs);
                server = _server;
                if (server == null || _config.Mode == Config.Localhost || _app.Reach.NoTailscale) continue;
                var reach = new Reach { Bound = server.Address.Address };
                var cert = Certificate(reach, true);
                if (cert == null) continue;                      // keep the one in use
                bool urlChanges = server.Certificate == null && _config.Mode == Config.Tailscale;
                _app.Reach = reach;
                if (urlChanges) server.Stop();                   // was plain HTTP: re-open with encryption
                else server.Certificate = cert;
            }
        }

        // Notices when the listener has stopped working (the Tailscale adapter goes away during sleep)
        // or is on the wrong address (Tailscale came up late), and has Run() open it again.
        void Watchdog()
        {
            int strikes = 0;
            while (true)
            {
                Thread.Sleep(_server == null || _app.Reach.NoTailscale ? WaitingMs : WatchdogMs);
                bool waiting = _app.Reach.NoTailscale;
                try
                {
                    var server = _server;
                    if (server == null) { strikes = 0; continue; }
                    string problem = null;
                    if (_config.Mode == Config.Tailscale)
                    {
                        var now = Net.TailscaleAddress();
                        if (now == null) { strikes = 0; continue; }           // Tailscale is down: nowhere better to go yet
                        if (!now.Equals(server.Address.Address)) problem = "the Tailscale address is now " + now;
                    }
                    if (problem == null && !server.IsAccepting()) problem = "it stopped accepting connections";
                    strikes = problem == null ? 0 : strikes + 1;
                    if (strikes < (waiting ? 1 : 2)) continue;
                    strikes = 0;
                    Log.Write("Re-opening the connection: " + problem);
                    server.Stop();
                }
                catch (Exception e) { Log.Error("watchdog", e, true); }
            }
        }

        // Publishes when something changes, and every 5s anyway so a page's guesses correct themselves.
        void WatchSessions()
        {
            List<AppSession> last = null;
            var sinceSent = Stopwatch.StartNew();
            int failures = 0;
            while (true)
            {
                try
                {
                    var now = _audio.Sessions();
                    failures = 0;
                    if (last == null || sinceSent.ElapsedMilliseconds >= 5000 || now.Count != last.Count || !now.Zip(last, (a, b) => a.SameAs(b)).All(same => same))
                    {
                        _hub.Publish("sessions", now);
                        last = now;
                        sinceSent.Restart();
                    }
                }
                catch (Exception e)
                {
                    Log.Error("sessions", e, failures == 0);
                    if (++failures == 3) _hub.Publish("sessions", last = new List<AppSession>());     // don't show apps that may be gone
                }
                Thread.Sleep(500);
            }
        }
    }
}
