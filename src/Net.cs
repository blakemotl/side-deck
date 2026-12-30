// This PC's addresses and names, and the Tailscale command line.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace VolumeMixer
{
    static class Net
    {
        static readonly object Gate = new object();
        static HashSet<string> _own;
        static Stopwatch _ownAge;

        /// <summary>All of this machine's addresses, refreshed every 60s (DHCP and Tailscale change).</summary>
        public static HashSet<string> OwnAddresses()
        {
            lock (Gate)
            {
                if (_own == null || _ownAge.ElapsedMilliseconds > 60000)
                {
                    var found = new HashSet<string> { "127.0.0.1", "::1" };
                    foreach (var a in Addresses(null)) found.Add(a.ToString().Split('%')[0]);
                    _own = found;
                    _ownAge = Stopwatch.StartNew();
                }
                return _own;
            }
        }

        public static void ForgetAddresses() { lock (Gate) _own = null; }

        static IEnumerable<IPAddress> Addresses(Func<NetworkInterface, bool> which)
        {
            NetworkInterface[] all;
            try { all = NetworkInterface.GetAllNetworkInterfaces(); }
            catch (NetworkInformationException) { yield break; }
            foreach (var nic in all)
            {
                if (which != null && !which(nic)) continue;
                UnicastIPAddressInformationCollection list;
                try { list = nic.GetIPProperties().UnicastAddresses; }
                catch (NetworkInformationException) { continue; }
                foreach (var a in list) yield return a.Address;
            }
        }

        /// <summary>The IPv4 address of the Tailscale adapter, or null while it's down. The adapter
        /// is checked by name because mobile carriers use the same 100.64.0.0/10 range.</summary>
        public static IPAddress TailscaleAddress()
        {
            return Addresses(n => n.OperationalStatus == OperationalStatus.Up &&
                                  (n.Name + " " + n.Description).IndexOf("tailscale", StringComparison.OrdinalIgnoreCase) >= 0)
                .FirstOrDefault(IsTailscale);
        }

        public static bool IsTailscale(IPAddress a)
        {
            byte[] b = a.GetAddressBytes();
            return a.AddressFamily == AddressFamily.InterNetwork && b[0] == 100 && (b[1] & 0xC0) == 64;
        }

        public static string HostName() { return Dns.GetHostName().ToLowerInvariant(); }

        /// <summary>The name other devices on the home network use (Windows answers it over mDNS).</summary>
        public static string HomeHost() { return HostName() + ".local"; }
    }

    static class TailscaleCli
    {
        static string Exe()
        {
            string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Tailscale\tailscale.exe");
            if (File.Exists(installed)) return installed;
            return (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';').Where(d => d.Trim().Length > 0 && d.IndexOfAny(Path.GetInvalidPathChars()) < 0)
                .Select(d => Path.Combine(d.Trim(), "tailscale.exe")).FirstOrDefault(File.Exists);
        }

        public static bool Installed { get { return Exe() != null; } }

        static string Run(string arguments, int timeoutMs)
        {
            string exe = Exe();
            if (exe == null) throw new FileNotFoundException("Tailscale is not installed");
            var info = new ProcessStartInfo(exe, arguments)
            {
                UseShellExecute = false, CreateNoWindow = true,          // never flash a console window
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
            };
            using (var p = Process.Start(info))
            {
                var output = p.StandardOutput.ReadToEndAsync();
                var error = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch (InvalidOperationException) { }
                    throw new TimeoutException("tailscale did not answer in time");
                }
                if (p.ExitCode != 0)
                {
                    string text = error.Result.Trim();
                    throw new IOException("tailscale exited with " + p.ExitCode + ": " + text.Substring(0, Math.Min(300, text.Length)));
                }
                return output.Result;
            }
        }

        /// <summary>This PC's tailnet name (machine.tailnet.ts.net), or null.</summary>
        public static string HostName()
        {
            try
            {
                string name = (Json.Str(Json.Get(Json.Parse(Run("status --json", 5000)), "Self"), "DNSName") ?? "").TrimEnd('.').ToLowerInvariant();
                return IsTailnetName(name) ? name : null;
            }
            catch (Exception e) { Log.Error("tailscale_status", e); return null; }
        }

        public static bool IsTailnetName(string name)
        {
            const string label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
            return Regex.IsMatch(name, "^" + label + @"(?:\." + label + @")*\.ts\.net\z");
        }

        /// <summary>Returns quickly while the certificate is fresh. A long-expired one needs a full
        /// round trip to the authority, hence the long timeout.</summary>
        public static void FetchCertificate(string host, string certFile, string keyFile)
        {
            if (!IsTailnetName(host)) throw new ArgumentException("not a tailnet name");
            Run("cert --cert-file \"" + certFile + "\" --key-file \"" + keyFile + "\" -- " + host, 180000);
        }
    }
}
