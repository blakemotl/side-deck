// The real server and app over real connections. 127.0.0.2 plays "another device": it's loopback,
// so no firewall is involved, but the app only treats 127.0.0.1 as this PC.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VolumeMixer
{
    sealed class FakeAudio : IAudio
    {
        public volatile string LastCall;
        public List<AppSession> Sessions() { return new List<AppSession> { new AppSession { Pid = 10, Name = "<b>Game</b>", Volume = 40, Icon = "data:image/png;base64,AAAA" } }; }
        public bool SetVolume(int pid, int volume, bool? muted) { LastCall = pid + " " + volume + " " + muted; return pid == 10; }
    }

    sealed class Reply
    {
        public int Status;
        public string Head, Body;
        public string Header(string name) { var m = Regex.Match(Head, "(?im)^" + name + ": (.*?)\r?$"); return m.Success ? m.Groups[1].Value : null; }
        public string Session() { return Regex.Match(Header("Set-Cookie") ?? "", "vm_session=([^;]*)").Groups[1].Value; }
    }

    sealed class Site : IDisposable
    {
        public readonly FakeAudio Audio = new FakeAudio();
        public readonly Hub Hub = new Hub();
        public readonly App App;
        public readonly HttpServer Server;
        public readonly HomeCert Home;
        public readonly int Port;
        public string Cookie = "";

        public Site(string mode, string password, string ns = null)
        {
            ns = ns ?? Tests.Ns;
            var config = Config.Load(Tests.TempDir(), k => k == "BIND_MODE" ? mode : k == "CREDENTIAL_NAMESPACE" ? ns : k == "PASSWORD" ? password : null);
            if (mode == "lan") Home = HomeCert.Ensure(Path.Combine(config.AppDir, "home_cert"), Net.HomeHost(), ns + "-" + Guid.NewGuid().ToString("N").Substring(0, 6), DateTime.Now);
            App = new App(config, "key", new PasswordStore(ns, config.Password, "key"), Audio, null, Hub);
            App.Reach = new Reach { Home = Home, Encrypted = Home != null, Bound = IPAddress.Loopback };
            // Loopback, not 0.0.0.0 as in real use: that would raise a firewall prompt.
            Server = new HttpServer(IPAddress.Loopback, 0, App.Handle, Home == null ? null : Home.Current(DateTime.Now), mode == "lan");
            Port = config.Port = Server.Address.Port;
        }

        public Stream Open(bool tls, bool otherDevice, out Socket socket)
        {
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ReceiveTimeout = 15000 };
            socket.Bind(new IPEndPoint(IPAddress.Parse(otherDevice ? "127.0.0.2" : "127.0.0.1"), 0));
            socket.Connect(IPAddress.Loopback, Port);
            Stream s = new NetworkStream(socket, true);
            if (!tls) return s;
            var ssl = new SslStream(s, false, (sender, cert, chain, errors) =>
            {
                var c = new X509Chain();
                c.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                c.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                c.ChainPolicy.ExtraStore.Add(new X509Certificate2(Home.Authority));
                return (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0 && c.Build(new X509Certificate2(cert)) &&
                       c.ChainElements[c.ChainElements.Count - 1].Certificate.RawData.SequenceEqual(Home.Authority);
            });
            ssl.AuthenticateAsClient(Net.HomeHost(), null, Tls.Protocols, false);
            return ssl;
        }

        public Reply Send(string method, string path, string body = null, string type = null, string origin = null, string host = null,
            bool tls = false, bool otherDevice = false, string cookie = null)
        {
            Socket socket;
            using (var s = Open(tls, otherDevice, out socket))
            {
                byte[] data = Encoding.UTF8.GetBytes(body ?? "");
                string head = method + " " + path + " HTTP/1.1\r\nHost: " + (host ?? "localhost:" + Port) + "\r\nConnection: close\r\nCookie: vm_session=" + (cookie ?? Cookie) + "\r\n" +
                    (origin == null ? "" : "Origin: " + origin + "\r\n") + (type == null ? "" : "Content-Type: " + type + "\r\n") + "Content-Length: " + data.Length + "\r\n\r\n";
                byte[] h = Encoding.UTF8.GetBytes(head);
                s.Write(h, 0, h.Length); s.Write(data, 0, data.Length); s.Flush();
                return Parse(new StreamReader(s, Encoding.UTF8).ReadToEnd());
            }
        }

        public static Reply Parse(string all)
        {
            int cut = all.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            return new Reply { Status = int.Parse(all.Substring(9, 3)), Head = all.Substring(0, cut), Body = all.Substring(cut + 4) };
        }

        public Reply Json(string path, string body) { return Send("POST", path, body, "application/json", "http://localhost:" + Port); }

        public void SignIn(string password)
        {
            var r = Send("POST", "/login", "password=" + Uri.EscapeDataString(password), "application/x-www-form-urlencoded");
            Tests.Same(r.Status, 303, "sign-in"); Cookie = r.Session();
        }

        public void Dispose()
        {
            Server.Stop();
            if (Home != null) Keys.Delete(Tls.KeyName(Home.Current(DateTime.Now)));
        }
    }

    static class Web
    {
        const string Password = "correct horse";

        [Test] public static void SigningIn()
        {
            using (var s = new Site("localhost", Password))
            {
                Tests.Same(s.Send("GET", "/").Header("Location"), "/login?next=%2F"); Tests.Same(s.Send("GET", "/api/sessions").Status, 401); Tests.Same(s.Send("GET", "/api/events").Status, 401);
                Tests.Same(s.Send("GET", "/api/sessions", cookie: "é.☃").Status, 401, "strange cookie"); Tests.Same(s.Send("GET", "/setup").Header("Location"), "/", "setup is closed");
                Tests.Same(s.Send("POST", "/setup", "password=attacker1&confirm=attacker1").Header("Location"), "/", "setup can't replace a password");
                var ok = s.Send("POST", "/login?next=//evil.example", "password=correct+horse", origin: "http://localhost:" + s.Port);
                Tests.Same(ok.Header("Location"), "/"); Tests.Check(ok.Header("Set-Cookie").Contains("; HttpOnly; SameSite=Lax") && !ok.Header("Set-Cookie").Contains("Secure"), "cookie flags");
                s.Cookie = ok.Session();
                Tests.Same(s.Send("GET", "/").Status, 200); Tests.Same(s.Send("GET", "/api/state").Status, 200); Tests.Check(!s.Send("GET", "/api/state").Body.Contains(Password), "no password in state");
                Tests.Same(s.Send("GET", "/logout").Session(), "");
                for (int i = 0; i < 5; i++) Tests.Same(s.Send("POST", "/login", i == 0 ? "" : "password=wrong" + i).Status, 401);
                Tests.Same(s.Send("POST", "/login", "password=correct+horse").Status, 429, "guessing is stopped"); Tests.Same(s.Send("POST", "/login", "password=correct+horse", otherDevice: true).Status, 303, "per address");
                Tests.Same(s.Send("GET", "/password").Status, 400, "password from config.env can't be changed here");
            }
        }

        [Test] public static void FirstRunAndPasswordChange()
        {
            string ns = Tests.Ns + "-d";
            using (var s = new Site("localhost", null, ns))
            {
                Tests.Same(s.Send("GET", "/").Header("Location"), "/setup"); Tests.Same(s.Send("GET", "/api/sessions").Status, 403); Tests.Same(s.Send("GET", "/login").Header("Location"), "/setup");
                Tests.Same(s.Send("POST", "/setup", "password=longenough&confirm=longenough", otherDevice: true).Status, 403, "another device can't claim it");
                Tests.Same(s.Send("POST", "/setup", "password=short&confirm=short").Status, 400); Tests.Same(s.Send("POST", "/setup", "password=longenough&confirm=different").Status, 400);
                var r = s.Send("POST", "/setup", "password=longenough&confirm=longenough"); Tests.Same(r.Status, 303);
                s.Cookie = r.Session(); Tests.Same(s.Send("GET", "/").Status, 200); Tests.Same(Credentials.Get(ns, "PASSWORD"), null, "plain password");
                Tests.Same(s.Send("POST", "/password", "current=nope&password=another+one&confirm=another+one").Status, 401);
                r = s.Send("POST", "/password", "current=longenough&password=another+one&confirm=another+one"); Tests.Same(r.Status, 303);
                Tests.Same(s.Send("GET", "/api/sessions").Status, 401, "old session"); s.Cookie = r.Session(); Tests.Same(s.Send("GET", "/api/sessions").Status, 200, "new session");
            }
            using (var s = new Site("localhost", null, ns)) s.SignIn("another one");
        }

        [Test] public static void OtherSitesAreRefused()
        {
            using (var s = new Site("localhost", Password))
            {
                s.SignIn(Password);
                foreach (string host in new[] { "evil.example", "localhost.evil.example", "", "localhost:5000:1", "100.64.1.2" }) Tests.Same(s.Send("GET", "/", host: host).Status, 421, "host " + host);
                foreach (string host in new[] { "127.0.0.1", "LOCALHOST:99", Dns.GetHostName(), Dns.GetHostName() + ".local" }) Tests.Same(s.Send("GET", "/", host: host).Status, 200, "host " + host);
                foreach (string origin in new[] { "http://evil.example", "null", "http://localhost:1", "file://localhost:" + s.Port, "" })
                    Tests.Same(s.Send("POST", "/api/volume", "{\"pid\":10,\"volume\":5}", "application/json", origin).Status, 403, "origin " + origin);
                Tests.Same(s.Audio.LastCall, null);
                Tests.Same(s.Send("POST", "/api/volume", "{\"pid\":10,\"volume\":5}", "text/plain").Status, 400, "form-style JSON"); Tests.Same(s.Send("GET", "/api/volume").Status, 405);
            }
        }

        [Test] public static void Volume()
        {
            using (var s = new Site("localhost", Password))
            {
                s.SignIn(Password);
                Tests.Same(s.Json("/api/volume", "{\"pid\":10,\"volume\":55.6,\"muted\":true}").Status, 200); Tests.Same(s.Audio.LastCall, "10 55 True");
                Tests.Same(s.Json("/api/volume", "{\"pid\":\"10\",\"volume\":\"7\"}").Status, 200); Tests.Same(s.Audio.LastCall, "10 7 ");
                foreach (string bad in new[] { "", "[]", "1", "{bad", "{}", "{\"pid\":10}", "{\"pid\":10,\"volume\":101}", "{\"pid\":-1,\"volume\":1}", "{\"pid\":10,\"volume\":null}", "{\"pid\":10,\"volume\":1,\"muted\":\"yes\"}", "{\"pid\":[1],\"volume\":{}}" })
                    Tests.Same(s.Json("/api/volume", bad).Status, 400, bad);
                Tests.Same(s.Json("/api/volume", "{\"pid\":11,\"volume\":1}").Status, 404, "app has closed"); Tests.Same(s.Json("/api/discord", "{}").Status, 503);
                Tests.Same(s.Json("/api/volume", new string(' ', 70000)).Status, 413);
            }
        }

        [Test] public static void PagesAndPolicy()
        {
            using (var s = new Site("localhost", Password))
            {
                s.SignIn(Password);
                foreach (string path in new[] { "/", "/login" })
                {
                    var r = s.Send("GET", path);
                    string policy = r.Header("Content-Security-Policy"), script = Regex.Match(policy, "script-src ([^;]*)").Groups[1].Value;
                    Tests.Check(!script.Contains("unsafe-inline"), "scripts locked down on " + path);
                    foreach (Match m in Regex.Matches(r.Body, "<script>(.*?)</script>", RegexOptions.Singleline))
                        Tests.Check(script.Contains(Convert.ToBase64String(Bytes.Sha256(Encoding.UTF8.GetBytes(m.Groups[1].Value)))), "own script allowed");
                    Tests.Check(!Regex.IsMatch(r.Body, @"<[^>]+\son[a-z]+\s*=", RegexOptions.IgnoreCase), "no inline handlers"); Tests.Check(!r.Body.Contains("%ERROR%"), "filled in");
                    Tests.Same(r.Header("X-Frame-Options"), "DENY"); Tests.Same(r.Header("Cache-Control"), "no-store");
                }
                Tests.Same(s.Send("GET", "/static/manifest.json").Header("Content-Type"), "application/manifest+json"); Tests.Same(s.Send("GET", "/static/icon-180.png", cookie: "").Status, 200);
                foreach (string bad in new[] { "/static/index.html", "/static/setup.html", "/static/../config.env", "/static/", "/config.env", "/home-certificate.cer", "/api/nope" }) Tests.Same(s.Send("GET", bad).Status, 404, bad);
            }
        }

        static string ReadUntil(Stream s, StringBuilder all, string text)
        {
            var b = new byte[4096];
            while (!all.ToString().Contains(text)) { int n = s.Read(b, 0, b.Length); if (n == 0) throw new EndOfStreamException(all.ToString()); all.Append(Encoding.UTF8.GetString(b, 0, n)); }
            string got = all.ToString(); all.Clear(); return got;
        }

        [Test] public static void LiveEvents()
        {
            using (var s = new Site("localhost", Password))
            {
                s.SignIn(Password);
                s.Hub.Publish("sessions", s.Audio.Sessions());
                Socket socket;
                using (var stream = s.Open(false, false, out socket))
                {
                    byte[] ask = Encoding.ASCII.GetBytes("GET /api/events HTTP/1.1\r\nHost: localhost\r\nCookie: vm_session=" + s.Cookie + "\r\n\r\n");
                    stream.Write(ask, 0, ask.Length);
                    var all = new StringBuilder();
                    string first = ReadUntil(stream, all, "\"pid\"");
                    if (!first.EndsWith("\n\n")) first += ReadUntil(stream, all, "\n\n");
                    Tests.Check(first.Contains("text/event-stream") && first.Contains("event: sessions\ndata: [") && first.Contains("\"icon\""), "first event " + first);
                    s.Hub.Publish("sessions", s.Audio.Sessions());
                    Tests.Check(!ReadUntil(stream, all, "\n\n").Contains("\"icon\""), "icons sent once");
                    s.Hub.Publish("discord_voice", new { in_call = false });
                    Tests.Check(ReadUntil(stream, all, "\n\n").Contains("event: discord_voice\ndata: {\"in_call\":false}"), "Discord event");
                }
                var open = Enumerable.Range(0, 20).Select(i => { Socket x; var st = s.Open(false, false, out x); byte[] a = Encoding.ASCII.GetBytes("GET /api/events HTTP/1.1\r\nHost: localhost\r\nCookie: vm_session=" + s.Cookie + "\r\n\r\n"); st.Write(a, 0, a.Length); return st; }).ToList();
                int refused = open.Count(st => ReadUntil(st, new StringBuilder(), "\r\n\r\n").Contains("503"));
                Tests.Check(refused >= 4 && refused <= 5, "limit on open pages, refused " + refused);
                foreach (var st in open) st.Dispose();
                Tests.Check(SpinWait.SpinUntil(() => { s.Hub.Publish("sessions", s.Audio.Sessions()); Thread.Sleep(50); return s.Send("GET", "/api/state").Body.Contains("\"event_clients\":0"); }, 8000), "places are freed");
            }
        }

        [Test] public static void TailscaleSteps()
        {
            using (var s = new Site("tailscale", Password))
            {
                s.Cookie = s.Send("POST", "/login", "password=correct+horse").Session();
                Func<Reach, string> page = r => { s.App.Reach = r; return s.Send("GET", "/connect").Body; };
                Tests.Check(page(new Reach { Bound = IPAddress.Loopback, NoTailscale = true }).Contains("Tailscale isn't installed"), "not installed");
                Tests.Check(page(new Reach { Bound = IPAddress.Loopback, NoTailscale = true, TailscaleInstalled = true }).Contains("Tailscale isn't connected"), "not connected");
                var address = IPAddress.Parse("100.64.1.2");
                string plain = page(new Reach { Bound = address }), secure = page(new Reach { Bound = address, Encrypted = true, TailnetName = "pc.example.ts.net" });
                Tests.Check(plain.Contains("http://100.64.1.2:" + s.Port) && plain.Contains("HTTPS Certificates"), "without a certificate");
                Tests.Check(secure.Contains("https://pc.example.ts.net:" + s.Port) && !secure.Contains("HTTPS Certificates"), "with a certificate");
            }
        }

        [Test] public static void HomeNetwork()
        {
            using (var s = new Site("lan", Password))
            {
                string host = Net.HomeHost() + ":" + s.Port;
                var r = s.Send("GET", "/", otherDevice: true, host: host);
                Tests.Same(r.Status, 200); Tests.Check(r.Body.Contains("Download certificate") && r.Body.Contains("https://" + host + "/") && !r.Body.Contains("type=\"password\""), "setup steps only");
                foreach (string path in new[] { "/login", "/api/sessions", "/api/events", "/connect", "/static/index.html" }) Tests.Check(s.Send("GET", path, otherDevice: true, host: host).Body.Contains("Set up this device"), "unencrypted " + path);
                Tests.Same(s.Send("POST", "/login", "password=correct+horse", otherDevice: true, host: host).Status, 403, "never takes a password unencrypted");
                Tests.Same(s.Send("GET", "/home-certificate.cer", otherDevice: true, host: host).Header("Content-Type"), "application/x-x509-ca-cert");

                r = s.Send("POST", "/login", "password=correct+horse", null, "https://" + host, host, true, true);
                Tests.Same(r.Status, 303, "encrypted sign-in"); Tests.Check(r.Header("Set-Cookie").Contains("; Secure"), "secure cookie"); s.Cookie = r.Session();
                Tests.Same(s.Send("GET", "/api/sessions", tls: true, otherDevice: true, host: host).Status, 200);
                Tests.Same(s.Send("POST", "/api/volume", "{\"pid\":10,\"volume\":5}", "application/json", "http://" + host, host, true, true).Status, 403, "request from the unencrypted page");
                Tests.Same(s.Send("POST", "/api/volume", "{\"pid\":10,\"volume\":5}", "application/json", "https://" + host, host, true, true).Status, 200);
                Tests.Same(s.Send("GET", "/", cookie: "").Header("Location"), "/login?next=%2F", "this PC, unencrypted");
                Tests.Check(s.Send("GET", "/connect").Body.Contains(Regex.Replace(s.Home.Fingerprint, "(.{4})(?!$)", "$1 ")), "fingerprint shown");
                s.App.Reach = new Reach { CertificateError = "x" };
                Tests.Same(s.Send("GET", "/", otherDevice: true, host: host).Status, 403, "no certificate, no access");
            }
        }

        [Test] public static void SlowAndManyClients()
        {
            using (var s = new Site("lan", Password))
            {
                Tests.Check(s.Server.IsAccepting(), "accepting");
                var sockets = new List<Socket>();
                for (int i = 0; i < 80; i++) { Socket x; s.Open(false, false, out x); sockets.Add(x); }         // connect and say nothing
                Thread.Sleep(500);
                Tests.Check(s.Server.IsAccepting(), "the check itself still works when full");
                int dropped = sockets.Count(x => x.Poll(0, SelectMode.SelectRead)); Tests.Check(dropped >= 16 && dropped <= 20, "over the limit: " + dropped);
                Tests.Check(SpinWait.SpinUntil(() => sockets.All(x => x.Poll(0, SelectMode.SelectRead)), 14000), "silent clients are cut off");
                Tests.Same(s.Send("GET", "/login").Status, 200, "works again");
                foreach (var x in sockets) x.Close();
            }
        }

        [Test] public static void StopAndReopen()
        {
            var s = new Site("lan", Password);
            Socket idle; s.Open(false, false, out idle);
            Tests.Throws<SocketException>(() => new HttpServer(IPAddress.Loopback, s.Port, s.App.Handle, null, false), "sharing the port");
            Thread.Sleep(100);
            s.Server.Stop(); Tests.Check(s.Server.Ended.WaitOne(0), "ended"); Tests.Check(!s.Server.IsAccepting(300), "not accepting");
            var again = new HttpServer(IPAddress.Loopback, s.Port, s.App.Handle, s.Home.Current(DateTime.Now), true);    // same port, at once
            Tests.Same(s.Send("GET", "/login", tls: true, host: Net.HomeHost()).Status, 200, "after re-opening");
            again.Certificate = null; Tests.Same(s.Send("GET", "/login").Status, 200, "certificate swapped while running");
            again.Stop(); s.Dispose();
        }
    }
}
