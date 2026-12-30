using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;

namespace VolumeMixer
{
    static class Unit
    {
        static Config Load(string file, params string[] env)
        {
            string dir = Tests.TempDir();
            if (file != null) File.WriteAllText(Path.Combine(dir, "config.env"), file);
            return Config.Load(dir, k => env.Where(e => e.StartsWith(k + "=")).Select(e => e.Substring(k.Length + 1)).FirstOrDefault());
        }

        [Test] public static void ConfigValues()
        {
            var c = Load(null);
            Tests.Same(c.Mode, "tailscale"); Tests.Same(c.Port, 5000); Tests.Same(c.Namespace, "volume-mixer"); Tests.Check(c.DiscordEnabled && c.UpdateCheck, "both on"); Tests.Check(!Load("UPDATE_CHECK=off").UpdateCheck, "update check off");
            c = Load("\uFEFF# note\r\n BIND_MODE = LAN \r\nBIND_MODE=localhost\r\nPORT=81\r\nDISCORD_RPC=Off\r\nALLOWED_HOSTS=A.example, b\r\nPASSWORD=a=b\r\n");
            Tests.Same(c.Mode, "lan"); Tests.Same(c.Port, 81); Tests.Check(!c.DiscordEnabled, "discord off");
            Tests.Check(c.ExtraHosts.SetEquals(new[] { "a.example", "b" }), "hosts"); Tests.Same(c.Password, "a=b");
            Tests.Same(Load("PORT=81", "PORT=82").Port, 82, "environment wins");
            Tests.Same(Load("BIND_MODE=").Mode, "tailscale", "empty value");
            foreach (string bad in new[] { "BIND_MODE=localhots", "BIND_MODE=0.0.0.0", "PORT=0", "PORT=65536", "PORT=5000x", "PORT=-1", "CREDENTIAL_NAMESPACE=a b" })
                Tests.Throws<ConfigException>(() => Load(bad), bad);
        }

        [Test] public static void JsonNumbers()
        {
            Tests.Same(Json.Int(50, 0, 100), 50); Tests.Same(Json.Int(49.9m, 0, 100), 49); Tests.Same(Json.Int("75", 0, 100), 75);
            foreach (object bad in new object[] { null, true, "x", "", "NaN", double.NaN, -1, 101, 1e300, new object[0] }) Tests.Same(Json.Int(bad, 0, 100), null, "Int(" + bad + ")");
            Tests.Throws<ArgumentException>(() => Json.Parse("{bad"), "broken JSON");
        }

        [Test] public static void PasswordHashing()
        {
            byte[] salt = Encoding.ASCII.GetBytes("salt");           // published test vectors
            Tests.Same(Bytes.Hex(PasswordHash.Derive("password", salt, 1)), "120FB6CFFCF8B32C43E7225256C4F837A86548C92CCC35480805987CB70BE17B");
            Tests.Same(Bytes.Hex(PasswordHash.Derive("password", salt, 4096)), "C5E478D59288C841AA530DB6845C4C8D962893A001CE4E11A4963873AA98134A");
            string h = PasswordHash.Create("pässword ✓");
            Tests.Check(PasswordHash.Verify("pässword ✓", h), "right password"); Tests.Check(!PasswordHash.Verify("pässword", h), "wrong password");
            Tests.Check(h != PasswordHash.Create("pässword ✓"), "salted");
            foreach (string bad in new[] { null, "", "x", "pbkdf2-sha256$0$AA==$AA==", "pbkdf2-sha256$1$!$!", "md5$1$AA==$AA==" }) Tests.Check(!PasswordHash.Verify("x", bad), "bad hash " + bad);
        }

        [Test] public static void SessionCookies()
        {
            var s = new Signer("secret", 60);
            string tag = s.Tag("hash"), good = s.Issue(tag);
            Tests.Check(s.IsValid(good, tag), "valid");
            Tests.Check(!s.IsValid(good, s.Tag("other")), "password changed");
            Tests.Check(!new Signer("other", 60).IsValid(good, tag), "other key");
            Tests.Check(!s.IsValid(s.Issue(tag, DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1), tag), "expired");
            for (int i = 0; i < good.Length; i++)
            {
                // The last character of each part has spare bits, so test with a clearly different one.
                char other = good[i] == 'A' ? 'z' : 'A';
                Tests.Check(!s.IsValid(good.Substring(0, i) + other + good.Substring(i + 1), tag), "changed at " + i);
            }
            foreach (string bad in new[] { null, "", ".", "a.b", "é.ü", good + ".x", good.Split('.')[0], "\u2603.\u2603", new string('a', 5000) })
                Tests.Check(!s.IsValid(bad, tag), "garbage cookie");
        }

        static Request Read(string raw)
        {
            return new RequestReader(new MemoryStream(Encoding.GetEncoding(28591).GetBytes(raw))).Read();
        }

        [Test] public static void RequestParsing()
        {
            var r = Read("POST /a/b?x=1%202&y=&x=9 HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nCookie: a=1; vm_session = t.k \r\nCookie: b=2\r\n\r\nhello");
            Tests.Same(r.Method + " " + r.Path, "POST /a/b"); Tests.Same(r.Query["x"], "1 2"); Tests.Same(r.Query["y"], "");
            Tests.Same(Encoding.ASCII.GetString(r.Body), "hello"); Tests.Same(r.Cookie("vm_session"), "t.k"); Tests.Same(r.Cookie("b"), "2"); Tests.Same(r.Cookie("none"), null);
            Tests.Same(Read(""), null, "clean close");
            var two = new RequestReader(new MemoryStream(Encoding.ASCII.GetBytes("GET /1 HTTP/1.1\r\nHost: h\r\n\r\nGET /2 HTTP/1.1\r\nHost: h\r\n\r\n")));
            Tests.Same(two.Read().Path + two.Read().Path, "/1/2", "pipelined"); Tests.Same(two.Read(), null);
            var bad = new Dictionary<string, int>
            {
                { "GET / HTTP/1.1 x\r\n\r\n", 400 }, { "GET  / HTTP/1.1\r\n\r\n", 400 }, { "GET http://x/ HTTP/1.1\r\n\r\n", 400 }, { "GET / HTTP/2\r\n\r\n", 400 }, { "\r\n\r\n", 400 },
                { "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400 }, { "GET / HTTP/1.1\r\nBad Name: x\r\n\r\n", 400 }, { "GET / HTTP/1.1\r\n folded: x\r\n\r\n", 400 },
                { "GET / HTTP/1.1\r\nnocolon\r\n\r\n", 400 }, { "GET / HTTP/1.1\r\nA: b\nC: d\r\n\r\n", 400 }, { "GET / HTTP/1.1\r\nA: \0\r\n\r\n", 400 },
                { "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", 400 }, { "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n", 400 },
                { "POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n", 400 }, { "POST / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n", 413 },
                { "POST / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n", 400 }, { "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n", 411 },
                { "GET / HTTP/1.1\r\nA: " + new string('a', 40000) + "\r\n\r\n", 431 },
            };
            foreach (var b in bad)
                try { Read(b.Key); Tests.Check(false, "refuses " + b.Key.Substring(0, Math.Min(60, b.Key.Length))); }
                catch (BadRequest e) { Tests.Same(e.Status, b.Value, b.Key.Substring(0, Math.Min(60, b.Key.Length))); }
            Tests.Throws<EndOfStreamException>(() => Read("GET / HT"), "cut-off request");
            Tests.Throws<EndOfStreamException>(() => Read("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhi"), "cut-off body");
        }

        [Test] public static void RequestParsingRandomInput()
        {
            var random = new Random(1);
            byte[] seed = Encoding.ASCII.GetBytes("POST /login?next=/x HTTP/1.1\r\nHost: h\r\nCookie: a=b\r\nContent-Length: 9\r\n\r\npassword=GET / HTTP/1.1\r\n\r\n");
            for (int i = 0; i < 20000; i++)
            {
                var data = (byte[])seed.Clone();
                for (int j = random.Next(1, 8); j > 0; j--) data[random.Next(data.Length)] = (byte)random.Next(256);
                var reader = new RequestReader(new MemoryStream(data, 0, random.Next(data.Length + 1)));
                try { Request r; while ((r = reader.Read()) != null) { r.Form(); r.Cookie("a"); r.JsonObject(); } }
                catch (BadRequest) { }
                catch (EndOfStreamException) { }           // anything else fails the test
            }
        }

        [Test] public static void SafeRedirects()
        {
            foreach (string good in new[] { "/", "/connect", "/a?b=c" }) Tests.Same(App.SafeNext(good), good);
            foreach (string bad in new[] { null, "", "//evil", "/\\evil", "https://evil", "javascript:x", "/a\r\nSet-Cookie: x", "/\t/evil", "/a\n" }) Tests.Same(App.SafeNext(bad), "/", "next " + bad);
        }

        [Test] public static void RateLimits()
        {
            var r = new RateLimiter(3, 300);
            Tests.Check(r.Allow("a") && r.Allow("a") && r.Allow("a") && !r.Allow("a"), "limit"); Tests.Check(r.Allow("b"), "per address");
            r.Forget("a"); Tests.Check(r.Allow("a"), "forgotten");
            r.Allow("a"); r.Allow("a"); Tests.Check(!r.Allow("a"), "limit again");
            Thread.Sleep(400); Tests.Check(r.Allow("a"), "window passed");
        }

        [Test] public static void Names()
        {
            Tests.Same(AppInfo.PickName("lotroclient64", "lotroclient64 (WIN 64)", "The Lord of the Rings Online"), "The Lord of the Rings Online");
            Tests.Same(AppInfo.PickName("game", null, " ", "game (64-bit)", "Game x64"), null);
            Tests.Same(AppInfo.PickName("Steam", "Steam"), "Steam"); Tests.Same(AppInfo.PickName("chrome", "Google Chrome", "x"), "Google Chrome");
            Tests.Same(AppInfo.NameFromIdentity("AppleInc.AppleMusicWin"), "Apple Music"); Tests.Same(AppInfo.NameFromIdentity("SpotifyAB.SpotifyMusic"), "Spotify Music");
            Tests.Same(AppInfo.NameFromIdentity("X.App"), null);
            Tests.Check(AppInfo.IsWslSound(@"C:\Program Files\WSL\msrdc.exe"), "WSL");
            Tests.Check(AppInfo.IsWslSound(@"C:\Program Files\WindowsApps\MicrosoftCorporationII.WindowsSubsystemForLinux_2.0.0.0_x64__8wekyb3d8bbwe\msrdc.exe"), "WSL from the Store");
            Tests.Check(!AppInfo.IsWslSound(@"C:\Program Files\Remote Desktop\msrdc.exe"), "the real Remote Desktop app");
            Tests.Check(!AppInfo.IsWslSound(@"C:\Program Files\WSL\wslg.exe") && !AppInfo.IsWslSound("msrdc.exe"), "other programs");
        }

        [Test] public static void SetupCommands()
        {
            Tests.Same(Setup.Run(new string[0]), null); Tests.Same(Setup.Run(new[] { "--remove-keys" }), null, "not a setup command");
            var xml = new System.Xml.XmlDocument();
            xml.LoadXml(LogonTask.Xml(@"C:\A & B\It's\VolumeMixer.exe", "S-1-5-21-1"));
            Tests.Same(xml.GetElementsByTagName("Command")[0].InnerText, @"C:\A & B\It's\VolumeMixer.exe"); Tests.Same(xml.GetElementsByTagName("RunLevel")[0].InnerText, "LeastPrivilege");
            object rule = Firewall.Rule("Test", @"C:\x\VolumeMixer.exe", 5000, false);      // made, never added
            Tests.Same(Com.Get(rule, "LocalPorts"), "5000"); Tests.Same(Com.Get(rule, "RemoteAddresses"), "LocalSubnet"); Tests.Same(Com.Get(rule, "Profiles"), 3, "not on Public networks");
            Tests.Same(Com.Get(rule, "Direction"), 1); Tests.Same(Com.Get(rule, "Action"), 1); Tests.Same(Com.Get(rule, "ApplicationName"), @"C:\x\VolumeMixer.exe");
            Tests.Throws<ArgumentException>(() => Firewall.Rule("Test", "x", 0, false), "bad port");
            Networks.AnyPublic();
            LogonTask.Remove("VolumeMixer no such task");
        }

        [Test] public static void SteamGames()
        {
            string root = Tests.TempDir(), apps = Path.Combine(root, "steamapps"), game = Path.Combine(apps, @"common\Codename\bin\game.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(game));
            File.WriteAllText(Path.Combine(apps, "appmanifest_1.acf"), "\"AppState\"\n{\n\t\"appid\"\t\t\"../evil\"\n\t\"name\"\t\t\"Wrong\"\n\t\"installdir\"\t\t\"Codename\"\n}");
            Tests.Same(AppInfo.Steam(game), null, "unusable id");
            File.WriteAllText(Path.Combine(apps, "appmanifest_2.acf"), "\"AppState\"\n{\n\t\"appid\"\t\t\"42\"\n\t\"name\"\t\t\"Real <Title>\"\n\t\"installdir\"\t\t\"codename\"\n}");
            var g = AppInfo.Steam(game + "2");
            Tests.Same(g.Id + g.Name, "42Real <Title>"); Tests.Same(AppInfo.Steam(@"C:\other\game.exe"), null);
        }

        [Test] public static void StorePackages()
        {
            const string manifest = "<Package xmlns=\"urn:x\"><Identity Name=\"Co.NiceAppWin\"/><Properties><DisplayName>{0}</DisplayName></Properties><Applications>" +
                "<Application Executable=\"Main.exe\"><VisualElements DisplayName=\"x\" Square44x44Logo=\"Assets\\logo.png\"/></Application></Applications></Package>";
            string root = Path.Combine(Tests.TempDir(), "WindowsApps");
            Func<string, string, string> make = (name, xml) =>
            {
                string dir = Path.Combine(root, name);
                Directory.CreateDirectory(Path.Combine(dir, "Assets"));
                File.WriteAllText(Path.Combine(dir, "AppxManifest.xml"), xml);
                return Path.Combine(dir, "Helper.exe");
            };
            string helper = make("a", string.Format(manifest, "Nice App"));
            Tests.Same(AppInfo.PackageMainExe(helper), Path.Combine(root, @"a\Main.exe")); Tests.Same(AppInfo.Name(helper), "Nice App");
            File.WriteAllBytes(Path.Combine(root, @"a\Assets\logo.scale-100.png"), new byte[] { 0x89, 0x50, 0x4E, 0x47, 13, 10, 26, 10, 1 });
            Tests.Same(AppInfo.Icon(helper), "data:image/png;base64,iVBORw0KGgoB");
            Tests.Same(AppInfo.Name(make("b", string.Format(manifest, "ms-resource:AppName"))), "Nice App", "name from identity");
            Tests.Same(AppInfo.PackageMainExe(make("c", "<!DOCTYPE p [<!ENTITY e SYSTEM \"file:///c:/windows/win.ini\">]>" + string.Format(manifest, "&e;"))), null, "document types refused");
            Tests.Same(AppInfo.PackageMainExe(make("d", "<broken")), null);
        }

        [Test] public static void Images()
        {
            string dir = Tests.TempDir(), f = Path.Combine(dir, "x.png");
            File.WriteAllText(f, "<svg onload=alert(1)>"); Tests.Same(AppInfo.ImageUri(f), null, "not an image");
            File.WriteAllBytes(f, new byte[] { 0xFF, 0xD8, 0xFF, 1 }); Tests.Check(AppInfo.ImageUri(f).StartsWith("data:image/jpeg;base64,"), "type from content");
            File.WriteAllBytes(f, new byte[300 * 1024]); Tests.Same(AppInfo.ImageUri(f), null, "too big"); Tests.Same(AppInfo.ImageUri(f + "none"), null, "missing");
            string icon = AppInfo.Icon(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"));
            Tests.Check(icon != null && icon.StartsWith("data:image/png;base64,iVBOR"), "explorer has an icon");
        }

        [Test] public static void StoredCredentials()
        {
            string ns = Tests.Ns + "-a";
            Tests.Same(Credentials.Get(ns, "X"), null);
            Credentials.Set(ns, "X", "välue"); Tests.Same(Credentials.Get(ns, "X"), "välue"); Tests.Same(Credentials.Get(Tests.Ns, "X"), null, "other namespace");
            Credentials.Set(ns, "X", "two"); Tests.Same(Credentials.Get(ns, "X"), "two"); Credentials.Delete(ns, "X"); Tests.Same(Credentials.Get(ns, "X"), null); Credentials.Delete(ns, "X");
        }

        [Test] public static void PasswordMigration()
        {
            string ns = Tests.Ns + "-b";
            Credentials.Set(ns, "PASSWORD", "from version one");
            var p = new PasswordStore(ns, "", "k");
            Tests.Check(PasswordHash.Verify("from version one", p.Hash), "still works"); Tests.Same(Credentials.Get(ns, "PASSWORD"), null, "old plain password");
            Tests.Same(new PasswordStore(ns, "", "k").Hash, p.Hash, "after restart"); Tests.Same(Credentials.Get(ns, "PASSWORD_HASH"), p.Hash);
            var c = new PasswordStore(ns, "configured", "k");
            Tests.Check(PasswordHash.Verify("configured", c.Hash), "config.env wins"); Tests.Same(new PasswordStore(ns, "configured", "k").Hash, c.Hash, "stable, so sessions survive restarts");
            Tests.Check(!new PasswordStore(Tests.Ns + "-c", "", "k").IsSet, "nothing stored");
        }

        [Test] public static void TailnetNames()
        {
            foreach (string good in new[] { "pc.tail1234.ts.net", "a-b.c-d.ts.net" }) Tests.Check(TailscaleCli.IsTailnetName(good), good);
            foreach (string bad in new[] { "", "ts.net", "pc.ts.net.evil", "pc.x.ts.net\n", "a b.x.ts.net", "-a.x.ts.net", "\"&calc.x.ts.net" }) Tests.Check(!TailscaleCli.IsTailnetName(bad), bad);
            Tests.Check(Net.IsTailscale(IPAddress.Parse("100.64.0.1")) && Net.IsTailscale(IPAddress.Parse("100.127.255.255")), "range");
            Tests.Check(!Net.IsTailscale(IPAddress.Parse("100.128.0.1")) && !Net.IsTailscale(IPAddress.Parse("100.63.0.1")), "outside");
        }

        [Test] public static void LiveUpdates()
        {
            var hub = new Hub();
            long since = 0;
            Tests.Same(hub.Wait(ref since, 20).Count, 0, "nothing yet");
            hub.Publish("a", 1); hub.Publish("a", 2); hub.Publish("b", 3);
            var got = hub.Wait(ref since, 1000);
            Tests.Same(got.Count, 2); Tests.Same(got["a"], 2, "newest only"); Tests.Same(hub.Wait(ref since, 20).Count, 0, "nothing new");
            Tests.Later(50, () => hub.Publish("b", 4));
            Tests.Same(hub.Wait(ref since, 5000)["b"], 4, "wakes up");
        }

        [Test] public static void RealAudio()          // reads only; must not throw on any PC
        {
            var audio = new WindowsAudio();
            foreach (var s in audio.Sessions()) Tests.Check(s.Pid > 0 && s.Name.Length > 0 && s.Volume >= 0 && s.Volume <= 100, "session " + s.Name);
            Tests.Check(!audio.SetVolume(int.MaxValue - 3, 50, null), "unknown program");
        }
    }
}
