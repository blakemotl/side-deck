using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace VolumeMixer
{
    static class Updates
    {
        sealed class Publisher
        {
            readonly ECDsaCng _key = new ECDsaCng(256);
            public string PublicKey { get { return Convert.ToBase64String(_key.Key.Export(CngKeyBlobFormat.EccPublicBlob)); } }

            public string Manifest(string version, byte[] installer)
            {
                string sha = Bytes.Hex(Bytes.Sha256(installer)).ToLowerInvariant();
                return Json.Write(new { version, sha256 = sha, size = installer.Length,
                    signature = Convert.ToBase64String(_key.SignData(Encoding.ASCII.GetBytes(Release.Signed(version, sha, installer.Length)), HashAlgorithmName.SHA256)) });
            }
        }

        static readonly byte[] Installer = Encoding.ASCII.GetBytes("pretend installer");

        static string Phase(Updater u) { return Json.Str(Json.Parse(Json.Write(u.State())), "phase"); }
        static string Offered(Updater u) { return Json.Str(Json.Parse(Json.Write(u.State())), "available"); }

        static Updater Make(Publisher p, string manifest, byte[] download, List<string> ran, Action<string> onRun = null)
        {
            return new Updater("2.0.0", p.PublicKey, Path.Combine(Tests.TempDir(), "update"), new Hub())
            {
                Fetch = (url, max) => { if (url.EndsWith("update.json")) return Encoding.UTF8.GetBytes(manifest); if (download == null) throw new WebException("offline"); return download; },
                RunInstaller = file => { lock (ran) ran.Add(file); if (onRun != null) onRun(file); return 5; },
            };
        }

        [Test] public static void UpdateSignatures()
        {
            var p = new Publisher();
            string good = p.Manifest("2.1.0", Installer);
            var r = Release.Verify(good, p.PublicKey);
            Tests.Same(r.Version, "2.1.0"); Tests.Same(r.Size, Installer.Length);
            Tests.Same(Release.Verify(good, new Publisher().PublicKey), null, "someone else's key"); Tests.Same(Release.Verify(good, ""), null, "no key");
            foreach (string bad in new[] { good.Replace("2.1.0", "2.1.1"), good.Replace("\"size\":17", "\"size\":18"), good.Replace("\"sha256\":\"", "\"sha256\":\"0").Remove(good.IndexOf("\"sha256\":\"") + 75, 1),
                good.Replace("\"signature\":\"", "\"signature\":\"AAAA"), good.Replace("signature", "sig"), good.Replace("2.1.0", "2.1.0\\n"), "", "{", "[]", "null", "{}", "<html>404</html>" })
                Tests.Same(Release.Verify(bad, p.PublicKey), null, "changed: " + bad);
        }

        [Test] public static void UpdateOffers()
        {
            var p = new Publisher(); var ran = new List<string>();
            foreach (string old in new[] { "2.0.0", "1.9.9", "0.0.1" }) { var u = Make(p, p.Manifest(old, Installer), Installer, ran); u.Check(); Tests.Same(Offered(u), null, "offer of " + old); Tests.Check(!u.Start(), "nothing to install"); }
            foreach (string newer in new[] { "2.0.1", "2.10.0", "10.0.0" }) { var u = Make(p, p.Manifest(newer, Installer), Installer, ran); u.Check(); Tests.Same(Offered(u), newer); }
            var broken = Make(p, "not signed", Installer, ran); broken.Check(); Tests.Same(Offered(broken), null, "unsigned");
            var offline = Make(p, "", null, ran); offline.Fetch = (url, max) => { throw new WebException("offline"); }; offline.Check(); Tests.Same(Offered(offline), null, "offline");
            Tests.Same(ran.Count, 0, "installers started");
        }

        [Test] public static void UpdateInstall()
        {
            var p = new Publisher(); var ran = new List<string>(); string manifest = p.Manifest("2.1.0", Installer);
            foreach (byte[] wrong in new[] { Encoding.ASCII.GetBytes("PRETEND installer"), new byte[0], null })
            {
                var bad = Make(p, manifest, wrong, ran); bad.Check(); Tests.Check(bad.Start(), "starts");
                Tests.Check(SpinWait.SpinUntil(() => Phase(bad) == "failed", 3000), "refuses a wrong download"); Tests.Same(ran.Count, 0, "installers started");
            }
            bool same = false, locked = false; var release = new ManualResetEvent(false);
            var u = Make(p, manifest, Installer, ran, file =>
            {
                same = File.ReadAllText(file) == "pretend installer";
                try { File.WriteAllText(file, "swapped"); } catch (IOException) { locked = true; }
                release.WaitOne(3000);
            });
            u.Check(); Tests.Check(u.Start(), "starts"); Tests.Check(SpinWait.SpinUntil(() => locked, 3000) && same, "runs the signed file, which can't be swapped");
            Tests.Same(Phase(u), "installing"); Tests.Check(!u.Start(), "only once at a time");
            release.Set(); Tests.Check(SpinWait.SpinUntil(() => Phase(u) == "failed", 3000), "installer gave up"); Tests.Check(u.Start(), "can try again");
        }

        [Test] public static void UpdateFromThePage()
        {
            using (var s = new Site("localhost", "correct horse"))
            {
                Tests.Same(s.Json("/api/update", "").Status, 401, "signed out"); s.SignIn("correct horse");
                Tests.Same(s.Json("/api/update", "").Status, 404, "updates off");
                var p = new Publisher(); var ran = new List<string>();
                s.App.Updates = Make(p, p.Manifest("2.1.0", Installer), Installer, ran);
                Tests.Same(s.Json("/api/update", "").Status, 409, "nothing offered"); s.App.Updates.Check();
                Tests.Same(s.Send("GET", "/api/update").Status, 405); Tests.Same(s.Send("POST", "/api/update", origin: "http://evil.example").Status, 403, "another site");
                Tests.Same(ran.Count, 0); Tests.Same(s.Json("/api/update", "").Status, 200); Tests.Check(SpinWait.SpinUntil(() => ran.Count == 1, 3000), "installs");
            }
        }
    }
}
