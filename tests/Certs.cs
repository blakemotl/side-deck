using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace VolumeMixer
{
    static class Certs
    {
        static readonly DateTime Now = DateTime.Now;

        static bool Signed(X509Certificate2 leaf, X509Certificate2 authority, DateTime at)
        {
            var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            chain.ChainPolicy.VerificationTime = at;
            chain.ChainPolicy.ExtraStore.Add(authority);
            return chain.Build(leaf) && chain.ChainElements[chain.ChainElements.Count - 1].Certificate.Thumbprint == authority.Thumbprint;
        }

        [Test] public static void HomeCertificate()
        {
            string ns = Tests.Ns, dir = Path.Combine(Tests.TempDir(), "home_cert");
            var home = HomeCert.Ensure(dir, "my-pc.local", ns, Now);
            var ca = new X509Certificate2(home.Authority);
            Tests.Same(home.Name, "Side Deck (my-pc)"); Tests.Same(ca.GetNameInfo(X509NameType.SimpleName, false), home.Name); Tests.Check(!ca.HasPrivateKey, "authority key gone");
            foreach (int day in new[] { 0, 400, 790, 1500, 2200, 2900, 3600 })
            {
                var leaf = home.Current(Now.AddDays(day));
                Tests.Check(leaf != null && Signed(leaf, ca, Now.AddDays(day)), "valid on day " + day); Tests.Check((leaf.NotAfter - leaf.NotBefore).TotalDays <= 825, "short enough for iOS");
                Tests.Same(leaf.GetNameInfo(X509NameType.DnsName, false), "my-pc.local");
            }
            Tests.Same(home.Current(Now.AddDays(3800)), null, "runs out");
            using (var key = (ECDsaCng)home.Current(Now).GetECDsaPrivateKey())
                Tests.Throws<CryptographicException>(() => key.Key.Export(CngKeyBlobFormat.EccPrivateBlob), "exporting the key");
            Tests.Same(Keys.Find(Keys.Prefix("home", ns)).Count, 1, "stored keys");
            Tests.Check(!Directory.GetFiles(dir).Any(f => File.ReadAllText(f).Contains("PRIVATE")), "no key on disk");

            Tests.Same(HomeCert.Ensure(dir, "my-pc.local", ns, Now).Fingerprint, home.Fingerprint, "kept across restarts");
            using (File.Open(Path.Combine(dir, "ca.cer"), FileMode.Open, FileAccess.Read, FileShare.None))
                Tests.Throws<IOException>(() => HomeCert.Ensure(dir, "my-pc.local", ns, Now), "a locked file (must not replace the certificate)");
            Tests.Same(HomeCert.Ensure(dir, "my-pc.local", ns, Now).Fingerprint, home.Fingerprint, "after the lock");

            var renamed = HomeCert.Ensure(dir, "new-pc.local", ns, Now);
            Tests.Check(renamed.Fingerprint != home.Fingerprint, "new after a rename"); Tests.Same(Keys.Find(Keys.Prefix("home", ns)).Count, 1, "old key removed");
            File.WriteAllText(Path.Combine(dir, "server-2.cer"), "junk");
            var repaired = HomeCert.Ensure(dir, "new-pc.local", ns, Now); Tests.Check(repaired.Fingerprint != renamed.Fingerprint, "new after damage");
            Tests.Check(HomeCert.Ensure(dir, "new-pc.local", ns, Now.AddDays(3800)).Fingerprint != repaired.Fingerprint, "new after running out");
            foreach (string bad in new[] { "a b.local", "x", "évil.local", "\".local", "a.local\n" }) Tests.Throws<CryptographicException>(() => HomeCert.Ensure(dir, bad, ns, Now), "host " + bad);
        }

        static string Pem(string label, byte[] der) { return "-----BEGIN " + label + "-----\n" + Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks) + "\n-----END " + label + "-----\n"; }

        static byte[] Integer(byte[] v) { v = v.SkipWhile(b => b == 0).ToArray(); return Der.Tlv(2, v.Length == 0 || v[0] > 127 ? new byte[] { 0 } : new byte[0], v); }

        static void LoadBack(X509Certificate2 cert, string keyPem, string what)
        {
            string dir = Tests.TempDir(), crt = Path.Combine(dir, "a.crt"), key = Path.Combine(dir, "a.key"), ns = Tests.Ns + "-d";
            File.WriteAllText(crt, Pem("CERTIFICATE", cert.RawData)); File.WriteAllText(key, keyPem);
            for (int i = 0; i < 2; i++)                          // the second time the key is already stored
            {
                var loaded = Tls.LoadPem(crt, key, ns);
                Tests.Check(loaded.HasPrivateKey && loaded.Thumbprint == cert.Thumbprint, what);
                byte[] data = { 1, 2, 3 };
                using (var ec = loaded.GetECDsaPrivateKey()) if (ec != null) using (var pub = cert.GetECDsaPublicKey()) Tests.Check(pub.VerifyData(data, ec.SignData(data, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256), what + " signs");
                using (var rsa = loaded.GetRSAPrivateKey()) if (rsa != null) using (var pub = cert.GetRSAPublicKey())
                    Tests.Check(pub.VerifyData(data, rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss), HashAlgorithmName.SHA256, RSASignaturePadding.Pss), what + " signs");
                Tests.Check(Tls.KeyName(loaded).StartsWith("VolumeMixer tls " + ns + " "), "named key");
            }
        }

        [Test] public static void PemCertificates()
        {
            DateTimeOffset from = DateTimeOffset.Now.AddDays(-1), to = DateTimeOffset.Now.AddDays(1);
            foreach (var curve in new[] { ECCurve.NamedCurves.nistP256, ECCurve.NamedCurves.nistP384 })
                using (var ec = ECDsa.Create(curve))
                {
                    var p = ec.ExportParameters(true);
                    var cert = new X509Certificate2(new CertificateRequest("CN=x", ec, HashAlgorithmName.SHA256).CreateSelfSigned(from, to).RawData);
                    string oid = p.D.Length == 32 ? "1.2.840.10045.3.1.7" : "1.3.132.0.34";
                    byte[] sec1 = Der.Seq(new byte[] { 2, 1, 1 }, Der.Tlv(4, p.D), Der.Tlv(0xA0, Der.Oid(oid)), Der.Tlv(0xA1, Der.Tlv(3, new byte[] { 0, 4 }, p.Q.X, p.Q.Y)));
                    LoadBack(cert, Pem("EC PARAMETERS", Der.Oid(oid)) + Pem("EC PRIVATE KEY", sec1), "EC key " + oid);       // what Tailscale writes
                    LoadBack(cert, Pem("PRIVATE KEY", VolumeMixer.Pem.Pkcs8(Pem("EC PRIVATE KEY", sec1))), "PKCS#8 EC key");
                }
            using (var rsa = RSA.Create(2048))
            {
                var p = rsa.ExportParameters(true);
                var cert = new X509Certificate2(new CertificateRequest("CN=x", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(from, to).RawData);
                LoadBack(cert, Pem("RSA PRIVATE KEY", Der.Seq(new[] { Der.Zero }.Concat(new[] { p.Modulus, p.Exponent, p.D, p.P, p.Q, p.DP, p.DQ, p.InverseQ }.Select(Integer)).ToArray())), "RSA key");
            }
            Tests.Throws<CryptographicException>(() => VolumeMixer.Pem.Pkcs8("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"), "encrypted key");
            Keys.Prune("tls", Tests.Ns + "-d", null); Tests.Same(Keys.Find(Keys.Prefix("tls", Tests.Ns + "-d")).Count, 0, "keys after cleaning");
        }
    }
}
