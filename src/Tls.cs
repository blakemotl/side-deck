// Certificates. All cryptography is Windows' own (CNG + SChannel).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace VolumeMixer
{
    static class Tls
    {
        // TLS 1.2 and up. Only Windows 11 / Server 2022 and later can serve TLS 1.3.
        public static readonly SslProtocols Protocols =
            WindowsBuild() >= 20348 ? SslProtocols.Tls12 | (SslProtocols)12288 : SslProtocols.Tls12;

        static int WindowsBuild()
        {
            int build;
            return int.TryParse(Microsoft.Win32.Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "0") as string, out build) ? build : 0;
        }

        /// <summary>Loads a PEM certificate (with its chain) and private key, as written by
        /// `tailscale cert` and most other tools.</summary>
        public static X509Certificate2 LoadPem(string certPath, string keyPath, string ns)
        {
            var chain = Pem.Blocks(File.ReadAllText(certPath), "CERTIFICATE").Select(der => new X509Certificate2(der)).ToList();
            if (chain.Count == 0) throw new CryptographicException("no certificate in " + Path.GetFileName(certPath));
            var cert = WithKey(chain[0], Pem.Pkcs8(File.ReadAllText(keyPath)), ns);

            // Windows sends intermediate certificates only if it can find them in the user's store.
            var intermediates = chain.Skip(1).Where(c => c.Subject != c.Issuer).ToArray();
            if (intermediates.Length > 0)
            {
                var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadWrite);
                try { foreach (var c in intermediates) if (!store.Certificates.Contains(c)) store.Add(c); }
                finally { store.Close(); }
            }
            return cert;
        }

        // SChannel can only use private keys that live in a Windows key container.
        static X509Certificate2 WithKey(X509Certificate2 cert, byte[] pkcs8, string ns)
        {
            string name = Keys.Prefix("tls", ns) + Bytes.Hex(Bytes.Sha256(pkcs8)).Substring(0, 16);
            using (var temp = CngKey.Import(pkcs8, CngKeyBlobFormat.Pkcs8PrivateBlob))
            {
                bool rsa = temp.AlgorithmGroup == CngAlgorithmGroup.Rsa;
                if (!Keys.Exists(name))
                {
                    temp.SetProperty(new CngProperty("Export Policy",
                        BitConverter.GetBytes((int)CngExportPolicies.AllowPlaintextExport), CngPropertyOptions.None));
                    var format = rsa ? new CngKeyBlobFormat("RSAFULLPRIVATEBLOB") : CngKeyBlobFormat.EccPrivateBlob;
                    var p = new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None };
                    p.Parameters.Add(new CngProperty(format.Format, temp.Export(format), CngPropertyOptions.None));
                    CngKey.Create(temp.Algorithm, name, p).Dispose();
                }
                return rsa ? cert.CopyWithPrivateKey(new RSACng(CngKey.Open(name)))
                           : cert.CopyWithPrivateKey(new ECDsaCng(CngKey.Open(name)));
            }
        }

        public static string KeyName(X509Certificate2 cert)
        {
            using (var ec = cert.GetECDsaPrivateKey() as ECDsaCng) if (ec != null) return ec.Key.KeyName;
            using (var rsa = cert.GetRSAPrivateKey() as RSACng) return rsa == null ? null : rsa.Key.KeyName;
        }
    }

    /// <summary>The mixer's named private keys in the user's Windows key store.</summary>
    static class Keys
    {
        [DllImport("ncrypt", CharSet = CharSet.Unicode)]
        static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, int flags);
        [DllImport("ncrypt", CharSet = CharSet.Unicode)]
        static extern int NCryptEnumKeys(IntPtr provider, string scope, out IntPtr keyName, ref IntPtr state, int flags);
        [DllImport("ncrypt")]
        static extern int NCryptFreeBuffer(IntPtr buffer);
        [DllImport("ncrypt")]
        static extern int NCryptFreeObject(IntPtr handle);

        // Spaces can't occur in a namespace, so one instance's prefix never matches another's keys.
        public static string Prefix(string kind, string ns) { return "VolumeMixer " + kind + " " + ns + " "; }

        public static bool Exists(string name) { return CngKey.Exists(name); }

        public static List<string> Find(string prefix)
        {
            var found = new List<string>();
            IntPtr provider, state = IntPtr.Zero, item;
            if (NCryptOpenStorageProvider(out provider, "Microsoft Software Key Storage Provider", 0) != 0) return found;
            try
            {
                while (NCryptEnumKeys(provider, null, out item, ref state, 0x40 /* silent */) == 0)
                {
                    string name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(item));
                    if (name.StartsWith(prefix, StringComparison.Ordinal)) found.Add(name);
                    NCryptFreeBuffer(item);
                }
            }
            finally
            {
                if (state != IntPtr.Zero) NCryptFreeBuffer(state);
                NCryptFreeObject(provider);
            }
            return found;
        }

        public static void Delete(string name)
        {
            if (!CngKey.Exists(name)) return;
            using (var key = CngKey.Open(name)) key.Delete();
        }

        public static void DeleteAll(string ns)
        {
            foreach (string kind in new[] { "tls", "home" })
                foreach (string name in Find(Prefix(kind, ns))) Delete(name);
        }

        /// <summary>Drops keys left by earlier certificates, keeping the one in use.</summary>
        public static void Prune(string kind, string ns, string keep)
        {
            foreach (string name in Find(Prefix(kind, ns)))
                if (name != keep)
                    try { Delete(name); }
                    catch (CryptographicException e) { Log.Error("key_prune", e); }
        }
    }

    static class Pem
    {
        public static IEnumerable<byte[]> Blocks(string text, string label)
        {
            foreach (Match m in Regex.Matches(text, "-----BEGIN " + label + "-----([A-Za-z0-9+/=\\s]+)-----END " + label + "-----"))
                yield return Convert.FromBase64String(m.Groups[1].Value);
        }

        /// <summary>The first private key as PKCS#8, wrapping the older EC and RSA formats.</summary>
        public static byte[] Pkcs8(string text)
        {
            byte[] key = Blocks(text, "PRIVATE KEY").FirstOrDefault();
            if (key != null) return key;
            key = Blocks(text, "EC PRIVATE KEY").FirstOrDefault();
            if (key != null)
                return Der.Seq(Der.Zero, Der.Seq(Der.Oid("1.2.840.10045.2.1"), Der.Oid(Curve(key))), Der.Tlv(4, key));
            key = Blocks(text, "RSA PRIVATE KEY").FirstOrDefault();
            if (key != null)
                return Der.Seq(Der.Zero, Der.Seq(Der.Oid("1.2.840.113549.1.1.1"), new byte[] { 5, 0 }), Der.Tlv(4, key));
            throw new CryptographicException("no usable private key (encrypted keys are not supported)");
        }

        static string Curve(byte[] ecKey)
        {
            foreach (string oid in new[] { "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35" })   // P-256, P-384, P-521
                if (BitConverter.ToString(ecKey).Contains(BitConverter.ToString(Der.Oid(oid)))) return oid;
            throw new CryptographicException("unsupported elliptic curve");
        }
    }

    /// <summary>Just enough DER writing for the few structures .NET has no builder for.</summary>
    static class Der
    {
        public static readonly byte[] Zero = { 2, 1, 0 };

        public static byte[] Tlv(int tag, params byte[][] parts)
        {
            byte[] body = parts.SelectMany(p => p).ToArray();
            var head = new List<byte> { (byte)tag };
            if (body.Length < 0x80) head.Add((byte)body.Length);
            else
            {
                byte[] size = BitConverter.GetBytes(body.Length).Reverse().SkipWhile(b => b == 0).ToArray();
                head.Add((byte)(0x80 | size.Length));
                head.AddRange(size);
            }
            return head.Concat(body).ToArray();
        }

        public static byte[] Seq(params byte[][] parts) { return Tlv(0x30, parts); }

        public static byte[] Oid(string dotted) { return CryptoConfig.EncodeOID(dotted); }
    }

    /// <summary>
    /// The certificate for Home network mode. Public authorities don't issue certificates for
    /// names like "mypc.local", so the mixer makes its own and each device trusts it once.
    ///
    /// Asking someone to trust a private authority is a big request, so the authority is made
    /// harmless: its key exists only in memory while Create() runs. It signs certificates for
    /// this one PC, covering about 10 years in overlapping steps (iOS refuses certificates valid
    /// for more than 825 days), and is then gone. The PC's own key is created inside Windows'
    /// key store and can't be exported.
    /// </summary>
    sealed class HomeCert
    {
        const int LeafDays = 800, StepDays = 730, Count = 5;

        public string Host, Name, Fingerprint;
        public byte[] Authority;                       // public certificate, DER
        string _key;
        readonly List<X509Certificate2> _certs = new List<X509Certificate2>();

        /// <summary>The newest certificate valid at `now`, or null once all have run out.</summary>
        public X509Certificate2 Current(DateTime now)
        {
            return _certs.LastOrDefault(c => c.NotBefore <= now && now < c.NotAfter.AddDays(-1));
        }

        /// <summary>Loads this PC's certificate, creating it on first use, after the PC is renamed
        /// or once it has run out. A new one means every device has to trust it again.</summary>
        public static HomeCert Ensure(string folder, string host, string ns, DateTime now)
        {
            if (!Regex.IsMatch(host, @"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.local\z"))
                throw new CryptographicException("\"" + host + "\" can't be used in a certificate");
            var cert = Load(folder, host, now);
            if (cert != null) return cert;

            string fresh = folder + ".new";
            if (Directory.Exists(fresh)) Directory.Delete(fresh, true);
            Directory.CreateDirectory(fresh);
            Create(fresh, host, ns, now);
            if (Load(fresh, host, now) == null) throw new CryptographicException("the new home certificate did not load");
            if (Directory.Exists(folder)) Directory.Delete(folder, true);
            Directory.Move(fresh, folder);
            cert = Load(folder, host, now);
            Keys.Prune("home", ns, cert._key);
            return cert;
        }

        static HomeCert Load(string folder, string host, DateTime now)
        {
            try
            {
                var meta = Json.Parse(File.ReadAllText(Path.Combine(folder, "home.json")));
                var c = new HomeCert { Host = Json.Str(meta, "host"), Name = Json.Str(meta, "name"), _key = Json.Str(meta, "key") };
                if (c.Host != host || c._key == null) return null;
                c.Authority = File.ReadAllBytes(Path.Combine(folder, "ca.cer"));
                c.Fingerprint = Bytes.Hex(Bytes.Sha256(c.Authority));
                var files = Enumerable.Range(1, Count).Select(i => File.ReadAllBytes(Path.Combine(folder, "server-" + i + ".cer"))).ToList();
                CngKey key;
                try { key = Keys.Exists(c._key) ? CngKey.Open(c._key) : null; }
                catch (CryptographicException e) { throw new IOException("could not open the certificate's key", e); }   // may be temporary
                if (key == null) return null;
                using (key)
                    foreach (byte[] der in files)
                        c._certs.Add(new X509Certificate2(der).CopyWithPrivateKey(new ECDsaCng(key)));      // throws if they don't match
                return c.Current(now) == null ? null : c;
            }
            // Missing or damaged: make a new one. Other errors (locked, access denied) propagate.
            catch (FileNotFoundException) { return null; }
            catch (DirectoryNotFoundException) { return null; }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
            catch (CryptographicException) { return null; }
        }

        static void Create(string folder, string host, string ns, DateTime now)
        {
            string name = "Side Deck (" + host.Split('.')[0] + ")";
            string keyName = Keys.Prefix("home", ns) + Bytes.Hex(Bytes.Random(8));
            var start = new DateTimeOffset(now.ToUniversalTime()).AddDays(-1);        // tolerate slow device clocks
            var end = start.AddDays(StepDays * (Count - 1) + LeafDays);
            var issuer = new X500DistinguishedName("CN=\"" + name + "\"");

            using (var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256))         // memory only
            using (var leaf = new ECDsaCng(CngKey.Create(CngAlgorithm.ECDsaP256, keyName,
                       new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None })))
            {
                var signer = X509SignatureGenerator.CreateForECDsa(authority);
                var ca = new CertificateRequest(issuer, authority, HashAlgorithmName.SHA256);
                var caId = new X509SubjectKeyIdentifierExtension(ca.PublicKey, false);
                ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
                ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
                ca.CertificateExtensions.Add(caId);
                File.WriteAllBytes(Path.Combine(folder, "ca.cer"), ca.Create(issuer, signer, start, end, Serial()).RawData);

                for (int i = 0; i < Count; i++)
                {
                    var req = new CertificateRequest("CN=" + host, leaf, HashAlgorithmName.SHA256);
                    var names = new SubjectAlternativeNameBuilder();
                    names.AddDnsName(host);
                    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
                    req.CertificateExtensions.Add(names.Build());
                    req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
                    req.CertificateExtensions.Add(new X509Extension("2.5.29.35",       // authority key identifier
                        Der.Seq(Der.Tlv(0x80, caId.RawData.Skip(2).ToArray())), false));
                    var from = start.AddDays(StepDays * i);
                    File.WriteAllBytes(Path.Combine(folder, "server-" + (i + 1) + ".cer"),
                        req.Create(issuer, signer, from, from.AddDays(LeafDays), Serial()).RawData);
                }
            }
            // The authority's key is gone from here on.
            File.WriteAllText(Path.Combine(folder, "home.json"), Json.Write(new { host, name, key = keyName }));
        }

        static byte[] Serial()
        {
            byte[] s = Bytes.Random(16);
            s[0] = (byte)((s[0] & 0x7F) | 0x40);        // positive, fixed length
            return s;
        }
    }
}
