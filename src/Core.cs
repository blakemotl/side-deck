// Settings, logging, JSON and Windows Credential Manager.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace VolumeMixer
{
    sealed class ConfigException : Exception
    {
        public ConfigException(string message) : base(message) { }
    }

    /// <summary>Settings from config.env (KEY=VALUE lines). Environment variables win.</summary>
    sealed class Config
    {
        public const string Tailscale = "tailscale", Lan = "lan", Localhost = "localhost";

        public string AppDir, Mode, Namespace, Password, SecretKey, DiscordId, DiscordSecret;
        public int Port;
        public bool DiscordEnabled, UpdateCheck;
        public HashSet<string> ExtraHosts;

        public static Config Load(string appDir, Func<string, string> env)
        {
            var file = ReadFile(Path.Combine(appDir, "config.env"));
            Func<string, string, string> get = (key, fallback) =>
            {
                string v = env(key);
                if (string.IsNullOrEmpty(v) && !file.TryGetValue(key, out v)) return fallback;
                return string.IsNullOrEmpty(v) ? fallback : v.Trim();
            };
            var c = new Config { AppDir = appDir };

            // A typo must stop the mixer, not quietly pick a mode: a wrong guess could open
            // it to the network.
            c.Mode = get("BIND_MODE", Tailscale).ToLowerInvariant();
            if (c.Mode != Tailscale && c.Mode != Lan && c.Mode != Localhost)
                throw new ConfigException("BIND_MODE must be tailscale, lan or localhost, not \"" + c.Mode + "\"");
            if (!int.TryParse(get("PORT", "5000"), NumberStyles.None, CultureInfo.InvariantCulture, out c.Port)
                || c.Port < 1 || c.Port > 65535)
                throw new ConfigException("PORT must be a number from 1 to 65535");
            c.Namespace = get("CREDENTIAL_NAMESPACE", "volume-mixer");
            if (!Regex.IsMatch(c.Namespace, @"^[A-Za-z0-9._\-]{1,64}\z"))
                throw new ConfigException("CREDENTIAL_NAMESPACE may only contain letters, digits, . _ -");

            c.ExtraHosts = new HashSet<string>(get("ALLOWED_HOSTS", "").Split(',')
                .Select(h => h.Trim().ToLowerInvariant()).Where(h => h.Length > 0));
            Func<string, bool> on = key => !new[] { "off", "0", "false", "no" }.Contains(get(key, "on").ToLowerInvariant());
            c.DiscordEnabled = on("DISCORD_RPC");
            c.UpdateCheck = on("UPDATE_CHECK");
            c.Password = get("PASSWORD", "");
            c.SecretKey = get("SECRET_KEY", "");
            c.DiscordId = get("DISCORD_CLIENT_ID", "");
            c.DiscordSecret = get("DISCORD_CLIENT_SECRET", "");
            return c;
        }

        static Dictionary<string, string> ReadFile(string path)
        {
            var values = new Dictionary<string, string>();
            if (!File.Exists(path)) return values;
            foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
            {
                string line = raw.Trim();
                int eq = line.IndexOf('=');
                if (eq <= 0 || line[0] == '#') continue;
                string key = line.Substring(0, eq).Trim();
                if (!values.ContainsKey(key)) values[key] = line.Substring(eq + 1).Trim();   // first one wins
            }
            return values;
        }
    }

    static class Log
    {
        static readonly object Gate = new object();
        static readonly Queue<object> Recent = new Queue<object>();
        static string _path;

        public static void Open(string appDir)
        {
            _path = Path.Combine(appDir, "server.log");
            try
            {
                if (File.Exists(_path) && new FileInfo(_path).Length > 1000000)
                {
                    File.Delete(_path + ".1");
                    File.Move(_path, _path + ".1");
                }
            }
            catch (IOException) { }
            Write("===== start =====");
        }

        public static void Write(string text)
        {
            if (_path == null) return;
            lock (Gate)
                try { File.AppendAllText(_path, Now() + " " + text + "\r\n", new UTF8Encoding(false)); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
        }

        /// <summary>Kept in memory for /api/state; also written to the log when asked.</summary>
        public static void Error(string source, Exception e, bool toFile = false)
        {
            string text = e.GetType().Name + ": " + e.Message;
            lock (Gate)
            {
                Recent.Enqueue(new { at = Now(), source, error = text });
                while (Recent.Count > 30) Recent.Dequeue();
            }
            if (toFile) Write("[" + source + "] " + text);
        }

        public static object[] RecentErrors() { lock (Gate) return Recent.ToArray(); }

        static string Now() { return DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture); }
    }

    static class Json
    {
        // No type resolver, so parsing can only produce dictionaries, arrays, strings,
        // numbers, bools and null.
        static JavaScriptSerializer New() { return new JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024, RecursionLimit = 64 }; }

        public static string Write(object value) { return New().Serialize(value); }

        /// <summary>Throws ArgumentException or InvalidOperationException on bad input.</summary>
        public static object Parse(string text) { return New().DeserializeObject(text); }

        public static Dictionary<string, object> Obj(object value) { return value as Dictionary<string, object>; }

        public static object Get(object obj, string key)
        {
            var d = Obj(obj);
            object v;
            return d != null && d.TryGetValue(key, out v) ? v : null;
        }

        public static string Str(object obj, string key) { return Get(obj, key) as string; }

        public static object[] Arr(object value) { return value as object[] ?? new object[0]; }

        public static bool IsNumber(object v) { return v is int || v is long || v is decimal || v is double; }

        /// <summary>A whole number within [lo, hi], or null.</summary>
        public static int? Int(object v, int lo, int hi)
        {
            double d;
            if (v is string) { if (!double.TryParse((string)v, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out d)) return null; }
            else if (IsNumber(v)) d = Convert.ToDouble(v, CultureInfo.InvariantCulture);
            else return null;
            if (double.IsNaN(d) || d < lo || d > hi) return null;
            return (int)d;
        }
    }

    /// <summary>
    /// Generic credentials for the current user, stored as "NAME@namespace". Get returns null
    /// only when the secret doesn't exist and throws on any other failure, so "couldn't read"
    /// is never mistaken for "not set" (which once overwrote a real key).
    ///
    /// Windows can lose a change when several are made at the same moment, without reporting an
    /// error. So changes here take turns, and each one is read back and repeated if it didn't stick.
    /// </summary>
    static class Credentials
    {
        const int NotFound = 1168, Generic = 1, PersistLocalMachine = 2;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct CREDENTIAL
        {
            public int Flags, Type;
            public string TargetName, Comment;
            public long LastWritten;
            public int BlobSize;
            public IntPtr Blob;
            public int Persist, AttributeCount;
            public IntPtr Attributes;
            public string TargetAlias, UserName;
        }

        [DllImport("advapi32", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CredRead(string target, int type, int flags, out IntPtr credential);
        [DllImport("advapi32", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CredWrite(ref CREDENTIAL credential, int flags);
        [DllImport("advapi32", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CredDelete(string target, int type, int flags);
        [DllImport("advapi32")]
        static extern void CredFree(IntPtr buffer);

        static bool Read(string target, out string user, out string secret)
        {
            user = secret = null;
            IntPtr p;
            if (!CredRead(target, Generic, 0, out p))
            {
                int error = Marshal.GetLastWin32Error();
                if (error == NotFound) return false;
                throw new System.ComponentModel.Win32Exception(error);
            }
            try
            {
                var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
                user = c.UserName;
                secret = c.BlobSize == 0 ? "" : Marshal.PtrToStringUni(c.Blob, c.BlobSize / 2);
                return true;
            }
            finally { CredFree(p); }
        }

        public static string Get(string ns, string name)
        {
            string user, secret;
            // Older versions could leave the newest secret under the plain namespace.
            if (!(Read(ns, out user, out secret) && user == name) && !Read(name + "@" + ns, out user, out secret))
                return null;
            return string.IsNullOrEmpty(secret) ? null : secret;
        }

        static void Change(Action change, Func<bool> stuck)
        {
            using (var turn = new System.Threading.Mutex(false, @"Local\VolumeMixer-Credentials"))
            {
                try { turn.WaitOne(10000); } catch (System.Threading.AbandonedMutexException) { }
                try
                {
                    for (int i = 0; i < 10; i++)
                    {
                        change();
                        if (stuck()) return;
                        System.Threading.Thread.Sleep(20 * (i + 1));
                    }
                    throw new IOException("Windows Credential Manager did not keep the change");
                }
                finally { try { turn.ReleaseMutex(); } catch (ApplicationException) { } }      // not ours if the wait timed out
            }
        }

        public static void Set(string ns, string name, string value)
        {
            Change(() => Write(ns, name, value), () => Get(ns, name) == value);
        }

        public static void Delete(string ns, string name)
        {
            Change(() => { DeleteLegacy(ns, name); DeleteTarget(name + "@" + ns); }, () => Get(ns, name) == null);
        }

        static void Write(string ns, string name, string value)
        {
            DeleteLegacy(ns, name);     // or it would shadow the new value
            byte[] blob = Encoding.Unicode.GetBytes(value);
            IntPtr mem = Marshal.AllocHGlobal(blob.Length);
            try
            {
                Marshal.Copy(blob, 0, mem, blob.Length);
                var c = new CREDENTIAL
                {
                    Type = Generic, TargetName = name + "@" + ns, UserName = name, Comment = "Side Deck",
                    Blob = mem, BlobSize = blob.Length, Persist = PersistLocalMachine,
                };
                if (!CredWrite(ref c, 0)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
            finally { Marshal.FreeHGlobal(mem); }
        }

        static void DeleteLegacy(string ns, string name)
        {
            string user, secret;
            if (Read(ns, out user, out secret) && user == name) DeleteTarget(ns);
        }

        static void DeleteTarget(string target)
        {
            if (!CredDelete(target, Generic, 0) && Marshal.GetLastWin32Error() != NotFound)
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    /// <summary>Salted PBKDF2-HMAC-SHA256 password hashes, computed by Windows (bcrypt.dll).</summary>
    static class PasswordHash
    {
        const int Iterations = 600000;

        [DllImport("bcrypt")]
        static extern int BCryptDeriveKeyPBKDF2(IntPtr prf, byte[] password, int passwordLength, byte[] salt, int saltLength,
            ulong iterations, byte[] key, int keyLength, int flags);

        public static byte[] Derive(string password, byte[] salt, int iterations)
        {
            byte[] pw = Encoding.UTF8.GetBytes(password), key = new byte[32];
            int status = BCryptDeriveKeyPBKDF2((IntPtr)0xB1 /* BCRYPT_HMAC_SHA256_ALG_HANDLE */, pw, pw.Length,
                salt, salt.Length, (ulong)iterations, key, key.Length, 0);
            if (status != 0) throw new CryptographicException("PBKDF2 failed: 0x" + status.ToString("x8"));
            return key;
        }

        public static string Create(string password)
        {
            byte[] salt = Bytes.Random(16);
            return "pbkdf2-sha256$" + Iterations + "$" + Convert.ToBase64String(salt) + "$" +
                   Convert.ToBase64String(Derive(password, salt, Iterations));
        }

        public static bool Verify(string password, string stored)
        {
            string[] p = (stored ?? "").Split('$');
            int iterations;
            if (p.Length != 4 || p[0] != "pbkdf2-sha256" || !int.TryParse(p[1], out iterations) || iterations < 1) return false;
            try { return Bytes.Same(Derive(password, Convert.FromBase64String(p[2]), iterations), Convert.FromBase64String(p[3])); }
            catch (FormatException) { return false; }
        }
    }

    static class Bytes
    {
        public static byte[] Random(int count)
        {
            var b = new byte[count];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return b;
        }

        /// <summary>Constant-time comparison.</summary>
        public static bool Same(byte[] a, byte[] b)
        {
            int diff = a.Length ^ b.Length;
            for (int i = 0; i < a.Length && i < b.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        public static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", ""); }

        public static byte[] Sha256(byte[] data) { using (var h = SHA256.Create()) return h.ComputeHash(data); }

        public static byte[] Hmac(byte[] key, string text)
        {
            using (var h = new HMACSHA256(key)) return h.ComputeHash(Encoding.UTF8.GetBytes(text));
        }
    }
}
