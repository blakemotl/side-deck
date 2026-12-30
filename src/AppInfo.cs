// Friendly names and icons for programs.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace VolumeMixer
{
    static class AppInfo
    {
        static readonly ConcurrentDictionary<string, string> Names = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static readonly ConcurrentDictionary<string, string> Icons = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static readonly ConcurrentDictionary<string, Package> Packages = new ConcurrentDictionary<string, Package>(StringComparer.OrdinalIgnoreCase);
        static readonly ConcurrentDictionary<string, SteamGame> Games = new ConcurrentDictionary<string, SteamGame>(StringComparer.OrdinalIgnoreCase);

        public static bool IsPackaged(string exe) { return exe.IndexOf("windowsapps", StringComparison.OrdinalIgnoreCase) >= 0; }

        // ---- names ----

        /// <summary>Best name for a program, or null. Cached for the life of the process.</summary>
        public static string Name(string exe) { return Names.GetOrAdd(exe, FindName); }

        /// <summary>WSL plays Linux sound through its own copy of the Remote Desktop client, which calls
        /// itself "RemoteApp Audio". The real Remote Desktop app has the same file name elsewhere.</summary>
        public static bool IsWslSound(string exe)
        {
            string folder = Path.GetFileName(Path.GetDirectoryName(exe) ?? "");
            return Path.GetFileName(exe).Equals("msrdc.exe", StringComparison.OrdinalIgnoreCase) &&
                   (folder.Equals("WSL", StringComparison.OrdinalIgnoreCase) ||
                    folder.StartsWith("MicrosoftCorporationII.WindowsSubsystemForLinux_", StringComparison.OrdinalIgnoreCase));
        }

        static string FindName(string exe)
        {
            // Store apps: helper processes have misleading descriptions (AMPLibraryAgent for
            // Apple Music), so ask the package first.
            string name = PackageName(exe);
            if (name != null) return name;
            // Steam's own record has the published title; games often ship with a codename.
            var game = Steam(exe);
            if (game != null) return game.Name;
            try { return NameFromVersion(exe, FileVersionInfo.GetVersionInfo(exe)); }
            catch (FileNotFoundException) { return null; }
        }

        static string NameFromVersion(string exe, FileVersionInfo v)
        {
            return PickName(Path.GetFileNameWithoutExtension(exe), v.ProductName, v.FileDescription);
        }

        /// <summary>ProductName first: games often have a readable product name but a technical
        /// description. Skips names that are just the file name plus a suffix, such as
        /// "lotroclient64 (WIN64)", but keeps plain ones such as "Steam".</summary>
        public static string PickName(string exeName, params string[] candidates)
        {
            foreach (string candidate in candidates)
            {
                if (string.IsNullOrWhiteSpace(candidate)) continue;
                string name = candidate.Trim();
                string bare = Regex.Replace(name, @"[\s_\-]+[\(\[]?\s*(?:(?:win|x|arm)[\s\-]*\w*|\d+[\s\-]*bit)\s*[\)\]]?$", "", RegexOptions.IgnoreCase).Trim();
                if (bare != name && bare.Equals(exeName, StringComparison.OrdinalIgnoreCase)) continue;
                return name;
            }
            return null;
        }

        // ---- Store packages ----

        sealed class Package
        {
            public string Folder, Identity, MainExe;
            public readonly List<string> DisplayNames = new List<string>(), Logos = new List<string>();
        }

        static Package PackageOf(string exe)
        {
            return IsPackaged(exe) ? Packages.GetOrAdd(Path.GetDirectoryName(exe), ReadPackage) : null;
        }

        static Package ReadPackage(string folder)
        {
            string manifest = Path.Combine(folder, "AppxManifest.xml");
            if (!File.Exists(manifest)) return null;
            var p = new Package { Folder = folder };
            try
            {
                var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
                using (var x = XmlReader.Create(manifest, settings))
                    while (x.Read())
                    {
                        if (x.NodeType != XmlNodeType.Element) continue;
                        if (x.LocalName == "Identity" && p.Identity == null) p.Identity = x.GetAttribute("Name");
                        else if (x.LocalName == "Application" && p.MainExe == null)
                        {
                            string file = x.GetAttribute("Executable");
                            if (!string.IsNullOrEmpty(file)) p.MainExe = Path.Combine(folder, file);
                        }
                        else if (x.LocalName == "VisualElements")
                            foreach (string a in new[] { "Square44x44Logo", "Square30x30Logo", "Logo", "Square150x150Logo", "Square310x310Logo" })
                            {
                                string logo = x.GetAttribute(a);
                                if (!string.IsNullOrEmpty(logo)) p.Logos.Add(logo);
                            }
                        else if (x.LocalName == "DisplayName" && x.Read() && x.NodeType == XmlNodeType.Text && x.Value.Trim().Length > 0)
                            p.DisplayNames.Add(x.Value.Trim());
                    }
                return p;
            }
            catch (XmlException) { return null; }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        /// <summary>The main program of the Store package `exe` belongs to, or null.</summary>
        public static string PackageMainExe(string exe)
        {
            var p = PackageOf(exe);
            return p == null ? null : p.MainExe;
        }

        static string PackageName(string exe)
        {
            var p = PackageOf(exe);
            if (p == null) return null;
            string literal = p.DisplayNames.FirstOrDefault(n => !n.StartsWith("ms-resource:", StringComparison.Ordinal));
            if (literal != null) return literal;
            // The name is in a resource file. The main program's description usually matches it.
            if (p.MainExe != null && File.Exists(p.MainExe) && !p.MainExe.Equals(exe, StringComparison.OrdinalIgnoreCase))
            {
                string description = FileVersionInfo.GetVersionInfo(p.MainExe).FileDescription;
                if (!string.IsNullOrWhiteSpace(description)) return description.Trim();
            }
            if (p.DisplayNames.Count > 0)
            {
                string fromResources = SearchPri(Path.Combine(p.Folder, "resources.pri"), p.DisplayNames[0].Replace("ms-resource:", "").Trim('/'));
                if (fromResources != null) return fromResources;
            }
            return p.Identity == null ? null : NameFromIdentity(p.Identity);
        }

        /// <summary>"AppleInc.AppleMusicWin" becomes "Apple Music".</summary>
        public static string NameFromIdentity(string identity)
        {
            string s = Regex.Replace(identity.Split('.').Last(), "(Win|App|Inc)$", "");
            s = Regex.Replace(s, "(?<=[a-z])(?=[A-Z])", " ").Trim();
            return s.Length == 0 ? null : s;
        }

        // Looks for a readable string just after the resource's key.
        static string SearchPri(string path, string key)
        {
            try
            {
                if (!File.Exists(path) || new FileInfo(path).Length > 16 * 1024 * 1024) return null;
                string text = Encoding.Unicode.GetString(File.ReadAllBytes(path));
                key = key.Split('/').Last();
                int at = text.IndexOf(key, StringComparison.OrdinalIgnoreCase);
                if (at < 0) return null;
                foreach (Match m in Regex.Matches(text.Substring(at, Math.Min(512, text.Length - at)), @"[A-Za-z][A-Za-z0-9 \-&+!]{1,38}[A-Za-z0-9]"))
                    if (!m.Value.Equals(key, StringComparison.OrdinalIgnoreCase)) return m.Value;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return null;
        }

        // ---- Steam ----

        public sealed class SteamGame { public string Id, Name; }

        /// <summary>For programs under ...\steamapps\common\GAME\, the matching Steam record.</summary>
        public static SteamGame Steam(string exe) { return Games.GetOrAdd(exe, FindSteam); }

        static SteamGame FindSteam(string exe)
        {
            const string marker = @"\steamapps\common\";
            int at = exe.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (at < 0) return null;
            string folder = exe.Substring(0, at) + @"\steamapps", install = exe.Substring(at + marker.Length).Split('\\')[0];
            try
            {
                foreach (string file in Directory.GetFiles(folder, "appmanifest_*.acf"))
                {
                    string data;
                    try { data = File.ReadAllText(file, Encoding.UTF8); }
                    catch (IOException) { continue; }
                    if (!install.Equals(AcfValue(data, "installdir"), StringComparison.OrdinalIgnoreCase)) continue;
                    string id = AcfValue(data, "appid"), name = AcfValue(data, "name");
                    if (id != null && Regex.IsMatch(id, @"^\d+\z") && !string.IsNullOrWhiteSpace(name)) return new SteamGame { Id = id, Name = name.Trim() };
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return null;
        }

        static string AcfValue(string data, string key)
        {
            var m = Regex.Match(data, "\"" + key + "\"\\s+\"([^\"]*)\"");
            return m.Success ? m.Groups[1].Value : null;
        }

        static string SteamIcon(string id)
        {
            string root = Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Valve\Steam", "SteamPath", null) as string;
            if (string.IsNullOrEmpty(root)) return null;
            string cache = Path.Combine(root.Replace('/', '\\'), @"appcache\librarycache");
            return new[] { Path.Combine(cache, id, "icon.jpg"), Path.Combine(cache, id, "library_icon.jpg"), Path.Combine(cache, id + "_icon.jpg") }
                .FirstOrDefault(File.Exists);
        }

        // ---- icons ----

        /// <summary>The program's icon as a data: URI, or null if it has none. Cached.</summary>
        public static string Icon(string exe)
        {
            string icon;
            if (Icons.TryGetValue(exe, out icon)) return icon;
            try { icon = FindIcon(exe); }
            catch (Exception e) { Log.Error("icon", e); return null; }     // not cached, so it's retried
            Icons[exe] = icon;
            return icon;
        }

        static string FindIcon(string exe)
        {
            var package = PackageOf(exe);
            string icon = null;
            if (package != null) icon = package.Logos.SelectMany(l => LogoFiles(package.Folder, l)).Select(ImageUri).FirstOrDefault(u => u != null);
            var game = icon == null ? Steam(exe) : null;                    // games often ship an engine's default icon
            if (game != null)
            {
                string file = SteamIcon(game.Id);
                if (file != null) icon = ImageUri(file);
            }
            if (icon == null) icon = ExeIconUri(package != null && package.MainExe != null && File.Exists(package.MainExe) ? package.MainExe : exe);
            if (icon == null && package == null)
            {
                string near = NearbyIcon(exe);
                if (near != null) icon = near.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? ExeIconUri(near) : ImageUri(near);
            }
            return icon;
        }

        static IEnumerable<string> LogoFiles(string folder, string logo)
        {
            string extension = Path.GetExtension(logo), stem = logo.Substring(0, logo.Length - extension.Length);
            if (extension.Length == 0) extension = ".png";
            return new[] { ".scale-200", ".scale-150", ".scale-100", "" }.Select(s => Path.Combine(folder, stem + s + extension)).Where(File.Exists);
        }

        /// <summary>PNG and JPEG files are passed to the browser untouched, so the server never
        /// parses them. The type comes from the file's first bytes, not its name.</summary>
        public static string ImageUri(string path)
        {
            const int max = 256 * 1024;
            try
            {
                if (path.EndsWith(".ico", StringComparison.OrdinalIgnoreCase)) return IconUri(LoadImage(IntPtr.Zero, path, 1, 32, 32, 0x10));
                if (new FileInfo(path).Length > max) return null;
                byte[] data = File.ReadAllBytes(path);
                if (data.Length >= 8 && data.Take(8).SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 13, 10, 26, 10 }))
                    return "data:image/png;base64," + Convert.ToBase64String(data);
                if (data.Length >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF)
                    return "data:image/jpeg;base64," + Convert.ToBase64String(data);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return null;
        }

        // An icon file near the program, or a companion program likely to have the real icon
        // (LotroLauncher.exe next to LotroClient64.exe).
        static string NearbyIcon(string exe)
        {
            string name = Path.GetFileNameWithoutExtension(exe);
            string stem = Regex.Replace(name, @"[\s_\-]*(x64|x86|64|32|win64|win32)$", "", RegexOptions.IgnoreCase);
            string folder = Path.GetDirectoryName(exe);
            for (int up = 0; up < 3 && folder != null; up++, folder = Path.GetDirectoryName(folder))
            {
                foreach (string file in new[] { name + ".ico", "icon.ico", name + ".png", "icon.png", stem + ".ico", stem + ".png" })
                    if (File.Exists(Path.Combine(folder, file))) return Path.Combine(folder, file);
                try
                {
                    foreach (string other in Directory.GetFiles(folder, "*.exe"))
                    {
                        string o = Path.GetFileNameWithoutExtension(other);
                        if (stem.Length > 0 && !other.Equals(exe, StringComparison.OrdinalIgnoreCase) && o.StartsWith(stem, StringComparison.OrdinalIgnoreCase) &&
                            (o.IndexOf("launch", StringComparison.OrdinalIgnoreCase) >= 0 || o.Equals(stem, StringComparison.OrdinalIgnoreCase)))
                            return other;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return null;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct SHFILEINFO
        {
            public IntPtr Icon;
            public int Index, Attributes;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string DisplayName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)] public string TypeName;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct BITMAPINFOHEADER
        {
            public int Size, Width, Height;
            public short Planes, BitCount;
            public int Compression, SizeImage, XPelsPerMeter, YPelsPerMeter, ClrUsed, ClrImportant;
        }

        [DllImport("shell32", EntryPoint = "ExtractIconExW", CharSet = CharSet.Unicode)]
        static extern int ExtractIconEx(string file, int index, out IntPtr large, IntPtr small, int count);
        [DllImport("shell32", EntryPoint = "SHGetFileInfoW", CharSet = CharSet.Unicode)]
        static extern IntPtr SHGetFileInfo(string path, int attributes, ref SHFILEINFO info, int size, int flags);
        [DllImport("user32", EntryPoint = "LoadImageW", CharSet = CharSet.Unicode)]
        static extern IntPtr LoadImage(IntPtr instance, string name, int type, int width, int height, int flags);
        [DllImport("user32")] static extern bool DestroyIcon(IntPtr icon);
        [DllImport("user32")] static extern bool DrawIconEx(IntPtr dc, int x, int y, IntPtr icon, int width, int height, int step, IntPtr brush, int flags);
        [DllImport("gdi32")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
        [DllImport("gdi32")] static extern IntPtr CreateDIBSection(IntPtr dc, ref BITMAPINFOHEADER info, int usage, out IntPtr bits, IntPtr section, int offset);
        [DllImport("gdi32")] static extern IntPtr SelectObject(IntPtr dc, IntPtr obj);
        [DllImport("gdi32")] static extern bool DeleteObject(IntPtr obj);
        [DllImport("gdi32")] static extern bool DeleteDC(IntPtr dc);

        static string ExeIconUri(string exe)
        {
            IntPtr icon;
            string uri = null;
            if (ExtractIconEx(exe, 0, out icon, IntPtr.Zero, 1) > 0 && icon != IntPtr.Zero) uri = IconUri(icon);
            if (uri != null) return uri;
            var info = new SHFILEINFO();           // what Explorer uses; handles more formats
            if (SHGetFileInfo(exe, 0, ref info, Marshal.SizeOf(info), 0x100 /* icon */) == IntPtr.Zero) return null;
            return IconUri(info.Icon);
        }

        // Draws the icon into a memory bitmap and destroys it. Returns null for blank icons.
        static string IconUri(IntPtr icon)
        {
            if (icon == IntPtr.Zero) return null;
            const int size = 32;
            IntPtr dc = CreateCompatibleDC(IntPtr.Zero), bits, bitmap = IntPtr.Zero, old = IntPtr.Zero;
            try
            {
                var info = new BITMAPINFOHEADER { Size = 40, Width = size, Height = -size, Planes = 1, BitCount = 32 };
                bitmap = CreateDIBSection(dc, ref info, 0, out bits, IntPtr.Zero, 0);      // starts out transparent
                if (bitmap == IntPtr.Zero) return null;
                old = SelectObject(dc, bitmap);
                DrawIconEx(dc, 0, 0, icon, size, size, 0, IntPtr.Zero, 3 /* normal */);
                var pixels = new byte[size * size * 4];
                Marshal.Copy(bits, pixels, 0, pixels.Length);
                if (Enumerable.Range(0, size * size).Count(i => pixels[i * 4 + 3] > 20) < 32) return null;
                // Windows draws with colours already multiplied by opacity.
                using (var image = new Bitmap(size, size, size * 4, PixelFormat.Format32bppPArgb, bits))
                using (var png = new MemoryStream())
                {
                    image.Save(png, ImageFormat.Png);
                    return "data:image/png;base64," + Convert.ToBase64String(png.ToArray());
                }
            }
            finally
            {
                if (old != IntPtr.Zero) SelectObject(dc, old);
                if (bitmap != IntPtr.Zero) DeleteObject(bitmap);
                DeleteDC(dc);
                DestroyIcon(icon);
            }
        }
    }
}
