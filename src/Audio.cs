// Per-app volume through the Windows audio session API.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace VolumeMixer
{
    sealed class AppSession
    {
        public int Pid, Volume;
        public string Name, Icon;
        public bool Muted, IsDiscord;

        public bool SameAs(AppSession o)
        {
            return Pid == o.Pid && Volume == o.Volume && Muted == o.Muted && IsDiscord == o.IsDiscord && Name == o.Name && Icon == o.Icon;
        }

        public Dictionary<string, object> ToJson(bool withIcon)
        {
            var d = new Dictionary<string, object> { { "pid", Pid }, { "name", Name }, { "volume", Volume }, { "muted", Muted }, { "is_discord", IsDiscord } };
            if (withIcon) d["icon"] = Icon;
            return d;
        }
    }

    interface IAudio
    {
        List<AppSession> Sessions();
        bool SetVolume(int pid, int volume, bool? muted);
    }

    sealed class WindowsAudio : IAudio
    {
        const int GraceMs = 2000;
        static readonly string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        readonly object _gate = new object();
        // Keeps briefly-missing sessions alive, to hide short drops (e.g. Apple Music's helper
        // restarting its audio session while it launches).
        readonly Dictionary<int, KeyValuePair<long, AppSession>> _grace = new Dictionary<int, KeyValuePair<long, AppSession>>();
        readonly Stopwatch _clock = Stopwatch.StartNew();

        public List<AppSession> Sessions() { lock (_gate) return Enumerate(); }

        List<AppSession> Enumerate()
        {
            var result = new List<AppSession>();
            var seenExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenPackages = new Dictionary<string, KeyValuePair<int, bool>>(StringComparer.OrdinalIgnoreCase);   // folder -> index, is main app
            ForEachSession((control, volumeControl, pid) =>
            {
                int state;
                if (control.GetState(out state) >= 0 && state == 2) return;             // expired: the app has closed
                string exe = ProcessPath(pid);
                if (exe != null && exe.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase)) return;
                if (exe != null && seenExes.Contains(exe)) return;                       // one card per app

                // Store apps can play through a helper process as well as the main one. Show one
                // card per package, preferring the main app.
                bool packaged = exe != null && AppInfo.IsPackaged(exe);
                string package = packaged ? Path.GetDirectoryName(exe) : null;
                string main = packaged ? AppInfo.PackageMainExe(exe) : null;
                bool isMain = main != null && main.Equals(exe, StringComparison.OrdinalIgnoreCase);
                int replace = -1;
                KeyValuePair<int, bool> existing;
                if (packaged && seenPackages.TryGetValue(package, out existing))
                {
                    if (existing.Value || !isMain) return;
                    replace = existing.Key;
                }

                float level;
                bool muted;
                if (volumeControl.GetMasterVolume(out level) < 0 || volumeControl.GetMute(out muted) < 0) return;   // closing

                string processName = exe != null ? Path.GetFileNameWithoutExtension(exe) : ProcessName(pid);
                if (processName == null) return;                                         // the process is gone
                string display;
                if (control.GetDisplayName(out display) < 0 || string.IsNullOrWhiteSpace(display) ||
                    display.Contains("\\") || display.TrimEnd().EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    display = null;                                                      // many games put their path here
                if (exe != null && AppInfo.IsWslSound(exe)) display = "Linux (WSL)";
                if (display == null && exe != null) display = AppInfo.Name(exe);
                if (display == null) display = WindowTitle(pid) ?? processName;

                if (exe != null) seenExes.Add(exe);
                var session = new AppSession
                {
                    Pid = pid, Name = display.Trim(), Volume = (int)Math.Round(level * 100), Muted = muted,
                    Icon = exe == null ? null : AppInfo.Icon(exe),
                    IsDiscord = exe != null && exe.IndexOf("discord", StringComparison.OrdinalIgnoreCase) >= 0,
                };
                if (packaged) seenPackages[package] = new KeyValuePair<int, bool>(replace >= 0 ? replace : result.Count, isMain);
                if (replace >= 0) result[replace] = session; else result.Add(session);
            });

            long now = _clock.ElapsedMilliseconds;
            var present = new HashSet<int>(result.Select(s => s.Pid));
            foreach (var s in result) _grace[s.Pid] = new KeyValuePair<long, AppSession>(now, s);
            foreach (var g in _grace.ToArray())
            {
                if (present.Contains(g.Key)) continue;
                if (now - g.Value.Key < GraceMs) result.Add(g.Value.Value); else _grace.Remove(g.Key);
            }
            return result;
        }

        /// <summary>Sets the volume of every session belonging to the same app. For Store apps that
        /// includes helper processes, since either may own the actual playback.
        /// Returns false if the app has no session any more.</summary>
        public bool SetVolume(int pid, int volume, bool? muted)
        {
            string target = ProcessPath(pid);
            string package = target != null && AppInfo.IsPackaged(target) ? Path.GetDirectoryName(target) : null;
            bool updated = false;
            ForEachSession((control, volumeControl, sessionPid) =>
            {
                string exe = ProcessPath(sessionPid);
                bool match = target == null ? sessionPid == pid
                    : exe != null && (exe.Equals(target, StringComparison.OrdinalIgnoreCase) ||
                                      package != null && package.Equals(Path.GetDirectoryName(exe), StringComparison.OrdinalIgnoreCase));
                if (!match) return;
                Guid none = Guid.Empty;
                int hr = volumeControl.SetMasterVolume(volume / 100f, ref none);
                if (hr >= 0 && muted != null) hr = volumeControl.SetMute(muted.Value, ref none);
                if (hr >= 0) updated = true;
            });
            return updated;
        }

        static void ForEachSession(Action<IAudioSessionControl2, ISimpleAudioVolume, int> action)
        {
            object enumerator = null, device = null, manager = null, list = null;
            try
            {
                enumerator = new MMDeviceEnumerator();
                IMMDevice d;
                int hr = ((IMMDeviceEnumerator)enumerator).GetDefaultAudioEndpoint(0 /* output */, 1 /* multimedia */, out d);
                if (hr == unchecked((int)0x80070490)) return;                            // no speakers connected
                Marshal.ThrowExceptionForHR(hr);
                device = d;
                Guid iid = typeof(IAudioSessionManager2).GUID;
                Marshal.ThrowExceptionForHR(d.Activate(ref iid, 23 /* CLSCTX_ALL */, IntPtr.Zero, out manager));
                IAudioSessionEnumerator sessions;
                Marshal.ThrowExceptionForHR(((IAudioSessionManager2)manager).GetSessionEnumerator(out sessions));
                list = sessions;
                int count;
                Marshal.ThrowExceptionForHR(sessions.GetCount(out count));
                for (int i = 0; i < count; i++)
                {
                    IAudioSessionControl control = null;
                    try
                    {
                        if (sessions.GetSession(i, out control) < 0 || control == null) continue;
                        var control2 = control as IAudioSessionControl2;
                        var volume = control as ISimpleAudioVolume;
                        uint pid;
                        if (control2 == null || volume == null || control2.GetProcessId(out pid) < 0 || pid == 0) continue;
                        action(control2, volume, (int)pid);
                    }
                    // A session can disappear at any point; skip it, not the whole list.
                    catch (COMException) { }
                    catch (InvalidComObjectException) { }
                    finally { Release(control); }
                }
            }
            finally { Release(list); Release(manager); Release(device); Release(enumerator); }
        }

        static void Release(object o) { if (o != null) Marshal.ReleaseComObject(o); }

        // ---- processes and windows ----

        [DllImport("kernel32", SetLastError = true)]
        static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder path, ref int size);
        [DllImport("kernel32")]
        static extern bool CloseHandle(IntPtr handle);

        /// <summary>The program's path, or null if it's gone or won't say (some anti-cheat games).</summary>
        public static string ProcessPath(int pid)
        {
            IntPtr h = OpenProcess(0x1000 /* query limited information */, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var path = new StringBuilder(32768);
                int size = path.Capacity;
                return QueryFullProcessImageName(h, 0, path, ref size) && size > 0 ? path.ToString() : null;
            }
            finally { CloseHandle(h); }
        }

        static string ProcessName(int pid)
        {
            try { using (var p = Process.GetProcessById(pid)) return p.ProcessName; }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
        }

        delegate bool EnumProc(IntPtr window, IntPtr state);
        [DllImport("user32")] static extern bool EnumWindows(EnumProc callback, IntPtr state);
        [DllImport("user32")] static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32")] static extern int GetWindowThreadProcessId(IntPtr window, out int pid);
        // Reads the title Windows keeps itself; unlike GetWindowText it can't hang on a frozen app.
        [DllImport("user32", CharSet = CharSet.Unicode)] static extern int InternalGetWindowText(IntPtr window, StringBuilder text, int max);

        static string WindowTitle(int pid)
        {
            string found = null;
            EnumWindows((window, state) =>
            {
                int owner;
                GetWindowThreadProcessId(window, out owner);
                if (owner != pid || !IsWindowVisible(window)) return true;
                var text = new StringBuilder(256);
                InternalGetWindowText(window, text, text.Capacity);
                if (string.IsNullOrWhiteSpace(text.ToString())) return true;
                found = text.ToString();
                return false;
            }, IntPtr.Zero);
            return found;
        }

        // ---- COM declarations (method order matters) ----

        [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
        class MMDeviceEnumerator { }

        [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IMMDeviceEnumerator
        {
            [PreserveSig] int EnumAudioEndpoints(int flow, int mask, out IntPtr devices);
            [PreserveSig] int GetDefaultAudioEndpoint(int flow, int role, out IMMDevice device);
        }

        [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IMMDevice
        {
            [PreserveSig] int Activate(ref Guid iid, int context, IntPtr parameters, [MarshalAs(UnmanagedType.IUnknown)] out object result);
        }

        [ComImport, Guid("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IAudioSessionManager2
        {
            [PreserveSig] int GetAudioSessionControl(IntPtr session, int flags, out IntPtr control);
            [PreserveSig] int GetSimpleAudioVolume(IntPtr session, int flags, out IntPtr volume);
            [PreserveSig] int GetSessionEnumerator(out IAudioSessionEnumerator sessions);
        }

        [ComImport, Guid("E2F5BB11-0570-40CA-ACDD-3AA01277DEE8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IAudioSessionEnumerator
        {
            [PreserveSig] int GetCount(out int count);
            [PreserveSig] int GetSession(int index, out IAudioSessionControl session);
        }

        [ComImport, Guid("F4B1A599-7266-4319-A8CA-E70ACB11E8CD"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IAudioSessionControl { }

        [ComImport, Guid("BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IAudioSessionControl2
        {
            [PreserveSig] int GetState(out int state);
            [PreserveSig] int GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] out string name);
            [PreserveSig] int SetDisplayName(IntPtr name, IntPtr context);
            [PreserveSig] int GetIconPath(out IntPtr path);
            [PreserveSig] int SetIconPath(IntPtr path, IntPtr context);
            [PreserveSig] int GetGroupingParam(IntPtr id);
            [PreserveSig] int SetGroupingParam(IntPtr id, IntPtr context);
            [PreserveSig] int RegisterAudioSessionNotification(IntPtr client);
            [PreserveSig] int UnregisterAudioSessionNotification(IntPtr client);
            [PreserveSig] int GetSessionIdentifier(out IntPtr id);
            [PreserveSig] int GetSessionInstanceIdentifier(out IntPtr id);
            [PreserveSig] int GetProcessId(out uint pid);
        }

        [ComImport, Guid("87CE5498-68D6-44E5-9215-6DA47EF883D8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface ISimpleAudioVolume
        {
            [PreserveSig] int SetMasterVolume(float level, ref Guid context);
            [PreserveSig] int GetMasterVolume(out float level);
            [PreserveSig] int SetMute([MarshalAs(UnmanagedType.Bool)] bool mute, ref Guid context);
            [PreserveSig] int GetMute([MarshalAs(UnmanagedType.Bool)] out bool mute);
        }
    }
}
