// What the installer asks the mixer to do: its logon task and firewall rule. Uses Windows' own
// interfaces directly. Hidden PowerShell, cmd and netsh did this before. Malware works that
// way too, Defender blocked an install, and the admin prompt only said "Windows Command Processor".
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;

namespace VolumeMixer
{
    static class Setup
    {
        const int OnPublicNetwork = 7;

        /// <summary>Runs a setup command and returns its exit code, or null if there's none in `args`.</summary>
        public static int? Run(string[] args)
        {
            string exe = Assembly.GetExecutingAssembly().Location;
            Func<int, string> arg = i => args.Length > i ? args[i] : "";
            try
            {
                switch (arg(0))
                {
                    case "--register-task": LogonTask.Register(arg(1), exe); return 0;
                    case "--unregister-task": LogonTask.Remove(arg(1)); return 0;
                    case "--public-network": return Networks.AnyPublic() ? OnPublicNetwork : 0;
                    // These two need admin rights. They only ever touch rules for this very program.
                    case "--allow-firewall": Firewall.Allow(arg(1), exe, int.Parse(arg(2), CultureInfo.InvariantCulture), arg(3) == "any"); return 0;
                    case "--remove-firewall": Firewall.Remove(exe); return 0;
                    default: return null;
                }
            }
            catch (Exception e)
            {
                Log.Open(Path.GetDirectoryName(exe));
                Log.Write("Setup " + args[0] + " failed: " + (e.InnerException ?? e).Message);
                return 1;
            }
        }
    }

    /// <summary>Calls on Windows' scripting objects, without needing their type libraries.</summary>
    static class Com
    {
        public static object Create(string progId) { return Activator.CreateInstance(Type.GetTypeFromProgID(progId, true)); }
        public static object Call(object o, string name, params object[] args) { return o.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, o, args, CultureInfo.InvariantCulture); }
        public static object Get(object o, string name) { return o.GetType().InvokeMember(name, BindingFlags.GetProperty, null, o, null, CultureInfo.InvariantCulture); }
        public static void Set(object o, string name, object value) { o.GetType().InvokeMember(name, BindingFlags.SetProperty, null, o, new[] { value }, CultureInfo.InvariantCulture); }
    }

    /// <summary>The scheduled task that starts the mixer when its user signs in, without extra rights.</summary>
    static class LogonTask
    {
        const int CreateOrUpdate = 6, InteractiveToken = 3;

        static object Folder()
        {
            object service = Com.Create("Schedule.Service");
            Com.Call(service, "Connect");
            return Com.Call(service, "GetFolder", "\\");
        }

        public static void Register(string name, string exe)
        {
            object folder = Folder();
            object task = Com.Call(folder, "RegisterTask", name, Xml(exe, WindowsIdentity.GetCurrent().User.Value), CreateOrUpdate, null, null, InteractiveToken, null);
            Com.Call(task, "Run", new object[] { null });
        }

        public static void Remove(string name)
        {
            object folder = Folder(), task;
            try { task = Com.Call(folder, "GetTask", name); }
            catch (TargetInvocationException e) { if (e.InnerException is FileNotFoundException) return; throw; }
            Com.Call(task, "Stop", 0);
            Com.Call(folder, "DeleteTask", name, 0);
        }

        public static string Xml(string exe, string user)
        {
            Func<string, string> x = SecurityElement.Escape;
            return "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" +
                "<RegistrationInfo><Description>Side Deck: control this PC's app volumes from other devices</Description></RegistrationInfo>" +
                "<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + x(user) + "</UserId><Delay>PT30S</Delay></LogonTrigger></Triggers>" +
                "<Principals><Principal id=\"Author\"><UserId>" + x(user) + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>" +
                "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" +
                "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit>" +
                "<RestartOnFailure><Interval>PT1M</Interval><Count>5</Count></RestartOnFailure></Settings>" +
                "<Actions Context=\"Author\"><Exec><Command>" + x(exe) + "</Command><WorkingDirectory>" + x(Path.GetDirectoryName(exe)) + "</WorkingDirectory></Exec></Actions></Task>";
        }
    }

    static class Firewall
    {
        const int Tcp = 6, Inbound = 1, AllowAction = 1, DomainAndPrivate = 1 | 2, AllProfiles = 0x7FFFFFFF;

        public static object Rule(string name, string exe, int port, bool publicToo)
        {
            if (port < 1 || port > 65535 || name.Length == 0) throw new ArgumentException("bad firewall rule");
            object rule = Com.Create("HNetCfg.FWRule");
            Com.Set(rule, "Name", name);
            Com.Set(rule, "Description", "Lets devices on the home network open Side Deck.");
            Com.Set(rule, "ApplicationName", exe);
            Com.Set(rule, "Protocol", Tcp);                      // before the port, which depends on it
            Com.Set(rule, "LocalPorts", port.ToString(CultureInfo.InvariantCulture));
            Com.Set(rule, "RemoteAddresses", "LocalSubnet");
            Com.Set(rule, "Direction", Inbound);
            Com.Set(rule, "Action", AllowAction);
            Com.Set(rule, "Profiles", publicToo ? AllProfiles : DomainAndPrivate);
            Com.Set(rule, "Enabled", true);
            return rule;
        }

        // Older rules go first: dismissing Windows' own "allow access?" prompt leaves a Block rule for
        // the program behind, and Block beats Allow.
        public static void Allow(string name, string exe, int port, bool publicToo)
        {
            object rule = Rule(name, exe, port, publicToo);
            Remove(exe);
            Com.Call(Rules(), "Add", rule);
        }

        public static void Remove(string exe)
        {
            object rules = Rules();
            foreach (object rule in ((IEnumerable)rules).Cast<object>().Where(r => exe.Equals(Com.Get(r, "ApplicationName") as string, StringComparison.OrdinalIgnoreCase)).ToList())
            {
                // Windows removes by name, and other programs' rules may share ours.
                string unique = "Side Deck " + Guid.NewGuid().ToString("N");
                Com.Set(rule, "Name", unique);
                Com.Call(rules, "Remove", unique);
            }
        }

        static object Rules() { return Com.Get(Com.Create("HNetCfg.FwPolicy2"), "Rules"); }
    }

    /// <summary>Whether Windows treats a connected network as Public. Tailscale's own adapter doesn't count.</summary>
    static class Networks
    {
        const int Connected = 1, PublicCategory = 0;

        [ComImport, Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B")]
        class NetworkListManager { }

        [ComImport, Guid("DCB00000-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
        interface INetworkListManager
        {
            [return: MarshalAs(UnmanagedType.IUnknown)] object GetNetworks(int flags);
            [return: MarshalAs(UnmanagedType.IUnknown)] object GetNetwork(Guid id);
            IEnumerable GetNetworkConnections();
        }

        [ComImport, Guid("DCB00005-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
        interface INetworkConnection
        {
            INetwork GetNetwork();
            bool IsConnectedToInternet { get; }
            bool IsConnected { get; }
            int GetConnectivity();
            Guid GetConnectionId();
            Guid GetAdapterId();
        }

        [ComImport, Guid("DCB00002-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
        interface INetwork
        {
            string GetName();
            void SetName(string name);
            string GetDescription();
            void SetDescription(string description);
            Guid GetNetworkId();
            int GetDomainType();
            [return: MarshalAs(UnmanagedType.IUnknown)] object GetNetworkConnections();
            void GetTimeCreatedAndConnected(out uint a, out uint b, out uint c, out uint d);
            bool IsConnectedToInternet { get; }
            bool IsConnected { get; }
            int GetConnectivity();
            int GetCategory();
        }

        public static bool AnyPublic() { return Connections().Any(c => c.Value == PublicCategory); }

        /// <summary>Connected adapters, other than Tailscale's, and their network category.</summary>
        public static List<KeyValuePair<string, int>> Connections()
        {
            var names = new Dictionary<Guid, string>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                Guid id;
                if (Guid.TryParse(nic.Id, out id)) names[id] = nic.Name + " " + nic.Description;
            }
            var found = new List<KeyValuePair<string, int>>();
            foreach (INetworkConnection c in ((INetworkListManager)new NetworkListManager()).GetNetworkConnections())
            {
                string name;
                if (!names.TryGetValue(c.GetAdapterId(), out name)) name = "";
                if (name.IndexOf("tailscale", StringComparison.OrdinalIgnoreCase) < 0) found.Add(new KeyValuePair<string, int>(name, c.GetNetwork().GetCategory()));
            }
            return found;
        }
    }
}
