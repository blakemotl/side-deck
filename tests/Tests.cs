// Test runner. Every method in Unit, Certs, Pipes and Web marked [Test] runs, all at once.
// Uses its own Credential Manager namespace and only listens on loopback.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

namespace VolumeMixer
{
    [AttributeUsage(AttributeTargets.Method)]
    sealed class TestAttribute : Attribute { }

    static class Tests
    {
        public static readonly string Ns = "volume-mixer-test-" + Process.GetCurrentProcess().Id;     // so runs can overlap
        static int _count;

        static int Main(string[] args)
        {
            ThreadPool.SetMinThreads(64, 64);
            var failures = new ConcurrentQueue<string>();
            var clock = Stopwatch.StartNew();
            var tests = Assembly.GetExecutingAssembly().GetTypes().SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public))
                .Where(m => m.IsDefined(typeof(TestAttribute), false) && (args.Length == 0 || args.Any(a => m.Name.Contains(a)))).ToArray();
            try
            {
                Task.WaitAll(tests.Select(m => Task.Factory.StartNew(() =>
                {
                    try { m.Invoke(null, null); Console.WriteLine("ok    " + m.DeclaringType.Name + "." + m.Name); }
                    catch (TargetInvocationException e)
                    {
                        failures.Enqueue(m.Name);
                        Console.WriteLine("FAIL  " + m.DeclaringType.Name + "." + m.Name + "\n      " + e.InnerException);
                    }
                }, TaskCreationOptions.LongRunning)).ToArray());
            }
            finally
            {
                foreach (string suffix in new[] { "", "-a", "-b", "-c", "-d", "-e", "-f" })
                {
                    Keys.DeleteAll(Ns + suffix);
                    foreach (string name in new[] { "PASSWORD", "PASSWORD_HASH", "SECRET_KEY", "DISCORD_TOKEN", "DISCORD_REFRESH_TOKEN", "X" }) Credentials.Delete(Ns + suffix, name);
                }
                foreach (string dir in Temp) try { Directory.Delete(dir, true); } catch (IOException) { }
            }
            Console.WriteLine("\n{0} tests, {1} checks, {2} failed, {3:0.0}s", tests.Length, _count, failures.Count, clock.Elapsed.TotalSeconds);
            return tests.Length > 0 && failures.IsEmpty ? 0 : 1;
        }

        static readonly ConcurrentBag<string> Temp = new ConcurrentBag<string>();

        public static string TempDir()
        {
            string dir = Path.Combine(Path.GetTempPath(), "vmtest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            Temp.Add(dir);
            return dir;
        }

        /// <summary>Runs an action shortly, on its own thread. (An unreferenced Timer can be collected before it fires.)</summary>
        public static void Later(int ms, Action action) { new Thread(() => { Thread.Sleep(ms); action(); }) { IsBackground = true }.Start(); }

        public static void Check(bool ok, string what)
        {
            Interlocked.Increment(ref _count);
            if (!ok) throw new Exception("not true: " + what);
        }

        public static void Same(object actual, object expected, string what = "value")
        {
            Interlocked.Increment(ref _count);
            if (!Equals(actual, expected)) throw new Exception(what + " is <" + actual + ">, expected <" + expected + ">");
        }

        public static void Throws<T>(Action action, string what) where T : Exception
        {
            Interlocked.Increment(ref _count);
            try { action(); }
            catch (T) { return; }
            throw new Exception("no " + typeof(T).Name + " for " + what);
        }
    }
}
