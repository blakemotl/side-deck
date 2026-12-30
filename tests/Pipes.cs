// A stand-in for the Discord app, on a pipe with a different name.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Threading;

namespace VolumeMixer
{
    sealed class FakeDiscord : IDisposable
    {
        public readonly string Prefix = "vmtest-" + Guid.NewGuid().ToString("N") + "-";
        public readonly List<string> Commands = new List<string>();
        public volatile string Channel = "500", Freeze = "", Refuse = "", GoodToken = null;
        public volatile int ChannelError;
        public volatile object[] Users = new object[0];
        readonly NamedPipeServerStream _pipe;
        readonly object _gate = new object();

        public FakeDiscord()
        {
            _pipe = new NamedPipeServerStream(Prefix + "0", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            new Thread(Serve) { IsBackground = true }.Start();
        }

        public static object User(string id, string name, int volume = 100, string avatar = null)
        {
            return new { volume, mute = false, user = new { id, username = "raw", global_name = name, avatar } };
        }

        public void Send(int op, object message) { SendRaw(op, Encoding.UTF8.GetBytes(Json.Write(message))); }

        public void SendRaw(int op, byte[] body, int? length = null)
        {
            byte[] frame = BitConverter.GetBytes(op).Concat(BitConverter.GetBytes(length ?? body.Length)).Concat(body).ToArray();
            lock (_gate) _pipe.WriteAsync(frame, 0, frame.Length).Wait();
        }

        byte[] Read(int n)
        {
            var b = new byte[n];
            for (int got = 0; got < n;) { int r = _pipe.Read(b, got, n - got); if (r == 0) throw new EndOfStreamException(); got += r; }
            return b;
        }

        void Serve()
        {
            try
            {
                _pipe.WaitForConnection();
                while (true)
                {
                    byte[] head = Read(8);
                    int op = BitConverter.ToInt32(head, 0);
                    string text = Encoding.UTF8.GetString(Read(BitConverter.ToInt32(head, 4)));
                    if (op == 4) { lock (Commands) Commands.Add("PONG " + text); continue; }
                    object m = Json.Parse(text), args = Json.Get(m, "args");
                    string cmd = op == 0 ? "HELLO" : Json.Str(m, "cmd"), nonce = Json.Str(m, "nonce");
                    lock (Commands) Commands.Add(cmd + (Json.Str(m, "evt") == null ? "" : " " + Json.Str(m, "evt")) + (args == null ? "" : " " + Json.Write(args)));
                    if (cmd == Freeze) continue;
                    if (cmd == Refuse) { Send(1, new { cmd, nonce, evt = "ERROR", data = new { code = 4000 } }); continue; }
                    if (cmd == "AUTHENTICATE" && GoodToken != null && Json.Str(args, "access_token") != GoodToken) { Send(1, new { cmd, nonce, evt = "ERROR", data = new { code = 4009 } }); continue; }
                    if (cmd == "GET_SELECTED_VOICE_CHANNEL" && ChannelError != 0) { Send(1, new { cmd, nonce, evt = "ERROR", data = new { code = ChannelError } }); continue; }
                    object data = new { };
                    if (cmd == "AUTHORIZE") data = new { code = "the-code" };
                    if (cmd == "GET_SELECTED_VOICE_CHANNEL") data = Channel == null ? null : new { id = Channel, name = "Lounge", voice_states = Users };
                    if (cmd == "GET_SOUNDBOARD_SOUNDS") data = new object[] { new { sound_id = "7", guild_id = "8", name = "<b>", emoji_id = "\"><img" }, new { sound_id = "x" } };
                    if (cmd == "GET_GUILDS") data = new { guilds = new object[] { new { id = "8", name = "Guild" } } };
                    Send(1, op == 0 ? (object)new { cmd = "DISPATCH", evt = "READY", data } : new { cmd, nonce, data });
                }
            }
            catch (Exception) { }
        }

        public DiscordPipe Connect(int timeoutMs = 1000)
        {
            for (int i = 0; i < 50; i++)
            {
                var p = DiscordPipe.Connect(Prefix, path => true);
                if (p != null) { p.TimeoutMs = timeoutMs; return p; }
                Thread.Sleep(20);
            }
            return null;
        }

        public bool Saw(string start) { lock (Commands) return Commands.Any(c => c.StartsWith(start)); }
        public void Dispose() { _pipe.Dispose(); }
    }

    static class Pipes
    {
        [Test] public static void PipeBasics()
        {
            using (var d = new FakeDiscord())
            {
                Tests.Same(DiscordPipe.Connect(d.Prefix), null, "a program that isn't Discord");
            }
            using (var d = new FakeDiscord())
            using (var p = d.Connect())
            {
                Tests.Check(p.Handshake("1"), "hello");
                Tests.Check(Json.Get(p.Command("GET_GUILDS"), "data") != null, "reply");
                d.Send(3, new { ping = 1 });
                d.Send(1, new { cmd = "DISPATCH", evt = "VOICE_STATE_DELETE", data = new { } });
                Tests.Check(p.Activity.WaitOne(2000) && p.Events.Count == 1, "event");
                d.Send(1, new { nonce = "nobody", data = 1 });
                Tests.Check(p.Command("GET_GUILDS") != null, "after a stray reply"); Tests.Check(d.Saw("PONG {\"ping\":1}"), "answers pings");
                d.SendRaw(1, new byte[0], int.MaxValue);
                Tests.Check(SpinWait.SpinUntil(() => p.Closed, 2000), "drops a bogus frame");
                Tests.Throws<IOException>(() => p.Command("GET_GUILDS"), "using a closed connection");
            }
        }

        [Test] public static void FrozenDiscord()        // used to hang the panel for good
        {
            using (var d = new FakeDiscord { Freeze = "GET_GUILDS" })
            using (var p = d.Connect(500))
            {
                p.Handshake("1");
                var clock = Stopwatch.StartNew();
                Tests.Throws<IOException>(() => p.Command("GET_GUILDS"), "no answer");
                Tests.Check(clock.ElapsedMilliseconds < 3000 && p.Closed, "gives up quickly");
            }
            using (var d = new FakeDiscord { Freeze = "HELLO" }) using (var p = d.Connect(300)) Tests.Check(!p.Handshake("1"), "no hello");
            using (var p = new FakeDiscord().Connect(5000))
            {
                p.Handshake("1");
                Tests.Check(!p.Closed, "open");
            }
            using (var d = new FakeDiscord { Freeze = "GET_GUILDS" })
            using (var p = d.Connect(10000))
            {
                p.Handshake("1");
                var clock = Stopwatch.StartNew();
                Tests.Later(200, d.Dispose);
                Tests.Throws<IOException>(() => p.Command("GET_GUILDS"), "Discord exits while we wait");
                Tests.Check(clock.ElapsedMilliseconds < 5000, "noticed at once");
            }
        }

        static object Voice(Hub hub, Func<object, bool> until, int ms = 8000)
        {
            long since = 0;
            var clock = Stopwatch.StartNew();
            object last = null;
            while (clock.ElapsedMilliseconds < ms)
            {
                var got = hub.Wait(ref since, 500);
                if (got.TryGetValue("discord_voice", out last))
                {
                    last = Json.Parse(Json.Write(last));
                    if (until(last)) return last;
                }
            }
            throw new Exception("never happened; last state " + Json.Write(last));
        }

        static string[] UserNames(object state) { return Json.Arr(Json.Get(state, "users")).Select(u => Json.Str(u, "name")).ToArray(); }

        [Test] public static void DiscordSignIn()
        {
            string ns = Tests.Ns + "-e";
            var config = new Config { Namespace = ns, DiscordId = "1", DiscordSecret = "s", Port = 5000 };
            Func<string> access = () => Credentials.Get(ns, DiscordService.TokenName), refresh = () => Credentials.Get(ns, DiscordService.RefreshName);
            var requests = new List<Dictionary<string, string>>();
            Func<object> answer = null;
            Func<DiscordService> start = () => new DiscordService(config, new Hub()) { TokenRequest = f => { requests.Add(f); return Json.Parse(Json.Write(answer())); } };
            // One connection to a Discord that accepts only `good`; returns whether sign-in worked and whether the user was asked.
            Func<DiscordService, string, string, string> connect = (service, good, refuse) =>
            {
                using (var d = new FakeDiscord { GoodToken = good, Refuse = refuse })
                using (var p = d.Connect(5000))
                {
                    string result;
                    try { result = service.SignIn(p) ? "in" : "out"; } catch (IOException) { result = "error"; }
                    return result + (d.Saw("AUTHORIZE") ? ", asked" : "");
                }
            };

            // Installed before refresh tokens were kept: one last question.
            Credentials.Set(ns, DiscordService.TokenName, "a0");
            answer = () => new { access_token = "a1", refresh_token = "r1" };
            Tests.Same(connect(start(), "a1", ""), "in, asked", "no refresh token yet");
            Tests.Same(requests[0]["grant_type"] + requests[0]["code"] + requests[0]["client_secret"] + requests[0]["redirect_uri"], "authorization_codethe-codeshttp://localhost:5000");
            Tests.Same(access() + refresh(), "a1r1", "both kept");
            Tests.Same(connect(start(), "a1", ""), "in", "still valid"); Tests.Same(requests.Count, 1, "nothing to renew");

            // A week later.
            answer = () => new { access_token = "a2", refresh_token = "r2" };
            Tests.Same(connect(start(), "a2", ""), "in", "renewed without asking");
            Tests.Same(requests[1]["grant_type"] + requests[1]["refresh_token"], "refresh_tokenr1"); Tests.Same(access() + refresh(), "a2r2", "new ones kept");
            answer = () => new { access_token = "a3" };
            Tests.Same(connect(start(), "a3", ""), "in"); Tests.Same(access() + refresh(), "a3r2", "same refresh token stays valid");

            // Problems on the way to discord.com don't lead to a question.
            var offline = start();
            answer = () => { throw new IOException("offline"); };
            Tests.Same(connect(offline, "a4", ""), "error", "offline"); Tests.Same(connect(offline, "a4", ""), "out", "waits before retrying");
            answer = () => new { error = "invalid_client" };
            Tests.Same(connect(start(), "a4", ""), "error", "wrong app secret"); Tests.Same(access() + refresh(), "a3r2", "kept for later");

            // Permission withdrawn: ask, but only once.
            answer = () => new { error = "invalid_grant" };
            var declined = start();
            Tests.Same(connect(declined, "a5", "AUTHORIZE"), "out, asked", "declined"); Tests.Same(connect(declined, "a5", "AUTHORIZE"), "out", "not asked again");
        }

        [Test] public static void DiscordEndsSignIn()
        {
            string ns = Tests.Ns + "-f";
            Credentials.Set(ns, DiscordService.TokenName, "tok");
            using (var d = new FakeDiscord())
            {
                var hub = new Hub();
                bool once = false;
                var service = new DiscordService(new Config { Namespace = ns, DiscordId = "1", DiscordSecret = "", Port = 1 }, hub, () => { if (once) return null; once = true; return d.Connect(); });
                new Thread(service.Run) { IsBackground = true }.Start();
                Voice(hub, s => Equals(Json.Get(s, "in_call"), true));
                d.ChannelError = 4006; Voice(hub, s => Equals(Json.Get(s, "in_call"), false));
                Tests.Check(!service.Connected, "reconnects to renew");
            }
        }

        [Test] public static void VoiceChannel()
        {
            string ns = Tests.Ns + "-c";
            Credentials.Set(ns, "DISCORD_TOKEN", "tok");
            var config = new Config { Namespace = ns, DiscordId = "1", DiscordSecret = "", Port = 1 };
            var hub = new Hub();
            using (var d = new FakeDiscord { Users = new[] { FakeDiscord.User("1", "Ann", 150, new string('a', 32)), FakeDiscord.User("2", "Bob", 100, "../x") } })
            {
                bool once = false;
                var service = new DiscordService(config, hub, () => { if (once) return null; once = true; return d.Connect(); });
                new Thread(service.Run) { IsBackground = true }.Start();
                var state = Voice(hub, s => UserNames(s).Length == 2);
                Tests.Check(d.Saw("AUTHENTICATE {\"access_token\":\"tok\"}") && !d.Saw("AUTHORIZE"), "uses the stored sign-in");
                var ann = Json.Arr(Json.Get(state, "users"))[0];
                Tests.Same(Json.Get(ann, "volume"), 150); Tests.Same(Json.Str(ann, "avatar"), "https://cdn.discordapp.com/avatars/1/" + new string('a', 32) + ".png?size=64");
                Tests.Same(Json.Get(Json.Arr(Json.Get(state, "users"))[1], "avatar"), null, "odd avatar"); Tests.Check(d.Saw("SUBSCRIBE VOICE_STATE_UPDATE {\"channel_id\":\"500\"}"), "follows the channel");

                d.Send(1, new { cmd = "DISPATCH", evt = "VOICE_STATE_CREATE", data = FakeDiscord.User("3", "Cy") });
                Voice(hub, s => UserNames(s).Contains("Cy"));
                d.Users = new[] { FakeDiscord.User("1", "Ann") };                         // Bob and Cy leave without an event
                Voice(hub, s => UserNames(s).Length == 1);

                Tests.Check(service.Connected, "connected");
                service.SetUser("1", 120, null); Tests.Check(d.Saw("SET_USER_VOICE_SETTINGS {\"user_id\":\"1\",\"volume\":120}"), "sets volume");
                object sounds = Json.Parse(Json.Write(service.Sounds()));
                Tests.Same(Json.Arr(Json.Get(sounds, "sounds")).Length, 1, "usable sounds"); Tests.Same(Json.Get(Json.Arr(Json.Get(sounds, "sounds"))[0], "emoji_id"), null, "odd emoji id");
                Tests.Same(Json.Str(Json.Get(sounds, "guilds"), "8"), "Guild"); Tests.Check(service.Play("7", "8"), "plays");
                d.Refuse = "PLAY_SOUNDBOARD_SOUND"; Tests.Check(!service.Play("7", "0"), "refusal"); Tests.Check(d.Saw("PLAY_SOUNDBOARD_SOUND {\"sound_id\":\"7\"}"), "default sounds have no server");

                d.Channel = null; Voice(hub, s => Equals(Json.Get(s, "in_call"), false));
                d.Channel = "501"; Voice(hub, s => Equals(Json.Get(s, "in_call"), true));
                d.Send(2, new { }); Voice(hub, s => Equals(Json.Get(s, "in_call"), false));
                Tests.Check(!service.Connected, "disconnected"); Tests.Throws<IOException>(() => service.SetUser("1", 1, null), "setting a volume while disconnected");
            }
        }
    }
}
