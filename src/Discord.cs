// Optional Discord panel: talks to the Discord app on this PC over its local named pipe.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace VolumeMixer
{
    /// <summary>One connection to Discord. A reader thread hands responses to whoever asked and
    /// queues events. Every request has a deadline, so a frozen Discord can't freeze the mixer.</summary>
    sealed class DiscordPipe : IDisposable
    {
        const int MaxFrame = 16 * 1024 * 1024;

        sealed class Pending { public readonly ManualResetEventSlim Done = new ManualResetEventSlim(); public object Reply; }

        [DllImport("kernel32", SetLastError = true)]
        static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out int pid);

        readonly NamedPipeClientStream _pipe;
        readonly ConcurrentDictionary<string, Pending> _waiting = new ConcurrentDictionary<string, Pending>();
        readonly Pending _hello = new Pending();
        readonly object _writeGate = new object();
        volatile bool _closed;
        int _nonce;

        public readonly ConcurrentQueue<object> Events = new ConcurrentQueue<object>();
        /// <summary>Set when an event arrives or the connection ends.</summary>
        public readonly AutoResetEvent Activity = new AutoResetEvent(false);
        public int TimeoutMs = 8000;
        public bool Closed { get { return _closed; } }

        DiscordPipe(NamedPipeClientStream pipe)
        {
            _pipe = pipe;
            new Thread(ReadLoop) { IsBackground = true, Name = "discord-read" }.Start();
        }

        /// <summary>Connects to the first pipe whose server really is Discord.</summary>
        public static DiscordPipe Connect(string prefix = "discord-ipc-", Func<string, bool> isDiscord = null)
        {
            isDiscord = isDiscord ?? (path => path != null && path.IndexOf("discord", StringComparison.OrdinalIgnoreCase) >= 0);
            for (int i = 0; i < 10; i++)
            {
                var pipe = new NamedPipeClientStream(".", prefix + i, PipeDirection.InOut, PipeOptions.Asynchronous);
                try
                {
                    pipe.Connect(0);
                    int pid;
                    if (GetNamedPipeServerProcessId(pipe.SafePipeHandle, out pid) && isDiscord(WindowsAudio.ProcessPath(pid)))
                        return new DiscordPipe(pipe);
                }
                catch (TimeoutException) { }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                pipe.Dispose();
            }
            return null;
        }

        public void Dispose()
        {
            _closed = true;
            try { _pipe.Dispose(); } catch (IOException) { }
            _hello.Done.Set();
            foreach (var p in _waiting.Values) p.Done.Set();
            Activity.Set();
        }

        void ReadLoop()
        {
            try
            {
                var header = new byte[8];
                while (!_closed)
                {
                    ReadExactly(header, 8);
                    int op = BitConverter.ToInt32(header, 0), length = BitConverter.ToInt32(header, 4);
                    if (length < 0 || length > MaxFrame) throw new InvalidDataException("bad frame length");
                    var body = new byte[length];
                    ReadExactly(body, length);
                    if (op == 2) break;                              // Discord is closing the connection
                    if (op == 3) { Send(4, body); continue; }        // ping: answer with pong
                    object message = Json.Parse(Encoding.UTF8.GetString(body));
                    string nonce = Json.Str(message, "nonce");
                    Pending waiting;
                    if (nonce != null)
                    {
                        if (_waiting.TryRemove(nonce, out waiting)) { waiting.Reply = message; waiting.Done.Set(); }
                    }
                    else if (!_hello.Done.IsSet) { _hello.Reply = message; _hello.Done.Set(); }
                    else
                    {
                        if (Events.Count < 1000) Events.Enqueue(message);
                        Activity.Set();
                    }
                }
            }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
            catch (OperationCanceledException) { }
            catch (Exception e) { Log.Error("discord_read", e); }
            Dispose();
        }

        void ReadExactly(byte[] buffer, int count)
        {
            for (int got = 0; got < count;)
            {
                int n = _pipe.Read(buffer, got, count - got);
                if (n == 0) throw new EndOfStreamException();
                got += n;
            }
        }

        void Send(int op, byte[] body)
        {
            byte[] frame = BitConverter.GetBytes(op).Concat(BitConverter.GetBytes(body.Length)).Concat(body).ToArray();
            bool sent = false;
            lock (_writeGate)
                try { sent = _pipe.WriteAsync(frame, 0, frame.Length).Wait(TimeoutMs); }
                catch (AggregateException e) { Dispose(); throw new IOException("Discord connection lost", e.InnerException); }
                catch (InvalidOperationException) { }
            if (!sent) { Dispose(); throw new IOException("Discord is not accepting data"); }
        }

        public bool Handshake(string clientId)
        {
            Send(0, Encoding.UTF8.GetBytes(Json.Write(new { v = 1, client_id = clientId })));
            _hello.Done.Wait(TimeoutMs);
            return _hello.Reply != null && Json.Str(_hello.Reply, "evt") != "ERROR";
        }

        /// <summary>Sends a command and returns the whole reply. Closes the connection and throws
        /// if Discord doesn't answer in time.</summary>
        public object Command(string cmd, object args = null, string evt = null, int timeoutMs = 0)
        {
            if (_closed) throw new IOException("Discord connection lost");
            string nonce = Interlocked.Increment(ref _nonce).ToString(CultureInfo.InvariantCulture);
            var message = new Dictionary<string, object> { { "cmd", cmd }, { "nonce", nonce } };
            if (args != null) message["args"] = args;
            if (evt != null) message["evt"] = evt;
            var pending = new Pending();
            _waiting[nonce] = pending;
            Send(1, Encoding.UTF8.GetBytes(Json.Write(message)));
            if (_closed || !pending.Done.Wait(timeoutMs > 0 ? timeoutMs : TimeoutMs) || pending.Reply == null)
            {
                Dispose();
                throw new IOException("Discord did not answer " + cmd);
            }
            return pending.Reply;
        }
    }

    interface IDiscord
    {
        bool Connected { get; }
        void SetUser(string userId, int? volume, bool? mute);
        object Sounds();
        bool Play(string soundId, string guildId);
    }

    sealed class DiscordService : IDiscord
    {
        public const string TokenName = "DISCORD_TOKEN", RefreshName = "DISCORD_REFRESH_TOKEN";
        const int LeaveGraceMs = 3000, HeartbeatMs = 5000, AskMs = 120000, NotSignedIn = 4006;
        static readonly string[] VoiceEvents = { "VOICE_STATE_CREATE", "VOICE_STATE_UPDATE", "VOICE_STATE_DELETE" };

        readonly Config _config;
        readonly Hub _hub;
        readonly Func<DiscordPipe> _connect;
        volatile DiscordPipe _pipe;
        DateTime _askAgainAfter = DateTime.MinValue, _renewAfter = DateTime.MinValue;
        /// <summary>Posts to Discord's token address and returns its answer. Replaced in tests.</summary>
        public Func<Dictionary<string, string>, object> TokenRequest = PostToken;

        public DiscordService(Config config, Hub hub, Func<DiscordPipe> connect = null)
        {
            _config = config;
            _hub = hub;
            _connect = connect ?? (() => DiscordPipe.Connect());
        }

        public bool Connected { get { var p = _pipe; return p != null && !p.Closed; } }

        DiscordPipe Pipe()
        {
            var p = _pipe;
            if (p == null || p.Closed) throw new IOException("Discord is not connected");
            return p;
        }

        // ---- used by the API ----

        public void SetUser(string userId, int? volume, bool? mute)
        {
            var args = new Dictionary<string, object> { { "user_id", userId } };
            if (volume != null) args["volume"] = volume.Value;
            if (mute != null) args["mute"] = mute.Value;
            Pipe().Command("SET_USER_VOICE_SETTINGS", args);
        }

        public object Sounds()
        {
            var pipe = Pipe();
            var sounds = Json.Arr(Json.Get(pipe.Command("GET_SOUNDBOARD_SOUNDS"), "data")).Where(s => Id(Json.Get(s, "sound_id")) != null)
                .Select(s => (object)new
                {
                    sound_id = Id(Json.Get(s, "sound_id")),
                    guild_id = Id(Json.Get(s, "guild_id")),
                    emoji_id = Id(Json.Get(s, "emoji_id")),
                    emoji_name = Json.Str(s, "emoji_name"),
                    name = string.IsNullOrEmpty(Json.Str(s, "name")) ? "?" : Json.Str(s, "name"),
                }).ToArray();
            var guilds = new Dictionary<string, string>();
            foreach (object g in Json.Arr(Json.Get(Json.Get(pipe.Command("GET_GUILDS"), "data"), "guilds")))
                if (Id(Json.Get(g, "id")) != null) guilds[Id(Json.Get(g, "id"))] = Json.Str(g, "name") ?? "?";
            return new { sounds, guilds };
        }

        public bool Play(string soundId, string guildId)
        {
            var args = new Dictionary<string, object> { { "sound_id", soundId } };
            if (guildId != null && guildId != "0") args["guild_id"] = guildId;
            return Json.Str(Pipe().Command("PLAY_SOUNDBOARD_SOUND", args), "evt") != "ERROR";
        }

        /// <summary>A Discord ID as a string of digits, or null. IDs end up in page markup and
        /// addresses, so nothing else is let through.</summary>
        public static string Id(object value)
        {
            string s = value as string ?? (value is int || value is long ? Convert.ToString(value, CultureInfo.InvariantCulture) : null);
            return s != null && Regex.IsMatch(s, @"^[0-9]{1,25}\z") ? s : null;
        }

        // ---- signing in to Discord ----

        // Discord's access token lasts a week. The refresh token gets a new one without asking the user.
        public bool SignIn(DiscordPipe pipe)
        {
            if (!pipe.Handshake(_config.DiscordId)) return false;
            string token = Credentials.Get(_config.Namespace, TokenName);      // a read error must not start a new sign-in
            if (token != null && Authenticate(pipe, token)) return true;
            if (_config.DiscordSecret.Length == 0) return false;

            string refresh = Credentials.Get(_config.Namespace, RefreshName);
            if (refresh != null)
            {
                if (DateTime.UtcNow < _renewAfter) return false;
                _renewAfter = DateTime.UtcNow.AddMinutes(1);
                // Throws when discord.com can't be reached: that's no reason to bother the user.
                token = GetToken(new Dictionary<string, string> { { "grant_type", "refresh_token" }, { "refresh_token", refresh } });
                _renewAfter = DateTime.UtcNow.AddHours(1);
                if (token != null && Authenticate(pipe, token)) { Log.Write("Discord sign-in renewed"); return true; }
            }

            if (DateTime.UtcNow < _askAgainAfter) return false;
            Log.Write("Asking for permission in Discord");
            _askAgainAfter = DateTime.UtcNow.AddDays(1);                        // declined or ignored: don't nag
            var asked = System.Diagnostics.Stopwatch.StartNew();
            object reply;
            try { reply = pipe.Command("AUTHORIZE", new { client_id = _config.DiscordId, scopes = new[] { "rpc", "rpc.voice.read", "rpc.voice.write" } }, null, AskMs); }
            catch (IOException)
            {
                if (asked.ElapsedMilliseconds < AskMs) _askAgainAfter = DateTime.UtcNow.AddMinutes(1);      // Discord closed, and the question with it
                throw;
            }
            string code = Json.Str(Json.Get(reply, "data"), "code");
            if (code == null) return false;
            _askAgainAfter = DateTime.UtcNow.AddMinutes(10);                    // approved: if the rest fails, try again soon
            token = GetToken(new Dictionary<string, string> { { "grant_type", "authorization_code" }, { "code", code }, { "redirect_uri", "http://localhost:" + _config.Port } });
            return token != null && Authenticate(pipe, token);
        }

        static bool Authenticate(DiscordPipe pipe, string token)
        {
            return Json.Str(pipe.Command("AUTHENTICATE", new { access_token = token }), "evt") != "ERROR";
        }

        /// <summary>Gets and stores new tokens. Null if Discord says the code or refresh token is no
        /// longer valid; throws on any other problem.</summary>
        string GetToken(Dictionary<string, string> fields)
        {
            fields["client_id"] = _config.DiscordId;
            fields["client_secret"] = _config.DiscordSecret;
            object reply = TokenRequest(fields);
            if (Json.Str(reply, "error") == "invalid_grant") return null;
            string token = Json.Str(reply, "access_token"), refresh = Json.Str(reply, "refresh_token");
            if (token == null) throw new IOException("Discord returned no token (" + (Json.Str(reply, "error") ?? "no reason given") + ")");
            if (refresh != null) Credentials.Set(_config.Namespace, RefreshName, refresh);      // first: it's the one that can't be replaced
            Credentials.Set(_config.Namespace, TokenName, token);
            return token;
        }

        static object PostToken(Dictionary<string, string> fields)
        {
            byte[] body = Encoding.ASCII.GetBytes(string.Join("&", fields.Select(f => f.Key + "=" + Uri.EscapeDataString(f.Value))));
            var request = (HttpWebRequest)WebRequest.Create("https://discord.com/api/oauth2/token");
            request.Method = "POST";
            request.ContentType = "application/x-www-form-urlencoded";
            request.UserAgent = "DiscordBot (local, 1.0)";
            request.Timeout = request.ReadWriteTimeout = 15000;
            request.AllowAutoRedirect = false;
            try
            {
                using (var s = request.GetRequestStream()) s.Write(body, 0, body.Length);
                using (var response = request.GetResponse()) return ReadJson(response);
            }
            catch (WebException e)
            {
                using (var response = e.Response as HttpWebResponse)
                {
                    if (response != null && response.StatusCode == HttpStatusCode.BadRequest) return ReadJson(response);     // says why
                    throw new IOException("Could not get a Discord token: " + e.Message, e);
                }
            }
        }

        static object ReadJson(WebResponse response)
        {
            using (var reader = new StreamReader(response.GetResponseStream())) return Json.Parse(reader.ReadToEnd());
        }

        // ---- following the voice channel ----

        public static Dictionary<string, object> ParseUser(object voiceState)
        {
            object user = Json.Get(voiceState, "user");
            string id = Id(Json.Get(user, "id")), avatar = Json.Str(user, "avatar");
            if (id == null) return null;
            return new Dictionary<string, object>
            {
                { "id", id },
                { "name", Json.Str(user, "global_name") ?? Json.Str(user, "username") ?? "?" },
                { "avatar", avatar != null && Regex.IsMatch(avatar, @"^(a_)?[a-f0-9]{32}\z")
                    ? "https://cdn.discordapp.com/avatars/" + id + "/" + avatar + ".png?size=64" : null },
                { "volume", Json.Int(Json.Get(voiceState, "volume"), 0, 200) ?? 100 },
                { "mute", Equals(Json.Get(voiceState, "mute"), true) },
            };
        }

        public void Run()
        {
            while (true)
            {
                try
                {
                    var pipe = _connect();
                    if (pipe != null)
                        try
                        {
                            if (SignIn(pipe)) { _pipe = pipe; Follow(pipe); }
                        }
                        finally { _pipe = null; pipe.Dispose(); }
                }
                catch (IOException e) { Log.Error("discord", e); }           // Discord closed or stopped answering
                catch (Exception e) { Log.Error("discord", e, true); }
                _hub.Publish("discord_voice", new { in_call = false });
                Thread.Sleep(5000);
            }
        }

        // Events give an instant response; the poll every second corrects anything missed. Discord
        // only keeps a channel's member list accurate while we're subscribed to it.
        void Follow(DiscordPipe pipe)
        {
            string subscribed = null, channelName = "", lastSent = null;
            var users = new List<Dictionary<string, object>>();
            var missingSince = new Dictionary<string, long>();
            var clock = System.Diagnostics.Stopwatch.StartNew();
            long lastSentAt = -HeartbeatMs;
            while (true)
            {
                object ev;
                while (pipe.Events.TryDequeue(out ev))
                {
                    string name = Json.Str(ev, "evt");
                    var user = ParseUser(Json.Get(ev, "data"));
                    if (user == null) continue;
                    if (name == "VOICE_STATE_CREATE" || name == "VOICE_STATE_UPDATE") { Put(users, user); missingSince.Remove((string)user["id"]); }
                    else if (name == "VOICE_STATE_DELETE") users.RemoveAll(u => u["id"].Equals(user["id"]));
                }

                object channel = Json.Get(pipe.Command("GET_SELECTED_VOICE_CHANNEL"), "data");
                if (Equals(Json.Get(channel, "code"), NotSignedIn)) throw new IOException("Discord ended the sign-in");     // reconnecting renews it
                string current = Id(Json.Get(channel, "id"));
                if (current != subscribed)
                {
                    if (subscribed != null) foreach (string e in VoiceEvents) pipe.Command("UNSUBSCRIBE", new { channel_id = subscribed }, e);
                    if (current != null)
                    {
                        foreach (string e in VoiceEvents) pipe.Command("SUBSCRIBE", new { channel_id = current }, e);
                        channel = Json.Get(pipe.Command("GET_SELECTED_VOICE_CHANNEL"), "data");
                    }
                    subscribed = current;
                    users.Clear();
                    missingSince.Clear();
                }
                if (current != null && channel != null)
                {
                    channelName = Json.Str(channel, "name") ?? channelName;
                    var polled = Json.Arr(Json.Get(channel, "voice_states")).Select(ParseUser).Where(u => u != null).ToList();
                    foreach (var u in polled) Put(users, u);
                    // Someone missing from the poll gets a moment, so a brief lag doesn't flash them out and back.
                    long now = clock.ElapsedMilliseconds;
                    foreach (var u in users.ToArray())
                    {
                        string id = (string)u["id"];
                        long since;
                        if (polled.Any(p => p["id"].Equals(id))) missingSince.Remove(id);
                        else if (!missingSince.TryGetValue(id, out since)) missingSince[id] = now;
                        else if (now - since >= LeaveGraceMs) { users.Remove(u); missingSince.Remove(id); }
                    }
                }

                object state = current == null ? (object)new { in_call = false }
                    : new { in_call = true, channel = channelName, users = users.ToArray() };
                string text = Json.Write(state);
                if (text != lastSent || clock.ElapsedMilliseconds - lastSentAt >= HeartbeatMs)
                {
                    _hub.Publish("discord_voice", Json.Parse(text));          // a copy; `users` keeps changing
                    lastSent = text;
                    lastSentAt = clock.ElapsedMilliseconds;
                }
                if (pipe.Activity.WaitOne(1000)) Thread.Sleep(50);
                if (pipe.Closed) throw new IOException("Discord connection lost");
            }
        }

        static void Put(List<Dictionary<string, object>> users, Dictionary<string, object> user)
        {
            int at = users.FindIndex(u => u["id"].Equals(user["id"]));
            if (at < 0) users.Add(user); else users[at] = user;
        }
    }
}
