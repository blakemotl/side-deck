// Routes, sign-in and the rules every request has to pass.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace VolumeMixer
{
    /// <summary>At most `limit` events per `windowMs` for each address.</summary>
    sealed class RateLimiter
    {
        readonly int _limit, _windowMs;
        readonly Dictionary<string, Queue<long>> _events = new Dictionary<string, Queue<long>>();
        readonly System.Diagnostics.Stopwatch _clock = System.Diagnostics.Stopwatch.StartNew();

        public RateLimiter(int limit, int windowMs) { _limit = limit; _windowMs = windowMs; }

        /// <summary>Counts an event. False if the address is over its limit.</summary>
        public bool Allow(string address)
        {
            lock (_events)
            {
                long now = _clock.ElapsedMilliseconds;
                if (_events.Count > 256)          // forget addresses that have gone quiet
                    foreach (string key in _events.Where(e => e.Value.Count == 0 || now - e.Value.Last() > _windowMs).Select(e => e.Key).ToArray())
                        _events.Remove(key);
                Queue<long> q;
                if (!_events.TryGetValue(address, out q)) _events[address] = q = new Queue<long>();
                while (q.Count > 0 && now - q.Peek() > _windowMs) q.Dequeue();
                if (q.Count >= _limit) return false;
                q.Enqueue(now);
                return true;
            }
        }

        public void Forget(string address) { lock (_events) _events.Remove(address); }
    }

    /// <summary>The mixer's password, stored only as a salted hash.</summary>
    sealed class PasswordStore
    {
        public const int MinLength = 8;
        const string HashName = "PASSWORD_HASH", OldName = "PASSWORD";
        readonly string _ns;
        volatile string _hash;

        public string Hash { get { return _hash; } }
        public bool IsSet { get { return _hash != null; } }

        public PasswordStore(string ns, string configured, string secretKey)
        {
            _ns = ns;
            if (configured.Length > 0)          // from config.env: a fixed salt, so restarts don't sign everyone out
            {
                byte[] salt = Bytes.Hmac(Encoding.UTF8.GetBytes(secretKey), "password-salt").Take(16).ToArray();
                _hash = "pbkdf2-sha256$600000$" + Convert.ToBase64String(salt) + "$" + Convert.ToBase64String(PasswordHash.Derive(configured, salt, 600000));
                return;
            }
            _hash = Credentials.Get(ns, HashName);
            if (_hash != null) return;
            // Versions before 2.0 kept the password itself. Replace it with a hash, and only
            // delete it once the hash is known to be stored and correct.
            string old = Credentials.Get(ns, OldName);
            if (old == null) return;
            Save(old);
            if (PasswordHash.Verify(old, Credentials.Get(ns, HashName))) Credentials.Delete(ns, OldName);
        }

        public void Save(string password)
        {
            string hash = PasswordHash.Create(password);
            Credentials.Set(_ns, HashName, hash);
            _hash = hash;
        }
    }

    /// <summary>What the pages need to know about how the mixer is currently reachable.</summary>
    sealed class Reach
    {
        public HomeCert Home;                    // Home network mode, unless a certificate was supplied
        public string TailnetName;
        public IPAddress Bound;
        public bool Encrypted;
        /// <summary>Tailscale mode, but Tailscale isn't connected: the mixer runs on this PC only.</summary>
        public bool NoTailscale;
        public bool TailscaleInstalled;
        public DateTime? CertificateExpires;
        public string CertificateError;
    }

    sealed class App
    {
        const string CookieName = "vm_session";
        const int SessionSeconds = 30 * 24 * 3600, MaxEventClients = 16;

        sealed class Route
        {
            public Func<Request, object> Handler;
            public string[] Methods;
            public bool Open;                    // reachable without signing in
        }

        readonly Config _config;
        readonly IAudio _audio;
        readonly IDiscord _discord;
        readonly Hub _hub;
        readonly PasswordStore _password;
        readonly Signer _signer;
        readonly Dictionary<string, Route> _routes;
        readonly Dictionary<string, KeyValuePair<byte[], string>> _files = new Dictionary<string, KeyValuePair<byte[], string>>();
        readonly RateLimiter _logins = new RateLimiter(5, 300000), _volumes = new RateLimiter(60, 1000),
                             _voices = new RateLimiter(60, 1000), _plays = new RateLimiter(5, 1000);
        readonly DateTime _started = DateTime.UtcNow;
        int _eventClients;
        object _sounds;
        DateTime _soundsAt;

        public volatile Reach Reach = new Reach();
        /// <summary>Null when updates are off.</summary>
        public volatile Updater Updates;
        public static readonly string Version = Assembly.GetExecutingAssembly().GetName().Version.ToString(3);

        public App(Config config, string secretKey, PasswordStore password, IAudio audio, IDiscord discord, Hub hub)
        {
            _config = config;
            _audio = audio;
            _discord = discord;
            _hub = hub;
            _password = password;
            _signer = new Signer(secretKey, SessionSeconds);
            string[] get = { "GET" }, post = { "POST" }, both = { "GET", "POST" };
            _routes = new Dictionary<string, Route>
            {
                { "/", new Route { Handler = r => Page("index.html"), Methods = get } },
                { "/setup", new Route { Handler = Setup, Methods = both, Open = true } },
                { "/login", new Route { Handler = Login, Methods = both, Open = true } },
                { "/logout", new Route { Handler = Logout, Methods = get, Open = true } },
                { "/password", new Route { Handler = ChangePassword, Methods = both } },
                { "/connect", new Route { Handler = Connect, Methods = get } },
                { "/home-certificate.cer", new Route { Handler = HomeCertificate, Methods = get, Open = true } },
                { "/api/events", new Route { Handler = Events, Methods = get } },
                { "/api/sessions", new Route { Handler = r => Response.Json(_audio.Sessions().Select(s => s.ToJson(true))), Methods = get } },
                { "/api/volume", new Route { Handler = SetVolume, Methods = post } },
                { "/api/discord", new Route { Handler = SetDiscord, Methods = post } },
                { "/api/state", new Route { Handler = State, Methods = get } },
                { "/api/soundboard/sounds", new Route { Handler = Sounds, Methods = get } },
                { "/api/update", new Route { Handler = Update, Methods = post } },
                { "/api/soundboard/play", new Route { Handler = Play, Methods = post } },
            };
            var types = new Dictionary<string, string>
            {
                { ".html", "text/html; charset=utf-8" }, { ".json", "application/manifest+json" }, { ".png", "image/png" }, { ".ico", "image/x-icon" },
            };
            var assembly = Assembly.GetExecutingAssembly();
            foreach (string name in assembly.GetManifestResourceNames())
                using (var s = assembly.GetManifestResourceStream(name))
                using (var m = new MemoryStream())
                {
                    s.CopyTo(m);
                    string type;
                    if (types.TryGetValue(Path.GetExtension(name), out type)) _files[name] = new KeyValuePair<byte[], string>(m.ToArray(), type);
                }
        }

        // ---- request rules ----

        public object Handle(Request req)
        {
            if (!HostAllowed(req.Header("Host"))) return Response.Text("Unknown host", 421);
            // Home network mode: over plain HTTP, other devices get setup steps and nothing else.
            if (_config.Mode == Config.Lan && !req.Secure && req.RemoteAddr != "127.0.0.1" && req.RemoteAddr != "::1") return PlainHttp(req);
            if (req.Method == "POST" && !SameOrigin(req)) return Response.Text("Cross-origin request refused", 403);

            if (req.Method == "GET" && req.Path.StartsWith("/static/", StringComparison.Ordinal)) return StaticFile(req.Path.Substring(8));
            Route route;
            if (!_routes.TryGetValue(req.Path, out route)) return Response.Text("Not found", 404);
            if (!route.Methods.Contains(req.Method)) return Response.Text("Method not allowed", 405).With("Allow", string.Join(", ", route.Methods));
            if (!route.Open)
            {
                bool api = req.Path.StartsWith("/api/", StringComparison.Ordinal);
                if (!_password.IsSet) return api ? Response.Error("setup_required", 403) : Response.Redirect("/setup");
                if (!SignedIn(req)) return api ? Response.Error("auth_required", 401) : Response.Redirect("/login?next=" + Uri.EscapeDataString(req.Path));
            }
            return route.Handler(req);
        }

        /// <summary>The Host must be one of this PC's own names or addresses. Stops DNS rebinding:
        /// a web page can't point its own domain at this server and script it.</summary>
        bool HostAllowed(string header)
        {
            if (string.IsNullOrEmpty(header)) return false;
            string host = Regex.Replace(header.Trim().ToLowerInvariant(), @":\d+\z", "").Trim('[', ']');
            string name = Net.HostName();
            return host == "localhost" || host == name || host == name + ".local" || host == Reach.TailnetName ||
                   _config.ExtraHosts.Contains(host) || Net.OwnAddresses().Contains(host);
        }

        /// <summary>State changes must come from our own pages. Browsers always send Origin on
        /// POST; clients without one aren't browsers, so they aren't a cross-site risk.</summary>
        static bool SameOrigin(Request req)
        {
            string origin = req.Header("Origin");
            if (origin == null) return true;
            Uri uri;
            if (!Uri.TryCreate(origin, UriKind.Absolute, out uri) || (uri.Scheme != "http" && uri.Scheme != "https")) return false;
            if (req.Secure && uri.Scheme != "https") return false;               // a tampered http:// page isn't ours
            string host = req.Header("Host").Trim();
            return origin.Substring(origin.IndexOf("://", StringComparison.Ordinal) + 3).TrimEnd('/').Equals(host, StringComparison.OrdinalIgnoreCase);
        }

        bool SignedIn(Request req) { return _password.IsSet && _signer.IsValid(req.Cookie(CookieName), _signer.Tag(_password.Hash)); }

        Response WithSession(Request req, Response response, bool signOut = false)
        {
            return response.With("Set-Cookie", CookieName + "=" + (signOut ? "" : _signer.Issue(_signer.Tag(_password.Hash))) + "; Path=/; Max-Age=" +
                (signOut ? 0 : SessionSeconds) + "; HttpOnly; SameSite=Lax" + (req.Secure ? "; Secure" : ""));
        }

        // ---- pages ----

        /// <summary>An embedded page. Its policy only allows scripts that are part of the page
        /// itself, so markup injected through a name can't run code.</summary>
        Response Page(string name, string message = "", int status = 200, Func<string, string> fill = null)
        {
            string html = Encoding.UTF8.GetString(_files[name].Key).Replace("\r\n", "\n");
            string hashes = string.Join("", Regex.Matches(html, "<script>(.*?)</script>", RegexOptions.Singleline).Cast<Match>()
                .Select(m => " 'sha256-" + Convert.ToBase64String(Bytes.Sha256(Encoding.UTF8.GetBytes(m.Groups[1].Value))) + "'"));
            html = html.Replace("%ERROR%", message.Length == 0 ? "" : "<p class=\"err\">" + WebUtility.HtmlEncode(message) + "</p>");
            if (fill != null) html = fill(html);
            return new Response(html, status).With("Content-Security-Policy",
                "default-src 'self'; script-src 'self'" + hashes + "; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
                "font-src https://fonts.gstatic.com; img-src 'self' data: https://cdn.discordapp.com; connect-src 'self'; manifest-src 'self'; " +
                "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
        }

        Response StaticFile(string name)
        {
            KeyValuePair<byte[], string> file;
            if (name.EndsWith(".html", StringComparison.Ordinal) || !_files.TryGetValue(name, out file)) return Response.Text("Not found", 404);
            return new Response(file.Key, 200, file.Value).With("Cache-Control", "public, max-age=86400");
        }

        object Setup(Request req)
        {
            if (_password.IsSet) return Response.Redirect("/");
            // Until a password exists, whoever reaches this page could claim the mixer. Only this PC may.
            if (!Net.OwnAddresses().Contains(req.RemoteAddr))
                return Page("setup.html", "Set the password on the PC first: open Side Deck from its Start menu.", 403);
            if (req.Method == "GET") return Page("setup.html");
            var form = req.Form();
            string problem = SavePassword(form);
            return problem != null ? Page("setup.html", problem, 400) : WithSession(req, Response.Redirect("/connect"));
        }

        string SavePassword(Dictionary<string, string> form)
        {
            string password, confirm;
            form.TryGetValue("password", out password);
            form.TryGetValue("confirm", out confirm);
            if ((password ?? "").Length < PasswordStore.MinLength) return "Use at least " + PasswordStore.MinLength + " characters.";
            if (password != confirm) return "Passwords do not match.";
            try { _password.Save(password); return null; }
            catch (Exception e) { Log.Error("password", e, true); return "Couldn't save the password. Try again."; }
        }

        // Counted before checking, so parallel guesses can't slip past the limit.
        bool CheckPassword(Request req, string field, out bool blocked)
        {
            string supplied;
            blocked = !_logins.Allow(req.RemoteAddr);
            if (blocked || !req.Form().TryGetValue(field, out supplied) || supplied.Length > 1024 || !PasswordHash.Verify(supplied, _password.Hash)) return false;
            _logins.Forget(req.RemoteAddr);
            return true;
        }

        object Login(Request req)
        {
            if (!_password.IsSet) return Response.Redirect("/setup");
            if (req.Method == "GET") return Page("login.html");
            bool blocked;
            if (!CheckPassword(req, "password", out blocked))
                return blocked ? Page("login.html", "Too many attempts. Try again in a few minutes.", 429) : Page("login.html", "Incorrect password.", 401);
            string next;
            req.Query.TryGetValue("next", out next);
            return WithSession(req, Response.Redirect(SafeNext(next)));
        }

        /// <summary>Only paths on this site: "//host" and "/\host" would lead elsewhere.</summary>
        public static string SafeNext(string next)
        {
            return next != null && Regex.IsMatch(next, @"^/(?![/\\])[\x21-\x7e]*\z") ? next : "/";
        }

        object Logout(Request req) { return WithSession(req, Response.Redirect("/login"), true); }

        object ChangePassword(Request req)
        {
            if (_config.Password.Length > 0) return Page("password.html", "The password is set in config.env.", 400);
            if (req.Method == "GET") return Page("password.html");
            bool blocked;
            if (!CheckPassword(req, "current", out blocked))
                return blocked ? Page("password.html", "Too many attempts. Try again in a few minutes.", 429) : Page("password.html", "Incorrect current password.", 401);
            string problem = SavePassword(req.Form());
            return problem != null ? Page("password.html", problem, 400) : WithSession(req, Response.Redirect("/"));
        }

        // ---- connecting other devices ----

        Response Help(string body, int status = 200) { return Page("help.html", "", status, html => html.Replace("%BODY%", body)); }

        object Connect(Request req)
        {
            var reach = Reach;
            const string done = "<a class=\"btn\" href=\"/\">Open Side Deck</a><p class=\"sub foot\"><a href=\"/password\">Change password</a></p>";
            if (_config.Mode == Config.Lan && reach.Home != null)
            {
                string print = Regex.Replace(reach.Home.Fingerprint, "(.{4})(?!$)", "$1 ");
                return Help("<h1>Add your iPad or phone</h1><p class=\"sub\">Once per device, on the same network as this PC.</p>" +
                    "<ol><li>On the device, open:<code>http://" + Net.HomeHost() + ":" + _config.Port + "</code></li>" +
                    "<li>Follow the steps there, and check that the certificate's SHA-256 fingerprint is:<code>" + print + "</code></li></ol>" + done);
            }
            if (_config.Mode == Config.Lan)
                return Help("<h1>Other devices can't connect yet</h1><p>" + (reach.Encrypted
                    ? "Open Side Deck with the name your own certificate covers."
                    : "Side Deck couldn't create its certificate. See server.log in the install folder.") + "</p>" + done);
            if (reach.NoTailscale)
                return Help((reach.TailscaleInstalled
                    ? "<h1>Tailscale isn't connected</h1><p>Open Tailscale on this PC and connect"
                    : "<h1>Tailscale isn't installed</h1><p>Install it from <b>tailscale.com</b> on this PC and on your iPad or phone, and sign in with the same account") +
                    ". Then open Side Deck again from the Start menu.</p><p class=\"sub\">No Tailscale? Run the installer again and choose Home network. Until then, Side Deck only works on this PC.</p>" + done);
            if (_config.Mode == Config.Tailscale && reach.Bound != null)
                return Help("<h1>Open it on your iPad or phone</h1><p>Connect Tailscale there with the same account, then open:<code>" +
                    (reach.Encrypted && reach.TailnetName != null ? "https://" + reach.TailnetName : "http://" + reach.Bound) + ":" + _config.Port + "</code></p>" +
                    "<p class=\"sub\">To use it like an app: Share, then Add to Home Screen.</p>" +
                    (reach.Encrypted ? "" : "<p class=\"sub\">For an https:// address, turn on HTTPS Certificates in Tailscale's admin console. Side Deck switches over within 10 minutes.</p>") + done);
            return Response.Redirect("/");
        }

        /// <summary>The public certificate other devices are asked to trust. Not a secret.</summary>
        object HomeCertificate(Request req)
        {
            var home = Reach.Home;
            if (home == null) return Response.Text("Not found", 404);
            return new Response(home.Authority, 200, "application/x-x509-ca-cert").With("Content-Disposition", "attachment; filename=\"side-deck.cer\"");
        }

        object PlainHttp(Request req)
        {
            var home = Reach.Home;
            if (req.Method != "GET") return Response.Text("Use the https:// address", 403);
            if (req.Path == "/home-certificate.cer") return HomeCertificate(req);
            if (home == null) return Help("<h1>Side Deck</h1><p>Use the https:// address.</p>", 403);
            string url = "https://" + Net.HomeHost() + ":" + _config.Port + "/";
            return Help("<h1>Set up this device</h1>" +
                "<p class=\"sub\">Once per device, for iPad and iPhone. It encrypts the connection to your PC.</p>" +
                "<ol><li>Download the certificate and tap Allow.<a class=\"btn\" href=\"/home-certificate.cer\">Download certificate</a></li>" +
                "<li>In Settings, tap Profile Downloaded, More Details, then the certificate. Its SHA-256 fingerprint must match the one at " +
                "<b>localhost:" + _config.Port + "/connect</b> on your PC. If it does, tap Install. If not, remove it.</li>" +
                "<li>In Settings, General, About, Certificate Trust Settings, switch on <b>" + WebUtility.HtmlEncode(home.Name) + "</b>.</li>" +
                "<li>Sign in, then tap Share, Add to Home Screen.<a class=\"btn\" href=\"" + url + "\">Open Side Deck</a><code>" + url + "</code></li></ol>" +
                "<p class=\"sub\">The certificate only works for this PC and can't be used to imitate other websites.</p>");
        }

        // ---- API ----

        object SetVolume(Request req)
        {
            if (!_volumes.Allow(req.RemoteAddr)) return Response.Error("Rate limited", 429);
            var data = req.JsonObject();
            if (data == null) return Response.Error("JSON body required", 400);
            int? pid = Json.Int(Json.Get(data, "pid"), 1, int.MaxValue), volume = Json.Int(Json.Get(data, "volume"), 0, 100);
            object muted = Json.Get(data, "muted");
            if (pid == null || volume == null || !(muted == null || muted is bool)) return Response.Error("Invalid pid/volume/muted", 400);
            return _audio.SetVolume(pid.Value, volume.Value, (bool?)muted)
                ? Response.Json(new { ok = true }) : Response.Error("That app is no longer playing", 404);
        }

        object SetDiscord(Request req)
        {
            if (_discord == null || !_discord.Connected) return Response.Error("Discord isn't connected", 503);
            if (!_voices.Allow(req.RemoteAddr)) return Response.Error("Rate limited", 429);
            var data = req.JsonObject();
            if (data == null) return Response.Error("JSON body required", 400);
            string user = Json.Str(data, "user_id");
            object rawVolume = Json.Get(data, "volume"), mute = Json.Get(data, "mute");
            int? volume = Json.Int(rawVolume, 0, 200);
            if (DiscordService.Id(user) == null) return Response.Error("Invalid user_id", 400);
            if (rawVolume != null && volume == null) return Response.Error("Invalid volume", 400);
            if (!(mute == null || mute is bool) || (volume == null && mute == null)) return Response.Error("volume or mute required", 400);
            try { _discord.SetUser(user, volume, (bool?)mute); }
            catch (IOException e) { Log.Error("set_discord", e); return Response.Error("Discord didn't answer", 502); }
            return Response.Json(new { ok = true });
        }

        object Sounds(Request req)
        {
            if (_discord == null || !_discord.Connected) return Response.Error("Discord isn't connected", 503);
            object cached = _sounds;
            if (cached == null || DateTime.UtcNow - _soundsAt > TimeSpan.FromSeconds(30))
            {
                try { cached = _discord.Sounds(); }
                catch (IOException e) { Log.Error("soundboard", e); return Response.Error("Discord didn't answer", 502); }
                _sounds = cached;
                _soundsAt = DateTime.UtcNow;
            }
            return Response.Json(cached);
        }

        object Play(Request req)
        {
            if (_discord == null || !_discord.Connected) return Response.Error("Discord isn't connected", 503);
            if (!_plays.Allow(req.RemoteAddr)) return Response.Error("Rate limited", 429);
            var data = req.JsonObject();
            if (data == null) return Response.Error("JSON body required", 400);
            string sound = Json.Str(data, "sound_id");
            object guild = Json.Get(data, "guild_id");
            if (DiscordService.Id(sound) == null) return Response.Error("sound_id required", 400);
            if (guild != null && (!(guild is string) || DiscordService.Id(guild) == null)) return Response.Error("Invalid guild_id", 400);
            try
            {
                if (_discord.Play(sound, (string)guild)) return Response.Json(new { ok = true });
                return Response.Error("Discord returned an error. Are you in a voice channel?", 400);
            }
            catch (IOException e) { Log.Error("soundboard", e); return Response.Error("Discord didn't answer", 502); }
        }

        object Update(Request req)
        {
            var updates = Updates;
            if (updates == null) return Response.Error("Updates are off", 404);
            return updates.Start() ? Response.Json(new { ok = true }) : Response.Error("There is no update to install, or it's already installing", 409);
        }

        /// <summary>Everything internal in one place, for troubleshooting. No secrets.</summary>
        object State(Request req)
        {
            var reach = Reach;
            return Response.Json(new
            {
                version = Version,
                uptime_seconds = (long)(DateTime.UtcNow - _started).TotalSeconds,
                mode = _config.Mode,
                bound = reach.Bound == null ? null : reach.Bound.ToString(),
                tls_cert = new { encrypted = reach.Encrypted, not_after = reach.CertificateExpires == null ? null : reach.CertificateExpires.Value.ToUniversalTime().ToString("u"), error = reach.CertificateError },
                discord_connected = _discord != null && _discord.Connected,
                update = Updates == null ? null : Updates.State(),
                event_clients = Volatile.Read(ref _eventClients),
                sessions = _audio.Sessions().Select(s => s.ToJson(false)),
                recent_errors = Log.RecentErrors(),
            });
        }

        // ---- server push ----

        object Events(Request req)
        {
            if (Interlocked.Increment(ref _eventClients) > MaxEventClients)
            {
                Interlocked.Decrement(ref _eventClients);
                return Response.Error("Too many open connections", 503);
            }
            string tag = _signer.Tag(_password.Hash);
            return new EventStream { Events = Stream(tag), OnClose = () => Interlocked.Decrement(ref _eventClients) };
        }

        // Icons are sent once per program per connection; the page keeps its own copy.
        IEnumerable<string> Stream(string tag)
        {
            var sent = new Dictionary<int, string>();
            long since = 0;
            yield return "retry: 2000\n\n";
            while (tag == _signer.Tag(_password.Hash))                   // ends when the password changes
            {
                var changed = _hub.Wait(ref since, 15000);
                if (changed.Count == 0) { yield return "event: ping\ndata: {}\n\n"; continue; }   // lets the page notice a dead connection
                object value;
                if (changed.TryGetValue("sessions", out value))
                {
                    var sessions = (List<AppSession>)value;
                    var data = new List<object>();
                    foreach (var s in sessions)
                    {
                        string icon;
                        bool known = sent.TryGetValue(s.Pid, out icon) && icon == s.Icon;
                        data.Add(s.ToJson(!known));
                        sent[s.Pid] = s.Icon;
                    }
                    foreach (int gone in sent.Keys.Where(p => sessions.All(s => s.Pid != p)).ToArray()) sent.Remove(gone);
                    yield return EventStream.Event("sessions", data);
                }
                if (changed.TryGetValue("discord_voice", out value)) yield return EventStream.Event("discord_voice", value);
                if (changed.TryGetValue("update", out value)) yield return EventStream.Event("update", value);
            }
        }
    }
}
