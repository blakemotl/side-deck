// A deliberately small HTTP server: everything a stranger's bytes touch before sign-in is in
// this file. Encryption is Windows' own (SslStream/SChannel), so Windows Update patches it.
//
//  * One thread per connection, at most 64. Bodies up to 64 KB, headers up to 32 KB.
//  * Every phase has a deadline, enforced by closing the socket, so slow clients can't linger.
//  * HTTP/1.1 keep-alive; no chunked request bodies. Server push is Server-Sent Events.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace VolumeMixer
{
    sealed class Response
    {
        public int Status;
        public byte[] Body;
        public readonly Dictionary<string, string> Headers = new Dictionary<string, string>();

        public Response(byte[] body, int status = 200, string contentType = "text/html; charset=utf-8")
        {
            Body = body;
            Status = status;
            Headers["Content-Type"] = contentType;
            Headers["Cache-Control"] = "no-store";
        }

        public Response(string body, int status = 200, string contentType = "text/html; charset=utf-8")
            : this(Encoding.UTF8.GetBytes(body), status, contentType) { }

        public static Response Text(string text, int status) { return new Response(text, status, "text/plain; charset=utf-8"); }
        public static Response Json(object value, int status = 200) { return new Response(VolumeMixer.Json.Write(value), status, "application/json"); }
        public static Response Error(string message, int status) { return Json(new { error = message }, status); }

        public static Response Redirect(string location)
        {
            var r = new Response("", 303);
            r.Headers["Location"] = location;
            return r;
        }

        public Response With(string header, string value) { Headers[header] = value; return this; }
    }

    /// <summary>Returned by a route to stream Server-Sent Events until the client leaves.</summary>
    sealed class EventStream
    {
        public IEnumerable<string> Events;
        public Action OnClose;

        public static string Event(string name, object data) { return "event: " + name + "\ndata: " + Json.Write(data) + "\n\n"; }
    }

    sealed class Request
    {
        public string Method, Path, RemoteAddr;
        public bool Secure;                      // arrived over TLS
        public Dictionary<string, string> Query = new Dictionary<string, string>();
        public Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public byte[] Body = new byte[0];

        public string Header(string name) { string v; return Headers.TryGetValue(name, out v) ? v : null; }

        public string Cookie(string name)
        {
            foreach (string part in (Header("Cookie") ?? "").Split(';'))
            {
                int eq = part.IndexOf('=');
                if (eq > 0 && part.Substring(0, eq).Trim() == name) return part.Substring(eq + 1).Trim();
            }
            return null;
        }

        public Dictionary<string, string> Form() { return ParseQuery(Encoding.UTF8.GetString(Body)); }

        /// <summary>The body as a JSON object, only when sent as application/json (which a
        /// cross-site page can't do without a CORS preflight that is never approved).</summary>
        public Dictionary<string, object> JsonObject()
        {
            string type = (Header("Content-Type") ?? "").Split(';')[0].Trim();
            if (!type.Equals("application/json", StringComparison.OrdinalIgnoreCase)) return null;
            try { return Json.Obj(Json.Parse(Encoding.UTF8.GetString(Body))); }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
        }

        public static Dictionary<string, string> ParseQuery(string text)
        {
            var result = new Dictionary<string, string>();
            foreach (string pair in text.Split('&'))
            {
                int eq = pair.IndexOf('=');
                if (eq <= 0) continue;
                string key = WebUtility.UrlDecode(pair.Substring(0, eq));
                if (!result.ContainsKey(key)) result[key] = WebUtility.UrlDecode(pair.Substring(eq + 1));
            }
            return result;
        }
    }

    sealed class BadRequest : Exception
    {
        public readonly int Status;
        public BadRequest(int status, string message) : base(message) { Status = status; }
    }

    /// <summary>Reads requests from one connection. Strict on purpose: anything ambiguous is refused.</summary>
    sealed class RequestReader
    {
        public const int MaxHead = 32 * 1024, MaxBody = 64 * 1024;
        readonly Stream _stream;
        readonly byte[] _buf = new byte[MaxHead];
        int _start, _end;

        public RequestReader(Stream stream) { _stream = stream; }

        /// <summary>The next request, or null if the client closed the connection cleanly.</summary>
        public Request Read()
        {
            int headEnd;
            int scanned = _start;
            while ((headEnd = FindHeadEnd(ref scanned)) < 0)
            {
                if (_start > 0)
                {
                    Buffer.BlockCopy(_buf, _start, _buf, 0, _end - _start);
                    scanned -= _start; _end -= _start; _start = 0;
                }
                if (_end == _buf.Length) throw new BadRequest(431, "Headers too large");
                int n = _stream.Read(_buf, _end, _buf.Length - _end);
                if (n == 0)
                {
                    if (_end == _start) return null;
                    throw new EndOfStreamException();
                }
                _end += n;
            }
            string head = Encoding.GetEncoding(28591).GetString(_buf, _start, headEnd - _start);
            _start = headEnd + 4;
            var request = ParseHead(head);
            ReadBody(request);
            return request;
        }

        int FindHeadEnd(ref int from)
        {
            for (int i = Math.Max(from, _start); i + 3 < _end; i++)
                if (_buf[i] == 13 && _buf[i + 1] == 10 && _buf[i + 2] == 13 && _buf[i + 3] == 10) return i;
            from = Math.Max(_start, _end - 3);
            return -1;
        }

        public static Request ParseHead(string head)
        {
            string[] lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
            string[] first = lines[0].Split(' ');
            if (first.Length != 3 || (first[2] != "HTTP/1.1" && first[2] != "HTTP/1.0") || first[1].Length == 0 || first[1][0] != '/')
                throw new BadRequest(400, "Bad request line");
            if (head.IndexOf('\0') >= 0 || lines.Any(l => l.IndexOf('\n') >= 0 || l.IndexOf('\r') >= 0))
                throw new BadRequest(400, "Bad character in headers");
            var r = new Request { Method = first[0] };
            int q = first[1].IndexOf('?');
            r.Path = q < 0 ? first[1] : first[1].Substring(0, q);
            if (q >= 0) r.Query = Request.ParseQuery(first[1].Substring(q + 1));
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                string name = colon > 0 ? lines[i].Substring(0, colon) : "";
                if (name.Length == 0 || name.Any(c => c <= ' ' || c >= 127)) throw new BadRequest(400, "Bad header");
                string value = lines[i].Substring(colon + 1).Trim(' ', '\t');
                string old;
                if (r.Headers.TryGetValue(name, out old))
                {
                    if (!name.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
                    {
                        // Two different answers to "how long" or "which host" is how requests get smuggled.
                        if (name.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                            name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                            name.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                            throw new BadRequest(400, "Repeated header");
                        value = old + ", " + value;
                    }
                    else value = old + "; " + value;
                }
                r.Headers[name] = value;
            }
            if (first[2] == "HTTP/1.0" && r.Header("Connection") == null) r.Headers["Connection"] = "close";
            return r;
        }

        void ReadBody(Request r)
        {
            if (r.Header("Transfer-Encoding") != null) throw new BadRequest(411, "Chunked bodies are not supported");
            string text = r.Header("Content-Length");
            if (text == null) return;
            int length;
            if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out length)) throw new BadRequest(400, "Bad Content-Length");
            if (length > MaxBody) throw new BadRequest(413, "Request too large");
            if (string.Equals(r.Header("Expect"), "100-continue", StringComparison.OrdinalIgnoreCase) && _end - _start < length)
            {
                byte[] go = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");
                _stream.Write(go, 0, go.Length);
            }
            r.Body = new byte[length];
            int got = Math.Min(length, _end - _start);
            Buffer.BlockCopy(_buf, _start, r.Body, 0, got);
            _start += got;
            while (got < length)
            {
                int n = _stream.Read(r.Body, got, length - got);
                if (n == 0) throw new EndOfStreamException();
                got += n;
            }
        }
    }

    /// <summary>HMAC-SHA256 signed session cookie carrying {auth, pw, exp}.</summary>
    sealed class Signer
    {
        readonly byte[] _key;
        public readonly int MaxAge;

        public Signer(string secret, int maxAge)
        {
            _key = Bytes.Sha256(Encoding.UTF8.GetBytes("volume-mixer-session\0" + secret));
            MaxAge = maxAge;
        }

        static string B64(byte[] raw) { return Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_'); }

        static byte[] UnB64(string text)
        {
            text = text.Replace('-', '+').Replace('_', '/');
            return Convert.FromBase64String(text + new string('=', (4 - text.Length % 4) % 4));
        }

        static long Now() { return DateTimeOffset.UtcNow.ToUnixTimeSeconds(); }

        /// <summary>Ties sessions to the current password: changing it signs everyone out.</summary>
        public string Tag(string passwordHash) { return B64(Bytes.Hmac(_key, "pw:" + passwordHash)).Substring(0, 22); }

        public string Issue(string tag) { return Issue(tag, Now() + MaxAge); }

        public string Issue(string tag, long expires)
        {
            string payload = B64(Encoding.UTF8.GetBytes(Json.Write(new { auth = true, pw = tag, exp = expires })));
            return payload + "." + B64(Bytes.Hmac(_key, payload));
        }

        public bool IsValid(string token, string tag)
        {
            if (token == null || token.Length > 4096) return false;
            string[] p = token.Split('.');
            if (p.Length != 2) return false;
            try
            {
                if (!Bytes.Same(UnB64(p[1]), Bytes.Hmac(_key, p[0]))) return false;
                object data = Json.Parse(Encoding.UTF8.GetString(UnB64(p[0])));
                object exp = Json.Get(data, "exp");
                return Json.IsNumber(exp) && Convert.ToInt64(exp) > Now() && Equals(Json.Get(data, "auth"), true) &&
                       Bytes.Same(Encoding.UTF8.GetBytes(Json.Str(data, "pw") ?? ""), Encoding.UTF8.GetBytes(tag));
            }
            catch (FormatException) { return false; }
            catch (ArgumentException) { return false; }
            catch (InvalidOperationException) { return false; }
        }
    }

    /// <summary>Latest value per event name. Each client remembers the last version it saw and
    /// wakes when anything newer exists, so slow clients skip states instead of queueing them.</summary>
    sealed class Hub
    {
        readonly object _gate = new object();
        readonly Dictionary<string, KeyValuePair<long, object>> _latest = new Dictionary<string, KeyValuePair<long, object>>();
        long _version;

        public void Publish(string name, object payload)
        {
            lock (_gate)
            {
                _latest[name] = new KeyValuePair<long, object>(++_version, payload);
                Monitor.PulseAll(_gate);
            }
        }

        public Dictionary<string, object> Wait(ref long since, int timeoutMs)
        {
            lock (_gate)
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                while (_version <= since)
                {
                    int left = timeoutMs - (int)clock.ElapsedMilliseconds;
                    if (left <= 0 || !Monitor.Wait(_gate, left)) break;
                }
                long from = since;
                since = _version;
                return _latest.Where(e => e.Value.Key > from).ToDictionary(e => e.Key, e => e.Value.Value);
            }
        }
    }

    sealed class HttpServer
    {
        const int MaxConnections = 64, IdleMs = 30000, HandshakeMs = 10000;

        static readonly Dictionary<int, string> Reasons = new Dictionary<int, string>
        {
            { 200, "OK" }, { 303, "See Other" }, { 400, "Bad Request" }, { 401, "Unauthorized" }, { 403, "Forbidden" },
            { 404, "Not Found" }, { 405, "Method Not Allowed" }, { 411, "Length Required" }, { 413, "Payload Too Large" },
            { 421, "Misdirected Request" }, { 429, "Too Many Requests" }, { 431, "Request Header Fields Too Large" },
            { 500, "Internal Server Error" }, { 502, "Bad Gateway" }, { 503, "Service Unavailable" },
        };

        // Referrer-Policy: not "no-referrer", or Chromium sends "Origin: null" on our own form
        // posts and the same-origin check refuses them. Outside sites still get nothing.
        const string BaseHeaders = "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: same-origin\r\n";

        sealed class Client { public Socket Socket; public long Deadline; }

        readonly Socket _listener;
        readonly Func<Request, object> _app;
        readonly HashSet<Client> _clients = new HashSet<Client>();
        readonly Timer _sweeper;
        int _accepted;
        volatile bool _stopping;

        public readonly IPEndPoint Address;
        /// <summary>Also answer plain HTTP on the TLS port. The app must then check Request.Secure.</summary>
        public readonly bool AllowPlain;
        /// <summary>Swap at any time; new connections use the new certificate. Null means plain HTTP.</summary>
        public volatile X509Certificate2 Certificate;
        /// <summary>Set once the listener has stopped, for any reason.</summary>
        public readonly ManualResetEvent Ended = new ManualResetEvent(false);

        public HttpServer(IPAddress address, int port, Func<Request, object> app, X509Certificate2 certificate, bool allowPlain)
        {
            _app = app;
            Certificate = certificate;
            AllowPlain = allowPlain;
            _listener = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                _listener.ExclusiveAddressUse = true;     // nobody else can bind the port and steal traffic
                _listener.Bind(new IPEndPoint(address, port));
                _listener.Listen(64);
            }
            catch { _listener.Close(); throw; }
            Address = (IPEndPoint)_listener.LocalEndPoint;
            _sweeper = new Timer(delegate { Sweep(); }, null, 1000, 1000);
            new Thread(AcceptLoop) { IsBackground = true, Name = "accept" }.Start();
        }

        static long Clock { get { return System.Diagnostics.Stopwatch.GetTimestamp() * 1000 / System.Diagnostics.Stopwatch.Frequency; } }

        void AcceptLoop()
        {
            int failures = 0;
            while (!_stopping)
            {
                Socket socket;
                try { socket = _listener.Accept(); failures = 0; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException e)
                {
                    if (_stopping || ++failures > 5) { if (!_stopping) Log.Error("accept", e, true); break; }
                    Thread.Sleep(100);
                    continue;
                }
                Interlocked.Increment(ref _accepted);
                var client = new Client { Socket = socket, Deadline = Clock + HandshakeMs };
                lock (_clients)
                {
                    if (_clients.Count >= MaxConnections || _stopping) { socket.Close(); continue; }
                    _clients.Add(client);
                }
                new Thread(() => Handle(client), 512 * 1024) { IsBackground = true, Name = "client" }.Start();
            }
            Ended.Set();
        }

        void Sweep()
        {
            long now = Clock;
            lock (_clients)
                foreach (var c in _clients) if (Volatile.Read(ref c.Deadline) < now) c.Socket.Close();
        }

        /// <summary>Connects to our own listener and checks the accept loop really picks it up. A
        /// successful connect alone proves little: Windows completes connections into the backlog
        /// even when nothing is accepting them.</summary>
        public bool IsAccepting(int timeoutMs = 3000)
        {
            int before = Volatile.Read(ref _accepted);
            var target = Address.Address.Equals(IPAddress.Any) ? IPAddress.Loopback : Address.Address;
            try
            {
                using (var probe = new Socket(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
                {
                    var connecting = probe.BeginConnect(target, Address.Port, null, null);
                    if (!connecting.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
                    probe.EndConnect(connecting);
                    for (int i = 0; i < timeoutMs / 50; i++)
                    {
                        if (Volatile.Read(ref _accepted) != before) return true;
                        Thread.Sleep(50);
                    }
                }
            }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            return false;
        }

        /// <summary>Stops listening and drops every connection. Windows refuses an exclusive
        /// re-bind while connections from the old listener are alive.</summary>
        public void Stop()
        {
            _stopping = true;
            _listener.Close();
            _sweeper.Dispose();
            lock (_clients) foreach (var c in _clients) c.Socket.Close();
            Ended.WaitOne(2000);
        }

        void Handle(Client client)
        {
            var socket = client.Socket;
            SslStream tls = null;
            try
            {
                string remote = ((IPEndPoint)socket.RemoteEndPoint).Address.ToString();
                socket.NoDelay = true;
                socket.SendTimeout = IdleMs;
                Stream stream = new NetworkStream(socket, false);
                var certificate = Certificate;
                if (certificate != null && !(AllowPlain && LooksPlain(socket)))
                {
                    tls = new SslStream(stream, false);
                    tls.AuthenticateAsServer(certificate, false, Tls.Protocols, false);
                    stream = tls;
                }
                Converse(client, stream, remote, tls != null);
            }
            // A client that disconnects, stalls or talks nonsense is routine.
            catch (IOException) { }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            catch (AuthenticationException) { }
            catch (Exception e) { Log.Error("connection", e, true); }
            finally
            {
                lock (_clients) _clients.Remove(client);
                try { if (tls != null) tls.Dispose(); } catch (Exception) { }
                try { socket.Shutdown(SocketShutdown.Send); } catch (Exception) { }
                socket.Close();
            }
        }

        static bool LooksPlain(Socket socket)
        {
            var first = new byte[1];
            return socket.Receive(first, 1, SocketFlags.Peek) == 1 && first[0] != 0x16;   // 0x16 = TLS handshake
        }

        void Converse(Client client, Stream stream, string remote, bool secure)
        {
            var reader = new RequestReader(stream);
            while (!_stopping)
            {
                Volatile.Write(ref client.Deadline, Clock + IdleMs);
                Request request;
                try { request = reader.Read(); }
                catch (BadRequest e)
                {
                    Volatile.Write(ref client.Deadline, Clock + IdleMs);
                    Send(stream, Response.Text(e.Message, e.Status), false);
                    return;
                }
                if (request == null) return;
                Volatile.Write(ref client.Deadline, long.MaxValue);   // our turn; writes have their own timeout
                request.RemoteAddr = remote;
                request.Secure = secure;

                object result;
                try { result = _app(request); }
                catch (Exception e)
                {
                    Log.Error("request " + request.Path, e, true);
                    result = Response.Text("Internal error", 500);
                }
                var events = result as EventStream;
                if (events != null) { SendEvents(stream, events); return; }
                bool keep = !(request.Header("Connection") ?? "").ToLowerInvariant().Contains("close");
                Send(stream, (Response)result, keep);
                if (!keep) return;
            }
        }

        static void Send(Stream stream, Response r, bool keepAlive)
        {
            string reason;
            var head = new StringBuilder("HTTP/1.1 ").Append(r.Status).Append(' ')
                .Append(Reasons.TryGetValue(r.Status, out reason) ? reason : "Status").Append("\r\n").Append(BaseHeaders);
            foreach (var h in r.Headers) head.Append(h.Key).Append(": ").Append(Clean(h.Value)).Append("\r\n");
            head.Append("Content-Length: ").Append(r.Body.Length).Append("\r\n");
            if (!keepAlive) head.Append("Connection: close\r\n");
            byte[] bytes = Encoding.ASCII.GetBytes(head.Append("\r\n").ToString());
            var all = new byte[bytes.Length + r.Body.Length];
            Buffer.BlockCopy(bytes, 0, all, 0, bytes.Length);
            Buffer.BlockCopy(r.Body, 0, all, bytes.Length, r.Body.Length);
            stream.Write(all, 0, all.Length);
            stream.Flush();
        }

        static string Clean(string value) { return value.Replace("\r", "").Replace("\n", ""); }

        static void SendEvents(Stream stream, EventStream events)
        {
            try
            {
                Write(stream, "HTTP/1.1 200 OK\r\n" + BaseHeaders + "Content-Type: text/event-stream; charset=utf-8\r\n" +
                              "Cache-Control: no-store\r\nConnection: close\r\n\r\n");
                foreach (string chunk in events.Events) Write(stream, chunk);
            }
            finally { if (events.OnClose != null) events.OnClose(); }
        }

        static void Write(Stream stream, string text)
        {
            byte[] b = Encoding.UTF8.GetBytes(text);
            stream.Write(b, 0, b.Length);
            stream.Flush();
        }
    }
}
