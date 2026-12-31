#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Safe fetching for the SEO evidence scanner (part of seo_scan.py; run that script, not this module).

GET and HEAD only, public addresses only (each host looked up once, the connection pinned to the checked
address), ports 80 and 443, hard limits on time, bytes, decompressed bytes and redirects, a polite delay.
Python 3.8+ standard library only.
"""
import codecs, functools, http.client, ipaddress, os, re, select, socket, socketserver, ssl, threading, time, urllib.parse, zlib
from seo_privacy import mask, mask_url, secret_key

UA = "organic-visibility-audit-skill-by-rudrabha-mukherjee/1.5.5 (+https://github.com/imrudrabha/organic-visibility-audit-skill-by-rudrabha-mukherjee; site audit; GET/HEAD only)"
MAX_BYTES = 5 * 1024 * 1024
TIMEOUT = 15          # seconds for each connect or read
TOTAL_TIMEOUT = 30    # seconds for a whole request, including the body
MAX_REDIRECTS = 10
DELAY = 1.0
ALLOWED_PORTS = {80, 443}


# ---------------------------------------------------------------- safe fetching
def bare_host(host):
    """Lower-case host name without one leading "www." (str.lstrip("www.") would also eat other leading w's)."""
    host = (host or "").lower()
    return host[4:] if host.startswith("www.") else host


class SafetyError(Exception):
    pass


# Special-purpose ranges that some Python versions still call "global". They are refused explicitly.
_REFUSED_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.0.0/24",      # IETF protocol assignments (RFC 6890)
    "192.88.99.0/24",    # deprecated 6to4 relay anycast (RFC 7526)
    "fec0::/10",         # deprecated site-local IPv6 (RFC 3879)
    # Listed here as well because some older Python releases (for example 3.8) count some of these as global:
    "2002::/16",         # 6to4 (deprecated, RFC 7526): can carry any IPv4 address, such as 127.0.0.1
    "64:ff9b:1::/48",    # local-use NAT64 prefix (RFC 8215)
    "5f00::/16",         # SRv6 segment identifiers (RFC 9602)
    "3fff::/20",         # documentation (RFC 9637)
    "2001:20::/28",      # ORCHIDv2 (RFC 7343): not globally reachable
)]
# IPv6 forms that carry an IPv4 address in their last 32 bits: the IPv4 rules then apply.
_EMBEDS_V4 = [ipaddress.ip_network(n) for n in ("64:ff9b::/96",      # NAT64 well-known prefix (RFC 6052)
                                                "::/96",             # deprecated IPv4-compatible IPv6 (RFC 4291)
                                                "::ffff:0:0:0/96")]  # SIIT IPv4-translated IPv6 (RFC 2765)


def address_allowed(ip_text):
    """Only globally routable unicast addresses. Scope IDs are removed; IPv4-mapped, NAT64 (64:ff9b::/96)
    and IPv4-compatible (::/96) IPv6 addresses are unwrapped and checked with the IPv4 rules."""
    ip = ipaddress.ip_address(ip_text.split("%", 1)[0])
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif any(ip in net for net in _EMBEDS_V4):
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if any(ip.version == net.version and ip in net for net in _REFUSED_NETS):
        return False
    return ip.is_global and not ip.is_multicast


def _lookup(host, port, timeout):
    """socket.getaddrinfo with a time limit. The system lookup itself cannot be cancelled, so it runs in a
    daemon thread and the caller stops waiting when the time is up. The DNS step counts towards the hard time
    limit of the whole request."""
    box = {}
    def run():
        try:
            box["v"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except BaseException as e:      # handed to the caller below
            box["e"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(max(0.0, timeout))
    if t.is_alive():
        raise TimeoutError(_TIME_UP + " during the DNS lookup")
    if "e" in box:
        raise box["e"]
    return box["v"]


# getaddrinfo codes that mean the name does not exist (POSIX and Windows); other codes may be temporary.
_NO_SUCH_HOST = {c for c in (getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None), 11001, 11004)
                 if c is not None}


def resolve_public(url, timeout=None):
    """Look the host up ONCE and check every address. Returns (parts, port, [(family, sockaddr), ...]).
    The caller must connect to these addresses only (no second lookup), which closes the DNS-rebinding gap.
    The lookup is limited to `timeout` seconds (default TIMEOUT)."""
    try:
        p = urllib.parse.urlsplit(url)
        port = (443 if p.scheme == "https" else 80) if p.port is None else p.port
    except ValueError:
        raise SafetyError("refused: the address could not be read")
    if p.scheme not in ("http", "https") or not p.hostname:
        raise SafetyError("only public http/https addresses are allowed")
    if p.username is not None or p.password is not None:
        raise SafetyError("refused: addresses that contain a user name or password are not allowed")
    if port not in ALLOWED_PORTS:
        raise SafetyError(f"refused: port {port} (only 80 and 443 are allowed)")
    if is_youtube_host(p.hostname):
        raise SafetyError("refused: YouTube pages are never loaded by script; use the YouTube owner checklist")
    try:
        infos = _lookup(p.hostname, port, TIMEOUT if timeout is None else timeout)
    except socket.gaierror as e:
        # Only "no such host" is a definite answer; anything else (a temporary resolver failure) is not.
        gone = e.errno in _NO_SUCH_HOST
        raise SafetyError(f"DNS lookup failed ({'no such host' if gone else 'not a definite answer'}): {e}")
    except UnicodeError as e:
        raise SafetyError(f"DNS lookup failed (the host name cannot be read): {e}")
    addrs = []
    for family, _type, _proto, _canon, sockaddr in infos:
        try:
            ok = address_allowed(sockaddr[0])
        except ValueError:
            ok = False
        if not ok:
            raise SafetyError("refused: the host resolves to a private, internal or otherwise non-public address")
        addrs.append((family, sockaddr))
    if not addrs:
        raise SafetyError("DNS lookup returned no address")
    return p, port, addrs


def _connect_pinned(addrs, timeout, deadline=None):
    """Try each checked address in turn. With a deadline (time.monotonic()), the remaining time is recalculated
    before every attempt, so several slow addresses together cannot run past the request's hard limit."""
    last = None
    for family, sockaddr in addrs:
        step = timeout
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(_TIME_UP + " while connecting")
            step = min(timeout, left)
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(step)
        try:
            s.connect(sockaddr)
            if not address_allowed(s.getpeername()[0]):   # re-check the address actually connected to
                raise SafetyError("refused: connected peer is not a public address")
            return s
        except SafetyError:
            s.close()
            raise
        except OSError as e:
            s.close()
            last = e
    raise last or OSError("could not connect")


class _GateVisit(socketserver.BaseRequestHandler):
    """One connection of the browser: check the address, connect to the checked address only, pass the bytes on."""

    def handle(self):
        up = None
        try:
            self.request.settimeout(TIMEOUT)
            if self.request.recv(1, socket.MSG_PEEK) in (b"", b"\x04", b"\x05"):
                return                         # socks: the browser sends only WebSockets this way, and they are refused
            head, rest = self._head(self.request)
            method, target, _version = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
            tunnel = method == "CONNECT"
            if not tunnel and method not in ("GET", "HEAD", "OPTIONS"):
                raise SafetyError("refused: this method can send data")
            if tunnel:                         # TLS: "host:port"
                target = ("http" if target.endswith(":80") else "https") + "://" + target
            s = safe_split(target)
            if self.server.asked and not (s and s.hostname and self.server.asked(s.hostname)):
                raise SafetyError("refused: no opened page asked for this host")
            p, _port, addrs = resolve_public(target)
            up = _connect_pinned(addrs, TIMEOUT)
            if tunnel:
                self.request.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                up.sendall(rest)
                self._both(up)
            else:                              # one request, one answer, then close: no second address on this line
                path = (p.path or "/") + ("?" + p.query if p.query else "")
                up.sendall(f"{method} {path} HTTP/1.1\r\n".encode("latin-1") + self._closing(head) + rest)
                head, rest = self._head(up)
                self.request.sendall(head.split(b"\r\n", 1)[0] + b"\r\n" + self._closing(head) + rest)
                self._copy(up, self.request)
        except (SafetyError, OSError, ValueError):
            try:
                if up is None:
                    self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        finally:
            if up is not None:
                up.close()

    @staticmethod
    def _head(sock):
        data, end = b"", time.monotonic() + TIMEOUT
        while b"\r\n\r\n" not in data:
            more = sock.recv(65536)
            if not more or len(data) > 262144 or time.monotonic() > end:
                raise ValueError("no complete header")
            data += more
        head, rest = data.split(b"\r\n\r\n", 1)
        return head, rest

    @staticmethod
    def _closing(head):
        """The header lines without the first line and without those that keep a connection open."""
        drop = (b"connection:", b"proxy-connection:", b"keep-alive:", b"proxy-authorization:", b"upgrade:")
        lines = [x for x in head.split(b"\r\n")[1:] if not x.lower().startswith(drop)]
        return b"\r\n".join(lines + [b"Connection: close", b"", b""])

    @staticmethod
    def _copy(source, to):
        while True:
            data = source.recv(65536)
            if not data:
                return
            to.sendall(data)

    def _both(self, up):
        other = {self.request: up, up: self.request}
        while True:
            ready = select.select(list(other), [], [], 60)[0]
            if not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                other[s].sendall(data)


class Gate(socketserver.ThreadingTCPServer):
    """The only way out for the test browser: a small proxy on this computer. Every connection of a page, also from
    frames and workers, passes the same address rules as the scanner's own requests. WebSockets are refused. With
    `asked` (a test for one host name), so is every host that no opened page asked for, such as the browser maker's."""
    daemon_threads, block_on_close = True, False

    def __init__(self, asked=None):
        super().__init__(("127.0.0.1", 0), _GateVisit)
        self.asked = asked
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

    def handle_error(self, request, client_address):
        """A broken connection is normal here and says nothing about the audit."""

    def stop(self):
        self.shutdown()
        self.server_close()


class _Watchdog:
    """Hard wall-clock limit for one whole request (connect, TLS, headers and body). When the time is up,
    the socket is shut down from a timer thread, so a server that sends one byte at a time cannot keep a
    read waiting. Per-read timeouts alone cannot do this, because each slow byte resets them."""

    def __init__(self, conn, seconds):
        self.conn, self.fired = conn, False
        self._timer = threading.Timer(max(0.0, seconds), self._fire)
        self._timer.daemon = True
        self._timer.start()

    def _fire(self):
        self.fired = True
        sock = getattr(self.conn, "sock", None)
        if sock is not None:
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)   # base method: also works on a TLS socket
            except (OSError, ValueError, TypeError):
                pass

    def cancel(self):
        self._timer.cancel()


class _DeadlineMixin:
    """Connection helpers shared by the HTTP and HTTPS classes."""
    _deadline, _watchdog = None, None

    def _remaining(self):
        if self._deadline is None:
            return self.timeout
        left = self._deadline - time.monotonic()
        if left <= 0 or (self._watchdog is not None and self._watchdog.fired):
            raise TimeoutError("stopped: total time limit reached")
        return min(self.timeout, left)

    def _check_deadline(self):
        if self._watchdog is not None and self._watchdog.fired:
            raise TimeoutError("stopped: total time limit reached")


class _PinnedHTTP(_DeadlineMixin, http.client.HTTPConnection):
    def __init__(self, host, port, addrs, timeout):
        super().__init__(host, port, timeout=timeout)
        self._addrs = addrs

    def connect(self):
        self.sock = _connect_pinned(self._addrs, self._remaining(), self._deadline)
        self._check_deadline()


class _PinnedHTTPS(_DeadlineMixin, http.client.HTTPSConnection):
    def __init__(self, host, port, addrs, timeout):
        super().__init__(host, port, timeout=timeout, context=_CTX)
        self._addrs = addrs

    def connect(self):
        raw = _connect_pinned(self._addrs, self._remaining(), self._deadline)
        self.sock = raw                       # visible to the watchdog during the TLS handshake
        self._check_deadline()
        raw.settimeout(self._remaining())
        self.sock = _CTX.wrap_socket(raw, server_hostname=self.host)   # certificate checked against the host name
        self._check_deadline()


_CTX = ssl.create_default_context()
_CTX.minimum_version = ssl.TLSVersion.TLSv1_2   # never accept the old TLS 1.0 or 1.1
_last_request = [float("-inf")]   # time.monotonic() of the last request
# Stop rule for a live audit run (seo_scan.py turns it on and clears the state at the start of each run): once
# any address of the audited site answers 429 or 503, no further request is sent in this run,
# to any host (the page, its host variants or the crawl).
STOP_ON_LIMIT = [False]
STOPPED = {}


def stop_reason(url=None):
    """Why no more requests may be sent in this run, or None."""
    return STOPPED.get("run")
_SAFE_PATH = "/%:@!$&'()*+,;=-._~"
_TIME_UP = "stopped: total time limit reached"


def _time_up(conn, deadline):
    wd = getattr(conn, "_watchdog", None)
    return (wd is not None and wd.fired) or time.monotonic() >= deadline


def _read_body(resp, conn, deadline, max_bytes, gz):
    """Read at most max_bytes (after decompression), never past the deadline. Returns (body, truncated, problem).
    read1() returns as soon as some data has arrived, so the deadline is checked after every network read."""
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS) if gz else None
    out, raw_total = bytearray(), 0
    reader = getattr(resp, "read1", None) or resp.read
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or _time_up(conn, deadline):
            return bytes(out[:max_bytes]), True, _TIME_UP
        if getattr(conn, "sock", None) is not None:
            try:
                conn.sock.settimeout(min(TIMEOUT, remaining))
            except OSError:
                pass
        try:
            chunk = reader(65536)
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            if _time_up(conn, deadline):
                return bytes(out[:max_bytes]), True, _TIME_UP
            raise
        if not chunk:
            if _time_up(conn, deadline):          # the watchdog closed the connection: not a normal end
                return bytes(out[:max_bytes]), True, _TIME_UP
            if dec is not None:
                try:
                    out += dec.flush()
                except zlib.error:
                    return b"", False, "gzip data could not be decoded"
            return bytes(out[:max_bytes]), len(out) > max_bytes, None
        raw_total += len(chunk)
        if dec is None:
            out += chunk
        else:
            try:
                out += dec.decompress(chunk, max_bytes + 1 - len(out))
            except zlib.error:
                return b"", False, "gzip data could not be decoded"
            if dec.unconsumed_tail:
                return bytes(out[:max_bytes]), True, "stopped: size limit reached while decompressing"
        if len(out) > max_bytes or raw_total > max_bytes:
            return bytes(out[:max_bytes]), True, None


# Extra request headers that a caller may add: only the two validators of a conditional GET (RFC 9110,
# sections 13.1.2 and 13.1.3). Nothing else (no cookies, no authorisation) can be sent.
CONDITIONAL_HEADERS = ("If-None-Match", "If-Modified-Since")


def conditional_headers_ok(headers):
    """True when every header is one of CONDITIONAL_HEADERS and its value is short, visible ASCII (or tab)."""
    for k, v in (headers or {}).items():
        if k not in CONDITIONAL_HEADERS or not isinstance(v, str) or not v or len(v) > 256:
            return False
        if any(not (c == "\t" or " " <= c <= "~") for c in v):
            return False
    return True


# One more header that a caller may add: a single byte range (RFC 9110, section 14.2), used once by the F140
# check as "bytes=0-0". The value must be one range of ASCII digits; nothing else is accepted.
RANGE_HEADER = "Range"
_RANGE_VALUE = re.compile(r"bytes=[0-9]{1,15}-[0-9]{0,15}")


def extra_headers_ok(headers):
    """True when every header is a conditional validator (conditional_headers_ok) or one Range value of the form
    bytes=FIRST-[LAST]. Every other header name, and any value with other characters, is refused."""
    rest = {}
    for k, v in (headers or {}).items():
        if k == RANGE_HEADER:
            if not isinstance(v, str) or not _RANGE_VALUE.fullmatch(v):
                return False
        else:
            rest[k] = v
    return conditional_headers_ok(rest)


_EXTRA_REFUSED = "refused: only If-None-Match, If-Modified-Since and one byte Range may be added to a request"


def _one_request(url, method, max_bytes, extra_headers=None):
    t0 = time.monotonic()
    deadline = t0 + TOTAL_TIMEOUT          # one hard limit (monotonic clock) for DNS, every connection attempt, TLS, headers and body
    p, port, addrs = resolve_public(url, timeout=min(TIMEOUT, TOTAL_TIMEOUT))
    path = urllib.parse.quote(p.path or "/", safe=_SAFE_PATH) + ("?" + urllib.parse.quote(p.query, safe=_SAFE_PATH + "?") if p.query else "")
    cls = _PinnedHTTPS if p.scheme == "https" else _PinnedHTTP
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError(_TIME_UP + " after the DNS lookup")
    conn = cls(p.hostname, port, addrs, max(0.1, min(TIMEOUT, left)))
    conn._deadline = deadline
    conn._watchdog = _Watchdog(conn, deadline - time.monotonic())
    try:
        try:
            hdrs = {"User-Agent": UA, "Accept-Encoding": "gzip",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.5"}
            if extra_headers:
                if not extra_headers_ok(extra_headers):
                    raise SafetyError(_EXTRA_REFUSED)
                hdrs.update(extra_headers)
                if RANGE_HEADER in extra_headers:
                    hdrs["Accept-Encoding"] = "identity"   # a byte range of the unencoded page, never of gzip data
            conn.request(method, path, headers=hdrs)
            if conn.sock is not None:
                conn.sock.settimeout(conn._remaining())
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            if _time_up(conn, deadline):
                raise TimeoutError(_TIME_UP + " before the response headers arrived")
            raise
        ttfb = int((time.monotonic() - t0) * 1000)
        headers = {}
        for k, v in resp.getheaders():
            k = k.lower()
            joiner = "\n" if k in ("x-robots-tag", "set-cookie", "link") else ", "
            headers[k] = headers[k] + joiner + v if k in headers else v
        body, truncated, problem = b"", False, None
        if method == "GET":
            gz = "gzip" in headers.get("content-encoding", "").lower() and RANGE_HEADER not in (extra_headers or {})
            body, truncated, problem = _read_body(resp, conn, deadline, max_bytes, gz)
        return resp.status, headers, body, truncated, problem, ttfb, int((time.monotonic() - t0) * 1000)
    finally:
        conn._watchdog.cancel()
        conn.close()


def safe_split(url):
    """urllib.parse.urlsplit that never raises. Returns None for an address Python cannot read: a broken IPv6
    host (http://[::1/a), an invalid host or a port that is not a number from 0 to 65535. The host and port are
    read here once, so code that uses the result can read them without an error."""
    try:
        s = urllib.parse.urlsplit(url if isinstance(url, str) else "")
        host = s.hostname
        _ = s.port   # reading the port raises ValueError for a bad port such as ':abc'
        if host and "[" in s.netloc:
            ipaddress.ip_address(host.split("%", 1)[0])   # older Python versions do not check a bracketed host
        return s
    except ValueError:
        return None


def safe_host(url):
    """Host name of an address in lower case, or "" when there is none or the address cannot be read."""
    s = safe_split(url)
    return (s.hostname or "").lower() if s else ""


def safe_join(base, ref):
    """urllib.parse.urljoin that never raises: "" when either address cannot be read."""
    try:
        return urllib.parse.urljoin(base or "", ref or "")
    except ValueError:
        return ""


def _secret_to_other_host(cur, nxt):
    """True if a redirect to another host carries a secret-looking address part: a query parameter, a path
    parameter such as ';jsessionid=...', a one-time token in the path, or anything else that mask_url would mask
    in the path or query. The exact host counts: the www and bare forms of a site are different hosts here. Only
    the same host, on the same scheme or upgraded from http to https, is exempt. An address that cannot be read
    counts as another host (the safe answer)."""
    a, b = safe_split(cur), safe_split(nxt)
    if a is None or b is None:
        return True
    same_host = (a.hostname or "").lower().rstrip(".") == (b.hostname or "").lower().rstrip(".")
    if same_host and (a.scheme == b.scheme or (a.scheme, b.scheme) == ("http", "https")):
        return False
    if any(secret_key(k) for k, _ in urllib.parse.parse_qsl(b.query, keep_blank_values=True)):
        return True
    probe = "https://host.invalid" + (b.path or "/") + ("?" + b.query if b.query else "")
    return mask_url(probe) != probe


YOUTUBE_HOSTS = ("youtube.com", "youtu.be", "youtube-nocookie.com", "youtube.googleapis.com", "ytimg.com")


def is_youtube_host(host):
    """True for YouTube's own web hosts and their subdomains (whole labels only)."""
    h = (host or "").lower().rstrip(".")
    return any(h == d or h.endswith("." + d) for d in YOUTUBE_HOSTS)


def output_problem(path, overwrite=False):
    """None when `path` may be written; otherwise a short reason. A link is never written through, and an existing
    file is replaced only with --overwrite, so a run cannot silently destroy an earlier result."""
    if os.path.islink(path):
        return f"{path} is a link; give a normal file name"
    if os.path.exists(path) and not overwrite:
        return f"{path} already exists; choose a new name, or add --overwrite to replace it"
    return None


def write_output(path, text, overwrite=False):
    """Write text to path. Without overwrite the file is created exclusively, so a file that appeared after the
    first check (another run, for example) is never replaced. A link is never written through."""
    why = output_problem(path, overwrite)
    if why:
        raise SystemExit("Stopped: " + why + ".")
    try:
        with open(path, "w" if overwrite else "x", encoding="utf-8", errors="backslashreplace") as f:
            f.write(text)
    except FileExistsError:
        raise SystemExit(f"Stopped: {path} already exists; choose a new name, or add --overwrite to replace it.")


def same_site_scope(host):
    """Scope rule for an audit: only http/https addresses on the audited host (with or without "www.").
    Returns a function for fetch(allow=...): None when allowed, otherwise the reason."""
    host = bare_host(host)
    def allow(u):
        s = safe_split(u)   # None for a bad port or a broken IPv6 host
        if s is None:
            return "the address could not be read"
        if s.scheme not in ("http", "https") or bare_host(s.hostname) != host:
            return "the address is outside the audited site"
        return None
    return allow


def origin_of(url):
    """(scheme, host, port) of an http/https address, or None if it cannot be read. Default ports are filled in."""
    s = safe_split(url)
    if s is None or s.scheme not in ("http", "https") or not s.hostname:
        return None
    return (s.scheme, s.hostname.lower().rstrip("."), (443 if s.scheme == "https" else 80) if s.port is None else s.port)


def same_origin_scope(url):
    """Scope rule for the crawl and the site-level probes: only the exact origin (scheme, host and port) of `url`.
    Another origin, even the www or http twin of the same site, has its own robots.txt, so it is out of scope."""
    want = origin_of(url)
    def allow(u):
        got = origin_of(u)
        if got is None:
            return "the address could not be read"
        if got != want:
            return "the address is on another origin than the audited one"
        return None
    return allow


def fetch(url, method="GET", follow=True, max_bytes=MAX_BYTES, allow=None, headers=None):
    """Return dict(url, final_url, status, headers, body, truncated, chain, error, problem, elapsed_ms, ttfb_ms).
    Never raises for network or safety problems: they are returned in "error" so one failed probe
    cannot discard the rest of the audit.
    allow: optional function(address) -> None or a reason. It is checked BEFORE every request, including
    each redirect hop, so an address outside the scope is reported ("out_of_scope") and never contacted.
    headers: optional conditional-request validators (CONDITIONAL_HEADERS) and one byte Range only
    (extra_headers_ok); anything else is refused before any network use. They are sent only to the first
    address: a redirect is never followed with them."""
    if headers:
        if not extra_headers_ok(headers):
            return {"url": url, "final_url": url, "status": None, "headers": {}, "body": b"", "chain": [],
                    "error": "refused for safety: " + _EXTRA_REFUSED[len("refused: "):],
                    "refused": True, "elapsed_ms": None, "ttfb_ms": None}
        follow = False
    chain, cur = [], url
    for _ in range(MAX_REDIRECTS + 1):
        why = allow(cur) if allow else None
        if why:
            return {"url": url, "final_url": mask(mask_url(cur)), "status": None, "headers": {}, "body": b"",
                    "chain": chain, "refused": True, "out_of_scope": True, "elapsed_ms": None, "ttfb_ms": None,
                    "error": f"not fetched: {why}"}
        stopped = stop_reason(cur)
        if stopped:
            return {"url": url, "final_url": mask(mask_url(cur)), "status": None, "headers": {}, "body": b"",
                    "chain": chain, "refused": True, "elapsed_ms": None, "ttfb_ms": None,
                    "error": f"not fetched: the scan stopped sending requests to this site ({stopped})"}
        wait = DELAY - (time.monotonic() - _last_request[0])
        if wait > 0:
            time.sleep(wait)
        try:
            if headers:
                status, rh, body, truncated, problem, ttfb, elapsed = _one_request(cur, method, max_bytes, dict(headers))
            else:
                status, rh, body, truncated, problem, ttfb, elapsed = _one_request(cur, method, max_bytes)
        except SafetyError as e:
            return {"url": url, "final_url": cur, "status": None, "headers": {}, "body": b"", "chain": chain,
                    "error": mask(f"refused for safety: {e}"), "refused": True, "elapsed_ms": None, "ttfb_ms": None}
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
            _last_request[0] = time.monotonic()
            return {"url": url, "final_url": cur, "status": None, "headers": {}, "body": b"", "chain": chain,
                    "error": mask(f"{type(e).__name__}: {e}"), "elapsed_ms": None, "ttfb_ms": None}
        _last_request[0] = time.monotonic()
        if STOP_ON_LIMIT[0] and status in (429, 503):
            STOPPED.setdefault("run", f"it answered {status}, which asks clients to slow down")
        if status in (301, 302, 303, 307, 308) and follow and "location" in rh:
            nxt = safe_join(cur, rh["location"])
            if not nxt or safe_split(nxt) is None:
                return {"url": url, "final_url": cur, "status": status, "headers": rh, "body": b"", "chain": chain,
                        "error": "the redirect target could not be read", "elapsed_ms": elapsed, "ttfb_ms": ttfb}
            chain.append({"from": cur, "status": status, "to": nxt})
            if nxt in [c["from"] for c in chain]:
                return {"url": url, "final_url": nxt, "status": status, "headers": rh, "body": b"", "chain": chain,
                        "error": "redirect loop", "elapsed_ms": elapsed, "ttfb_ms": ttfb}
            if allow and allow(nxt):
                cur = nxt
                continue   # out of scope: reported at the top of the loop, never contacted
            if (safe_split(cur).scheme, safe_split(nxt).scheme) == ("https", "http"):
                # Never step down from https to plain http by itself; the redirect is reported, not followed.
                return {"url": url, "final_url": mask(mask_url(nxt)), "status": status, "headers": rh, "body": b"",
                        "chain": chain, "refused": True, "downgrade": True, "elapsed_ms": elapsed, "ttfb_ms": ttfb,
                        "error": "not followed: the redirect goes from https down to plain http"}
            if _secret_to_other_host(cur, nxt):
                # Never hand a secret-looking address part (token, key, session...) to another site.
                return {"url": url, "final_url": mask(mask_url(nxt)), "status": status, "headers": rh, "body": b"",
                        "chain": chain, "refused": True, "elapsed_ms": elapsed, "ttfb_ms": ttfb,
                        "error": "refused for safety: the redirect would pass a secret-looking address part to another site"}
            cur = nxt
            continue
        return {"url": url, "final_url": cur, "status": status, "headers": rh, "body": body,
                "truncated": truncated, "problem": problem, "chain": chain, "error": None,
                "elapsed_ms": elapsed, "ttfb_ms": ttfb}
    return {"url": url, "final_url": cur, "status": None, "headers": {}, "body": b"", "chain": chain,
            "error": "too many redirects", "elapsed_ms": None, "ttfb_ms": None}


def inflate_limited(data, max_bytes):
    """Decompress gzip data without ever producing more than max_bytes. Returns (bytes, truncated, problem)."""
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = dec.decompress(data, max_bytes + 1)
    except zlib.error:
        return b"", False, "gzip data could not be decoded"
    if dec.unconsumed_tail or len(out) > max_bytes:
        return out[:max_bytes], True, "stopped: size limit reached while decompressing"
    return out, False, None


_WEB_CODECS = re.compile(r"utf[-_]8|utf[-_]16(?:[-_][bl]e)?|ascii|latin[-_]1|iso8859[-_]\d{1,2}|cp125\d|cp874|cp866|"
                         r"koi8[-_][ru]|mac[-_]roman|gb2312|gbk|gb18030|big5(?:hkscs)?|shift[-_]jis|cp932|euc[-_](?:jp|kr)|"
                         r"iso2022[-_]jp|cp949|tis[-_]620")


def _web_codec(name):
    """The Python codec for a page's charset, only if it is a text encoding used on the web. Codecs such as
    'punycode' (quadratic) or 'unicode_escape' (can create invalid characters) are refused."""
    try:
        n = codecs.lookup(name).name
    except (LookupError, ValueError):
        return None
    return n if _WEB_CODECS.fullmatch(n) else None


_HEXDIGITS = frozenset("0123456789abcdefABCDEF")
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


@functools.lru_cache(maxsize=8192)
def robots_canon(text):
    """Comparison form of a robots.txt path pattern or a URL path (RFC 9309, section 2.2.2): characters outside
    printable ASCII (and spaces) are percent-encoded as UTF-8, percent-encoded unreserved characters
    (letters, digits, '-', '.', '_', '~') are decoded, and other percent-encodings keep their meaning with the hex
    digits in upper case (so '%2F' never becomes '/'). Letter case is kept: matching is case-sensitive.
    Linear time."""
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "%" and i + 2 < n and text[i + 1] in _HEXDIGITS and text[i + 2] in _HEXDIGITS:
            c = chr(int(text[i + 1:i + 3], 16))
            out.append(c if c in _UNRESERVED else "%" + text[i + 1:i + 3].upper())
            i += 3
            continue
        if " " < ch <= "~":
            out.append(ch)
        else:
            out.append("".join("%%%02X" % b for b in ch.encode("utf-8", "surrogatepass")))
        i += 1
    return "".join(out)


def link_header_canonicals(value):
    """URLs from rel="canonical" entries of HTTP Link headers (Google supports this for any file type)."""
    out = []
    for m in re.finditer(r"<([^<>]*)>([^<]*)", value or ""):   # [^<>]: many '<' cannot make the search slow
        rel = re.search(r"\brel\s*=\s*\"?([^\";,]*)", m.group(2), re.I)
        if rel and "canonical" in rel.group(1).lower().split():
            out.append(m.group(1).strip())
    return out


_HTML_COMMENT = re.compile(rb"<!--.*?(?:-->|$)", re.S)
_META_TAG = re.compile(rb"<meta[\s/][^>]{0,500}>", re.I)
_META_CHARSET = re.compile(rb"charset\s*=\s*[\"']?\s*([\w.:-]+)", re.I)


def meta_codec(body):
    """The Python codec named by <meta charset> or <meta http-equiv="content-type"> near the top of the page's raw
    bytes, or None. A page that can be read this way is not UTF-16, so that name means UTF-8 (HTML standard)."""
    for tag in _META_TAG.findall(_HTML_COMMENT.sub(b"", body[:4096])):
        m = _META_CHARSET.search(tag)
        if m and (re.search(rb"[\s/\"']charset\s*=", tag, re.I) and not re.search(rb"[\s/\"']content\s*=", tag, re.I)
                  or re.search(rb"http-equiv\s*=\s*[\"']?\s*content-type", tag, re.I)):
            name = _web_codec(m.group(1).decode("ascii", "replace"))
            if name:
                return "utf-8" if name.startswith(("utf-16", "utf_16", "utf-32", "utf_32")) else name
    return None


def decode(body, headers):
    ct = headers.get("content-type", "")
    # charset=utf-8 or charset="shift_jis" (RFC 9110, section 5.6.6, allows a quoted value); single quotes are also seen
    m = re.search(r"charset\s*=\s*[\"']?([\w.:-]+)", ct, re.I)
    named = _web_codec(m.group(1)) if m else None
    if not named and (not ct or "html" in ct.lower()):      # the HTTP header comes first, then the page's own tag
        named = meta_codec(body)
    for enc in ([named] if named else []) + ["utf-8"]:
        try:
            return body.decode(enc)
        except Exception:
            continue
    if named:
        return body.decode(named, "replace")
    return body.decode("latin-1")
