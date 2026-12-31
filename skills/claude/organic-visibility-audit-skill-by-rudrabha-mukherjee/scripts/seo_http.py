#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""HTTP protocol checks and browser tests for the SEO evidence scanner (part of seo_scan.py; run that script, not
this module).

F139 (HTTP 204 seen in the answers the scan already received, no extra request), F140 (one GET with
"Range: bytes=0-0" to the audited page), F104 (the IndexNow key file, only when the site owner supplies the key)
and F105 (IndexNow notifications, which cannot be seen from outside). Every request goes through the safe fetcher
(seo_fetch.fetch) with its scope, size, time and redirect limits.
On request only: links to other websites (F075, --outside-links) and browser tests with dated pictures (--browser),
which use the Chrome, Chromium or Edge that is installed on this computer.
Python 3.8+ standard library only.
"""
import base64, datetime, json, os, pathlib, re, shutil, socket, struct, subprocess, sys, tempfile, time, urllib.parse
from seo_privacy import mask, mask_url, scrub
from seo_fetch import (DELAY, RANGE_HEADER, Gate, SafetyError, UA, bare_host, fetch, is_youtube_host, resolve_public,
                       safe_host, safe_split, same_origin_scope, same_site_scope)
from seo_page import cap, instruction_like, result, shown
from seo_robots import path_and_query, robots_allows


# ---------------------------------------------------------------- F139: 204 No Content
def status_204_check(observed):
    """F139 from answers already received. observed: list of {"where", "status", "headers"} (the audited page;
    the crawl adds its own pages through a merge entry). No request is sent for this check."""
    seen = [o for o in observed if o.get("status") is not None]
    hits = [o for o in seen if o["status"] == 204]
    ev = {"responses_checked": len(seen), "answers_204": len(hits),
          "where": [mask(o.get("where", ""), 150) for o in hits[:5]],
          "with_content_length_header": sum(1 for o in hits if "content-length" in (o.get("headers") or {}))}
    if not seen:
        return result("F139", "NOT-VERIFIABLE", ev, "No HTTP answer was received, so no status can be checked.")
    if not hits:
        return result("F139", "NOT-APPLICABLE", ev,
                      "No 204 answer was seen. Whether addresses that have nothing to return (for example form or "
                      "beacon endpoints) answer 204 cannot be seen from outside; this tool does not send requests to "
                      "them. The site owner can check this in the server configuration or logs.")
    notes = ["A page answered 204 No Content. Google's crawlers then get no content and cannot process the page "
             "(Google, HTTP status codes); a page meant for search should answer 200 with its content."]
    if ev["with_content_length_header"]:
        notes.append("A 204 answer carried a Content-Length header, which RFC 9110 (section 8.6) says a server must "
                     "not send with 204.")
    return result("F139", "WARN", ev, " ".join(notes))


# ---------------------------------------------------------------- F140: 206 Partial Content
_CONTENT_RANGE = re.compile(r"bytes 0-0/([0-9]+|\*)")


GOOD_MS, POOR_MS = 800, 1800   # web.dev: good is 0.8 seconds or less, poor is more than 1.8 seconds
TTFB_SAMPLES = 3


def response_time_check(resp):
    """F183 from several samples: the first answer and two more GETs of the same address (same origin, no redirect
    followed, at most 1 KB read). The auditor's own network can easily add half a second, so it is a WARN only when
    every sample is in the poor range. Returns None when no more samples could be taken."""
    times = [resp["ttfb_ms"]] if isinstance(resp.get("ttfb_ms"), int) else []
    if resp["status"] != 200:
        return None
    for _ in range(TTFB_SAMPLES - 1):
        r = fetch(resp["final_url"], follow=False, max_bytes=1024, allow=same_origin_scope(resp["final_url"]))
        if r["status"] != 200 or not isinstance(r.get("ttfb_ms"), int):
            break
        times.append(r["ttfb_ms"])
    if len(times) < TTFB_SAMPLES:
        return None
    middle, slow = sorted(times)[len(times) // 2], min(times) > POOR_MS
    return result("F183", "WARN" if slow else "INFO",
                  {"ttfb_ms_samples": times, "ttfb_ms_middle_value": middle, "good_up_to_ms": GOOD_MS, "poor_over_ms": POOR_MS},
                  "Three lab samples from the auditor's network, not real-user data (F181, F182). "
                  + ("All three are in the poor range: confirm it with data from real visitors." if slow else
                     "The middle value is in the good range." if middle <= GOOD_MS else
                     "The middle value is above the good range, but the auditor's own connection may be the cause: "
                     "check it with data from real visitors."))


def range_check(resp):
    """F140: one GET with Range: bytes=0-0 to the audited page's final address (same origin, no redirect
    followed, at most 1 KB read, no compression asked for). RFC 9110, sections 14 and 15.3.7."""
    url, st, h = resp["final_url"], resp["status"], resp["headers"]
    advertised = (h.get("accept-ranges") or "").strip().lower()
    if st != 200:
        return result("F140", "NOT-APPLICABLE", {"status": st}, "Only checked for a page that answers 200.")
    r = fetch(url, follow=False, max_bytes=1024, allow=same_origin_scope(url), headers={RANGE_HEADER: "bytes=0-0"})
    cr = (r["headers"].get("content-range") or "").strip()
    ev = {"range_sent": "bytes=0-0", "answer_status": r["status"], "accept_ranges_on_full_answer": mask(advertised, 40),
          "content_range": mask(cr, 60), "bytes_received": len(r.get("body") or b"")}
    if r["status"] is None:
        return result("F140", "NOT-VERIFIABLE", dict(ev, error=r.get("error")), "The range request got no answer.")
    if r["status"] == 206:
        if not _CONTENT_RANGE.fullmatch(cr):
            return result("F140", "FAIL", ev,
                          "The server answered 206 Partial Content without a valid Content-Range header for the "
                          "byte asked for. RFC 9110 (section 15.3.7.1) says a single-part 206 must carry one.")
        if ev["bytes_received"] > 1:
            return result("F140", "WARN", ev, "The server answered 206 but sent more than the one byte asked for.")
        return result("F140", "PASS", ev, "The server answers a byte-range request with 206 Partial Content and a "
                                          "matching Content-Range header (RFC 9110, section 15.3.7). This matters "
                                          "for large files, media and resumed downloads; normal page crawling "
                                          "fetches whole pages.")
    if r["status"] == 200:
        if advertised == "bytes":
            return result("F140", "WARN", ev,
                          "The page says Accept-Ranges: bytes but answered a range request with the whole page (200). "
                          "A server may ignore Range (RFC 9110, section 14.2), but then it should not advertise it.")
        return result("F140", "INFO", ev,
                      "The server ignores range requests and sends the whole page (200). RFC 9110 allows this; range "
                      "support is optional and matters mainly for large files and media, which this check does not test.")
    if r["status"] == 416:
        return result("F140", "WARN", ev, "The server answered 416 Range Not Satisfiable for the first byte of a "
                                          "page that has content; the range bytes=0-0 is satisfiable (RFC 9110, "
                                          "section 15.5.17).")
    return result("F140", "WARN", ev, "An unexpected status (%s) for a byte-range request." % r["status"])


# ---------------------------------------------------------------- F104 and F105: IndexNow
_INDEXNOW_KEY = re.compile(r"[A-Za-z0-9-]{8,128}")
_INDEXNOW_NOTE = ("IndexNow is an optional protocol of some search engines (IndexNow documentation). The key file "
                  "is named after a key that only the site owner knows, and no standard place on a page or in "
                  "robots.txt names it, so this tool never guesses file names. ")


def _key_scope(location_path):
    """Folder that a key file covers: the documentation says a key file in /catalog/ covers URLs under /catalog/."""
    return location_path.rsplit("/", 1)[0] + "/"


def _key_file_scope(origin_parts):
    """fetch(allow=...) rule for the key file: the audited host only, and never from https down to plain http
    (checked before the first request and before every redirect hop)."""
    host = (origin_parts.hostname or "").lower()
    secure = origin_parts.scheme == "https"
    def allow(u):
        s = safe_split(u)
        if s is None or s.scheme not in ("http", "https") or (s.hostname or "").lower() != host:
            return "the address is outside the audited host"
        if secure and s.scheme != "https":
            return "a change from https to plain http is not followed"
        return None
    return allow


def indexnow_checks(origin, page_url, key=None, key_location=None):
    """[F104, F105]. Without a key from the owner: no request, F104 NOT-VERIFIABLE. With a key: at most one GET
    for the key file on the audited host (the root file {key}.txt, or the owner's keyLocation on the same host).
    The key itself is never written to the output (only its length)."""
    f105 = result("F105", "NOT-VERIFIABLE", {"key_supplied": bool(key)},
                  "Whether the site sends IndexNow notifications when pages are added, changed or removed cannot be "
                  "seen from outside: notifications go from the site to the search engines, not to visitors. The "
                  "owner can show the publishing system's IndexNow log or settings, or the submission report in a "
                  "participating search engine's webmaster tools (answers 200 or 202 mean accepted). A valid key "
                  "file (F104) shows only that submissions can be verified, not that they are sent.")
    if not key:
        return [result("F104", "NOT-VERIFIABLE", {"key_supplied": False},
                       _INDEXNOW_NOTE + "To check the key file, run the scan with --indexnow-key, or with "
                       "--indexnow-key-from-env and the INDEXNOW_KEY environment variable (and --indexnow-key-location when the file is not at the "
                       "site root)."), f105]
    ev = {"key_supplied": True, "key_length": len(key), "key_format_valid": bool(_INDEXNOW_KEY.fullmatch(key))}
    if not ev["key_format_valid"]:
        return [result("F104", "WARN", ev, "The supplied key does not have the IndexNow form: 8 to 128 characters, "
                                           "only a-z, A-Z, 0-9 and '-'. No request was sent."), f105]
    o = safe_split(origin)
    if key_location:
        loc = urllib.parse.urljoin(origin + "/", key_location)
        sp = safe_split(loc)
        if sp is None or sp.scheme not in ("http", "https") or (sp.hostname or "").lower() != (o.hostname or "").lower():
            return [result("F104", "WARN", dict(ev, key_location="not on the audited host"),
                           "The key location must be on the same host as the URLs it covers (IndexNow documentation). "
                           "It was not fetched."), f105]
        where = "keyLocation given by the owner"
    else:
        loc = origin + "/" + key + ".txt"
        sp = safe_split(loc)
        where = "site root ({key}.txt)"
    ev["key_file_location"] = where
    scope = _key_scope(sp.path or "/")
    page_path = (safe_split(page_url) or sp).path or "/"
    ev["covers_audited_page"] = page_path.startswith(scope)
    r = fetch(loc, max_bytes=1024, allow=_key_file_scope(o))
    ev["key_file_status"] = r["status"]
    if r["status"] is None:
        return [result("F104", "NOT-VERIFIABLE", dict(ev, error=mask((r.get("error") or "").replace(key, "<key>"), 120)),
                       "The key file request got no answer."), f105]
    body = (r.get("body") or b"").decode("utf-8-sig", "replace").strip()
    ev["key_file_matches_key"] = r["status"] == 200 and body == key
    ev["content_type"] = mask((r["headers"].get("content-type") or "").split(";", 1)[0], 40)
    if r["status"] != 200:
        return [result("F104", "FAIL", ev, "The key file does not answer 200. Search engines then reject submissions "
                                           "for this host (403, key not valid; IndexNow documentation)."), f105]
    if not ev["key_file_matches_key"]:
        return [result("F104", "FAIL", ev, "The key file answers 200 but does not contain exactly the supplied key "
                                           "(UTF-8 text). Submissions would be rejected as key not valid."), f105]
    if not ev["covers_audited_page"]:
        return [result("F104", "WARN", ev, "The key file is valid, but its folder does not include the audited page. "
                                           "A key file covers only URLs under its own folder (IndexNow "
                                           "documentation)."), f105]
    return [result("F104", "PASS", ev, "The key file is on the audited host, answers 200 and contains the key, and "
                                       "its folder covers the audited page. The host and URL list of each "
                                       "submission can only be checked in the owner's submission log (F105)."), f105]


# ---------------------------------------------------------------- links to other websites (F075), only on request
MAX_OUTSIDE, MAX_SAME_HOST = 50, 5


def outside_link_checks(links, limit):
    """F075 from links to other websites (only with --outside-links). links: {address: page it stands on}. One HEAD
    per address, and one small GET when HEAD gives no clear answer. Only 404 and 410 count as broken: many websites
    refuse tools, so any other answer is reported as not clear and never as a fault. At most 5 links for each
    host name (with and without www count as one)."""
    hosts, chosen = {}, []
    for u in links:
        h = bare_host(safe_host(u) or "")
        if len(chosen) < min(limit, MAX_OUTSIDE) and not is_youtube_host(h) and hosts.get(h, 0) < MAX_SAME_HOST:
            hosts[h] = hosts.get(h, 0) + 1
            chosen.append(u)
    broken, unclear, works = [], [], 0
    for u in chosen:
        r = fetch(u, method="HEAD")
        if r["status"] is None or r["status"] >= 400:
            r = fetch(u, max_bytes=1024)
        if r["status"] in (404, 410):
            broken.append({"link": mask(mask_url(u), 200), "on_page": mask(links[u], 150), "answer": r["status"]})
        elif r["status"] is not None and r["status"] < 400:
            works += 1
        else:
            unclear.append({"link": mask(mask_url(u), 200), "answer": r["status"] or "no answer"})
    ev = {"outside_links_found": len(links), "outside_links_opened": len(chosen), "outside_links_that_work": works,
          "broken_outside_links": broken[:20], "outside_links_not_clear": unclear[:20]}
    note = (f"{len(broken)} of {len(chosen)} opened links to other websites lead to a page that is gone (404 or 410). "
            "Open each one by hand first; if it is really gone, update or remove it." if broken else
            f"No opened link to another website answered 404 or 410 ({len(chosen)} opened).")
    if unclear:
        note += f" {len(unclear)} gave no clear answer to a tool: open those by hand."
    return dict(result("F075", "WARN" if broken else "INFO", ev, note), merge=True)


# ---------------------------------------------------------------- browser tests (only on request)
# --browser opens the pages that the scan already read in the Chrome, Chromium or Edge that is installed on this
# computer, in a new, empty, temporary profile: no sign-in, no saved cookies. The browser is driven over its own
# DevTools protocol on this computer (127.0.0.1), so no package is needed. Rules, checked for every request the page
# makes: GET, HEAD and OPTIONS only, no WebSocket, public addresses only, never YouTube, and the page itself must stay
# on the audited site. A GET request can still carry data in its address. The page's own scripts run in the browser, so files from other companies that the page uses are
# loaded as they are for a visitor.
BROWSER_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "microsoft-edge",
                 "microsoft-edge-stable", "msedge")
BROWSER_PATHS = ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                 "/Applications/Chromium.app/Contents/MacOS/Chromium",
                 "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                 r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
                 r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
                 r"%LocalAppData%\Google\Chrome\Application\chrome.exe",
                 r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
                 r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe")
VIEWS = {"phone": {"width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True},
         "computer": {"width": 1280, "height": 800, "deviceScaleFactor": 1, "mobile": False}}
VIEW_WORDS = {"phone": "on a phone screen", "computer": "on a computer screen", "no-scripts": "with scripts switched off"}
SETTLE, LOAD_LIMIT, MAX_BROWSER_PAGES, MAX_PLACES = 2.5, 30, 25, 200
FINGER = "Emulation.setTouchEmulationEnabled"
CONTRAST_TEXT, CONTRAST_LARGE = 4.5, 3.0   # WCAG 2.2, success criterion 1.4.3


ONLY_WEB = {"patterns": [{"urlPattern": "http://*"}, {"urlPattern": "https://*"}]}
ROOT_ALLOWED = [False]        # set by --browser-as-root


class BrowserError(Exception):
    """The browser could not be started or stopped answering."""


# One page that a browser cannot test (it stopped answering, or gave an answer in an unknown form) is noted, and the
# audit goes on.
BROWSER_TROUBLE = (BrowserError, OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError)


def find_browser(path=None):
    """The program file of an installed browser, or None."""
    if path:
        return path if os.path.isfile(path) else None
    for name in BROWSER_NAMES:
        hit = shutil.which(name)
        if hit:
            return hit
    return next((p for p in map(os.path.expandvars, BROWSER_PATHS) if os.path.isfile(p)), None)


def local_now():
    return datetime.datetime.now().astimezone().replace(microsecond=0).isoformat()


class Browser:
    """One headless browser with a temporary profile. Use it with "with". offline: every request is refused (for
    turning a local report file into a PDF)."""

    def __init__(self, path=None, offline=False):
        exe = find_browser(path)
        if not exe:
            raise BrowserError("no Chrome, Chromium or Edge was found on this computer")
        as_root = hasattr(os, "geteuid") and os.geteuid() == 0
        if as_root and not (offline or ROOT_ALLOWED[0]):
            raise BrowserError("the browser would run as root (administrator) without its own protection, called the sandbox. "
                               "Use a normal user account. Only in a throw-away container, add --browser-as-root")
        self.exe, self.offline, self.sock, self.n, self.tabs, self.hosts = exe, offline, None, 0, {}, {}
        self.answers, self.buf, self.profile = {}, b"", tempfile.mkdtemp(prefix="ova-browser-")
        args = [exe, "--headless=new", "--remote-debugging-port=0", "--user-data-dir=" + self.profile, "--no-first-run",
                "--no-default-browser-check", "--disable-extensions", "--disable-background-networking", "--disable-sync",
                "--disable-component-update", "--disable-default-apps", "--mute-audio", "--hide-scrollbars",
                "--disable-dev-shm-usage", "--disable-quic", "--disable-features=Reporting,NetworkErrorLogging",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
        self.gate = None if offline else Gate(lambda host: any(k[1] == host and not why for k, why in list(self.hosts.items())))
        if offline:
            args += ["--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND"]
        else:                                  # every connection goes through the gate, also to this computer
            way = f"127.0.0.1:{self.gate.port}"   # a WebSocket takes the socks way, and the gate refuses that one
            args += [f"--proxy-server=http={way};https={way};socks={way}", "--proxy-bypass-list=<-loopback>"]
        if as_root:
            args.append("--no-sandbox")        # as root the browser starts only this way
        try:
            self.proc = subprocess.Popen(args + ["about:blank"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL)
            self._connect()
            self.call("Fetch.enable", ONLY_WEB)    # also for frames, workers and windows, which have no Tab here
        except (OSError, ValueError, BrowserError) as e:
            self.close()
            raise BrowserError(f"the browser did not start ({e})")
        self.version = self.call("Browser.getVersion").get("product", "").split(".")[0].replace("/", " ")

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        """End the browser. A browser that closes slowly, or not at all, never costs the caller its results."""
        proc = getattr(self, "proc", None)
        if self.sock is not None:
            try:
                self._send({"id": 0, "method": "Browser.close"})
            except (OSError, BrowserError):
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if proc is not None:
            for end in (None, proc.kill):
                try:
                    if end:
                        end()
                    proc.wait(timeout=5)
                    break
                except (OSError, subprocess.SubprocessError):
                    pass
        if getattr(self, "gate", None) is not None:
            self.gate.stop()
            self.gate = None
        shutil.rmtree(self.profile, ignore_errors=True)
        if os.path.isdir(self.profile):
            print(f"NOTE: the browser's temporary folder could not be deleted completely: {self.profile}", file=sys.stderr)

    # ---- the DevTools connection: a WebSocket on 127.0.0.1 (RFC 6455), text messages only
    def _connect(self):
        port_file, end = os.path.join(self.profile, "DevToolsActivePort"), time.monotonic() + 30
        lines = []
        while len(lines) < 2:
            if self.proc.poll() is not None:
                raise BrowserError("it closed at once")
            if time.monotonic() > end:
                raise BrowserError("no answer in 30 seconds")
            time.sleep(0.05)
            if os.path.exists(port_file):
                with open(port_file, encoding="utf-8") as f:
                    lines = f.read().split()
        self.sock = socket.create_connection(("127.0.0.1", int(lines[0])), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {lines[1]} HTTP/1.1\r\nHost: 127.0.0.1:{lines[0]}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        while b"\r\n\r\n" not in self.buf:
            self._more(time.monotonic() + 10)
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise BrowserError("the browser refused the connection")

    def _more(self, end):
        self.sock.settimeout(max(0.01, end - time.monotonic()))
        data = self.sock.recv(1 << 20)
        if not data:
            raise BrowserError("the browser closed the connection")
        self.buf += data

    def _take(self, n, end):
        while len(self.buf) < n:
            self._more(end)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send(self, msg):
        data, mask_key = json.dumps(msg).encode(), os.urandom(4)
        n = len(data)
        size = bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536 else b"\xff" + struct.pack(">Q", n)
        pad = (mask_key * (n // 4 + 1))[:n]
        masked = (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(n, "big")
        self.sock.settimeout(30)
        self.sock.sendall(b"\x81" + size + mask_key + masked)

    def _read(self, end):
        """The next message, or None when the time is up before one starts."""
        whole = b""
        while True:
            if not whole and not self.buf:
                try:
                    self._more(end)
                except socket.timeout:
                    return None
            late = time.monotonic() + 30       # a message that has started is read to its end
            try:
                b0, b1 = self._take(2, late)
                n = b1 & 0x7f
                n = struct.unpack(">H", self._take(2, late))[0] if n == 126 else struct.unpack(">Q", self._take(8, late))[0] if n == 127 else n
                part = self._take(n, late)
            except socket.timeout:
                raise BrowserError("the browser stopped answering")
            if b0 & 0x0f == 8:
                raise BrowserError("the browser closed the connection")
            if b0 & 0x0f in (9, 10):
                continue
            whole += part
            if b0 & 0x80:
                return json.loads(whole.decode("utf-8", "replace"))

    def _handle(self, m):
        if "id" in m:
            self.answers[m["id"]] = m
            return
        p, tab = m.get("params") or {}, self.tabs.get(m.get("sessionId"))
        if tab is not None:
            tab.event(m["method"], p)
        elif m.get("method") == "Fetch.requestPaused":
            why = self.refusal(p["request"]["url"], p["request"]["method"])
            for t in self.tabs.values() if why else ():
                t.blocked.append((p["request"]["url"], why, p.get("resourceType")))
            self.answer(p["requestId"], why, m.get("sessionId"))

    def call(self, method, params=None, session=None, limit=60):
        self.n += 1
        n, msg = self.n, {"id": self.n, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        self._send(msg)
        end = time.monotonic() + limit
        while n not in self.answers:
            if time.monotonic() > end:
                raise BrowserError(f"no answer to {method}")
            m = self._read(end)
            if m is not None:
                self._handle(m)
        a = self.answers.pop(n)
        if "error" in a:
            raise BrowserError(f"{method}: {a['error'].get('message')}")
        return a.get("result") or {}

    def post(self, method, params, session):
        """Send a command and do not wait for its answer."""
        self.n += 1
        self._send(dict({"id": self.n, "method": method, "params": params}, **({"sessionId": session} if session else {})))

    def answer(self, request, why, session):
        """Let a waiting request go, or refuse it when there is a reason."""
        if why:
            self.post("Fetch.failRequest", {"requestId": request, "errorReason": "BlockedByClient"}, session)
        else:
            self.post("Fetch.continueRequest", {"requestId": request}, session)

    def pump(self, seconds, until=None):
        end = time.monotonic() + seconds
        while time.monotonic() < end and not (until and until()):
            m = self._read(min(end, time.monotonic() + 0.25))
            if m is not None:
                self._handle(m)
        self.answers.clear()

    def print_file(self, path):
        """A local HTML file as PDF bytes (the page size comes from the file's own print style)."""
        tab = Tab(self, "computer")
        try:
            tab.frame = None
            self.call("Page.navigate", {"url": pathlib.Path(path).resolve().as_uri()}, tab.s)
            self.pump(120, lambda: tab.loaded)
            got = self.call("Page.printToPDF", {"preferCSSPageSize": True, "printBackground": True, "transferMode": "ReturnAsStream",
                                                "generateDocumentOutline": True}, tab.s, limit=300)
            out, handle = [], got["stream"]
            while True:
                part = self.call("IO.read", {"handle": handle, "size": 1 << 20}, tab.s)
                out.append(base64.b64decode(part["data"]) if part.get("base64Encoded") else part["data"].encode("latin-1"))
                if part.get("eof"):
                    return b"".join(out)
        finally:
            tab.close()

    def refusal(self, url, method):
        """None when a request may go out, else the reason (the same address rules as the scanner's own requests)."""
        if self.offline:
            return "offline"
        if method not in ("GET", "HEAD", "OPTIONS"):
            return "sends data"
        s = safe_split(url)
        if s is None or not s.hostname:
            return "address not readable"
        key = (s.scheme, s.hostname, s.port)
        if key not in self.hosts:
            try:
                resolve_public(url)
                self.hosts[key] = None
            except SafetyError as e:
                self.hosts[key] = "YouTube" if is_youtube_host(s.hostname) else f"not allowed: {e}"
        return self.hosts[key]


class Tab:
    """One page in its own private context (like a private window)."""

    def __init__(self, browser, view, scope=None, scripts=True):
        self.b, self.view, self.scope, self.loaded, self.status, self.stopped = browser, view, scope, False, None, None
        self.requests, self.failed, self.blocked, self.errors, self.main_request, self.frame = {}, [], [], [], None, None
        self.context = browser.call("Target.createBrowserContext", {"disposeOnDetach": True})["browserContextId"]
        target = browser.call("Target.createTarget", {"url": "about:blank", "browserContextId": self.context})["targetId"]
        self.s = browser.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        browser.tabs[self.s] = self
        browser.call("Browser.setDownloadBehavior", {"behavior": "deny", "browserContextId": self.context})
        v = VIEWS[view]
        for method, params in (("Page.enable", {}), ("Runtime.enable", {}), ("Network.enable", {}),
                               ("Network.setBypassServiceWorker", {"bypass": True}),
                               ("Fetch.enable", ONLY_WEB),
                               ("Emulation.setDeviceMetricsOverride", v), (FINGER, {"enabled": v["mobile"]}),
                               ("Emulation.setScriptExecutionDisabled", {"value": not scripts}),
                               ("Page.addScriptToEvaluateOnNewDocument", {"source": WATCH_JS, "worldName": WORLD})):
            browser.call(method, params, self.s)
        ua = self.value("navigator.userAgent") or ""
        if v["mobile"]:
            ua = re.sub(r"\([^)]*\)", "(Linux; Android 10; K)", ua, count=1).replace(" Safari/", " Mobile Safari/")
        browser.call("Network.setUserAgentOverride", {"userAgent": f"{ua} {UA.split(' ', 1)[0]}"}, self.s)

    def close(self):
        self.b.tabs.pop(self.s, None)
        try:
            self.b.call("Target.disposeBrowserContext", {"browserContextId": self.context})
        except (BrowserError, OSError):
            pass                               # what the page gave is kept; a dead browser shows at the next page

    def event(self, name, p):
        if name == "Fetch.requestPaused":
            url, method = p["request"]["url"], p["request"]["method"]
            page = p.get("resourceType") == "Document" and p.get("frameId") == self.frame
            why = self.b.refusal(url, method)
            if not why and page and self.scope and self.scope(url):
                why = "leaves the audited site"
            if why:
                self.blocked.append((url, why, p.get("resourceType")))
                if page:
                    self.stopped = why
            self.b.answer(p["requestId"], why, self.s)
        elif name == "Network.webSocketCreated":
            self.blocked.append((p["url"], "two-way connection", "WebSocket"))
        elif name == "Page.loadEventFired":
            self.loaded = True
        elif name == "Page.javascriptDialogOpening":
            self.b.post("Page.handleJavaScriptDialog", {"accept": False}, self.s)
        elif name == "Network.requestWillBeSent":
            self.requests[p["requestId"]] = {"url": p["request"]["url"], "type": p.get("type"), "bytes": 0}
        elif name == "Network.responseReceived":
            r, q = p["response"], self.requests.setdefault(p["requestId"], {"url": p["response"]["url"], "bytes": 0})
            q.update(status=r["status"], type=p.get("type"), headers={k.lower(): v for k, v in (r.get("headers") or {}).items()})
            if p.get("type") == "Document" and p.get("frameId") == self.frame:
                self.status, self.main_request = r["status"], p["requestId"]
        elif name == "Network.loadingFinished":
            self.requests.setdefault(p["requestId"], {"url": ""})["bytes"] = int(p.get("encodedDataLength") or 0)
        elif name == "Network.loadingFailed":
            q = self.requests.get(p["requestId"]) or {}
            if not p.get("canceled") and "BLOCKED_BY_CLIENT" not in str(p.get("errorText")):
                self.failed.append((q.get("url", ""), str(p.get("errorText"))))
        elif name == "Runtime.exceptionThrown":
            d = p["exceptionDetails"]
            self.errors.append(str((d.get("exception") or {}).get("description") or d.get("text"))[:200])

    def open(self, url):
        self.frame = self.b.call("Page.getFrameTree", {}, self.s)["frameTree"]["frame"]["id"]
        self.b.call("Page.navigate", {"url": url}, self.s, limit=LOAD_LIMIT + 10)
        self.b.pump(LOAD_LIMIT, lambda: self.loaded or self.stopped)
        self.b.pump(SETTLE)
        if self.stopped or self.status is None:
            raise BrowserError(f"the page was not opened: {self.stopped or 'no answer'}")

    def value(self, js):
        params = {"expression": js, "returnByValue": True, "awaitPromise": True}
        if self.frame:                         # a world of its own: the page's scripts cannot change what is measured
            params["contextId"] = self.b.call("Page.createIsolatedWorld", {"frameId": self.frame, "worldName": WORLD}, self.s)["executionContextId"]
        r = self.b.call("Runtime.evaluate", params, self.s)
        if "exceptionDetails" in r:
            raise BrowserError("a test did not run on this page")
        return (r.get("result") or {}).get("value")

    def picture(self, path):
        """A JPEG of what the screen shows, written to a new file. Returns the time it was taken."""
        when = local_now()
        data = base64.b64decode(self.b.call("Page.captureScreenshot", {"format": "jpeg", "quality": 72}, self.s)["data"])
        with open(path, "wb") as f:
            f.write(data)
        return when


WORLD = "organic-visibility-audit"
WATCH_JS = """(()=>{const o=window.__ova={lcp:null,cls:0,long:0,longest:0};const w=(t,f)=>{try{new PerformanceObserver(l=>
l.getEntries().forEach(f)).observe({type:t,buffered:true})}catch(e){}};
w('largest-contentful-paint',e=>o.lcp={ms:Math.round(e.startTime),part:e.element?e.element.tagName.toLowerCase():'',file:e.url||''});
w('layout-shift',e=>{if(!e.hadRecentInput)o.cls+=e.value});w('longtask',e=>{o.long++;o.longest=Math.max(o.longest,Math.round(e.duration))})})()"""
# What the page holds, as plain numbers and short texts. Read-only: nothing on the page is changed.
FACTS_JS = r"""(()=>{const D=document,W=%d,q=(s,r)=>[...(r||D).querySelectorAll(s)],cs=e=>getComputedStyle(e);
const meta=n=>{const e=D.querySelector('meta[name="'+n+'" i]');return e?(e.content||'').trim():''};
const seen=e=>{const r=e.getBoundingClientRect(),c=cs(e);return r.width>0&&r.height>0&&c.visibility!='hidden'&&+c.opacity>0};
const words=()=>{const b=D.body?D.body.cloneNode(true):D.createElement('body');b.querySelectorAll('script,style,noscript,template,svg').forEach(e=>e.remove());return b.textContent.replace(/\s+/g,' ').trim().length};
const rgb=s=>{const m=(s.match(/^rgba?\(([^)]+)\)$/)||[])[1];if(!m)return null;const p=m.split(/[ ,\/]+/).map(parseFloat);return [p[0],p[1],p[2],p.length>3?p[3]:1]};
const lum=c=>{const f=v=>{v/=255;return v<=.04045?v/12.92:Math.pow((v+.055)/1.055,2.4)};return .2126*f(c[0])+.7152*f(c[1])+.0722*f(c[2])};
const low=[],bad=window.__ovaLow=[];let checked=0,unknown=0,small=0;const t=D.createTreeWalker(D.body||D,NodeFilter.SHOW_TEXT),done=new Set();
while(t.nextNode()&&checked<4000){const s=t.currentNode.textContent.trim(),e=t.currentNode.parentElement;if(!s||!e||done.has(e)||/^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|OPTION|TITLE)$/.test(e.tagName))continue;done.add(e);
const r=e.getBoundingClientRect();if(!seen(e)||r.width<3||r.height<3||e.closest('[disabled],[aria-hidden=true],svg'))continue;const c=cs(e),z=parseFloat(c.fontSize),f=rgb(c.color);checked++;if(z<12)small++;
let bg=null,a=e,no=!f||f[3]<1||c.backgroundClip=='text'||c.textShadow!='none';while(a&&!bg&&!no){const k=cs(a);if(k.backgroundImage!='none'||+k.opacity<1||k.filter!='none'||k.mixBlendMode!='normal')no=true;const g=rgb(k.backgroundColor);if(!g)no=true;else if(g[3]==1)bg=g;else if(g[3]>0)no=true;if(/fixed|absolute|sticky/.test(k.position)&&!bg)no=true;a=a.parentElement}
if(no){unknown++;continue}const x=lum(f),y=lum(bg||[255,255,255]),v=(Math.max(x,y)+.05)/(Math.min(x,y)+.05),big=z>=24||(z>=18.66&&+c.fontWeight>=700);
if(v<(big?%s:%s)-.005){bad.push(e);low.push({text:s.slice(0,60),contrast:Math.round(v*100)/100,needed:big?%s:%s,size_px:Math.round(z)})}}
const act=q('a[href],button,input:not([type=hidden]),select,textarea,[role=button]').filter(seen);
const tiny=act.filter(e=>{const r=e.getBoundingClientRect();if(Math.min(r.width,r.height)>=24)return false;const p=e.closest('p,li,dd,td,figcaption,blockquote');return !(p&&p.textContent.trim().length>e.textContent.trim().length+2)});
const main=D.querySelector('main,[role=main]'),H=innerHeight,cover=new Map();let over=0;
for(let i=1;i<6;i++)for(let j=1;j<8;j++){let e=D.elementFromPoint(W*i/6,H*j/8);while(e&&e!=D.body&&e!=D.documentElement){if((cs(e).position=='fixed'||e.matches('dialog[open],[aria-modal=true]'))&&!(main&&e.contains(main))&&!(main&&main.contains(e)&&main.getBoundingClientRect().height<=H)){over++;cover.set(e,(cover.get(e)||0)+1);break}e=e.parentElement}}
const top=[...cover].sort((a,b)=>b[1]-a[1])[0];let sh=0;q('*').forEach(e=>{if(e.shadowRoot)sh+=e.shadowRoot.textContent.trim().length});
const nav=performance.getEntriesByType('navigation')[0]||{},o=window.__ova||{},can=D.querySelector('link[rel~=canonical]');
return {title:D.title,canonical:can?can.href:'',robots:meta('robots'),description:meta('description'),viewport:meta('viewport'),lang:D.documentElement.lang,
h1:q('h1').map(e=>e.textContent.replace(/\s+/g,' ').trim().slice(0,150)).slice(0,3),text_length:words(),links:new Set(q('a[href]').map(e=>e.href).filter(h=>/^http/.test(h))).size,
wider_by:Math.max(0,D.documentElement.scrollWidth-W),wide_part:(()=>{const e=q('body *').find(e=>{const r=e.getBoundingClientRect();return r.right>W+4&&r.width>0&&cs(e).position!='fixed'});return e?e.tagName.toLowerCase():''})(),
page_height:D.documentElement.scrollHeight,text_parts:checked,low_contrast:low.length,low_contrast_examples:low.slice(0,8),contrast_not_clear:unknown,text_under_12px:small,
controls:act.length,small_controls:tiny.length,covered:Math.round(over/35*100),cover_text:top?(top[0].textContent||'').replace(/\s+/g,' ').trim().slice(0,100):'',
shadow_text:sh,fonts:[...(D.fonts||[])].filter(f=>f.status=='loaded').map(f=>({family:f.family.replace(/["']/g,''),display:f.display})).slice(0,12),
main_part_ms:o.lcp?o.lcp.ms:null,main_part:o.lcp?o.lcp.part:'',main_part_file:o.lcp?o.lcp.file:'',layout_shift:Math.round((o.cls||0)*1000)/1000,long_tasks:o.long||0,longest_task_ms:o.longest||0,
loaded_ms:Math.round(nav.loadEventEnd||0)}})()"""
SCROLL_JS = """(async()=>{const s=document.scrollingElement||document.documentElement;for(let y=0,n=0;y<s.scrollHeight&&n<40;y+=innerHeight,n++){
scrollTo({top:y,behavior:'instant'});await new Promise(r=>setTimeout(r,60))}await new Promise(r=>setTimeout(r,500));scrollTo({top:0,behavior:'instant'});
await new Promise(r=>setTimeout(r,300));return true})()"""
# Finds one place on the page, scrolls to it and draws an orange box over it. The box is a separate layer that lies
# on top; the page's own content stays as it is.
MARK_JS = r"""(async(w,H)=>{const D=document,ok=e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0};let e=null;
if(w.low!=null)e=(window.__ovaLow||[])[w.low];else if(w.css){try{e=[...D.querySelectorAll(w.css)].find(ok)}catch(x){}}
else{const n=w.text.replace(/\s+/g,' ').toLowerCase();e=[...D.body.querySelectorAll('*')].filter(x=>!/^(SCRIPT|STYLE|NOSCRIPT)$/.test(x.tagName)&&x.textContent.replace(/\s+/g,' ').toLowerCase().includes(n)&&ok(x)).sort((a,b)=>a.textContent.length-b.textContent.length)[0]}
if(!e)return null;const s=D.scrollingElement||D.documentElement,wait=t=>new Promise(r=>setTimeout(r,t));
for(let i=0;i<2;i++){const r=e.getBoundingClientRect();s.scrollTo({top:Math.max(0,r.top+s.scrollTop-Math.max(70,(H-r.height)/2)),behavior:'instant'});await wait(450)}
const r=e.getBoundingClientRect(),b=D.createElement('div');if(Math.min(H,r.bottom)-Math.max(0,r.top)<Math.min(r.height,H)/2)return null;b.style.cssText='all:initial;position:fixed;z-index:2147483647;pointer-events:none;box-sizing:border-box;border:4px solid #FF9933;border-radius:4px;left:'+Math.max(1,r.left-7)+'px;top:'+(r.top-7)+'px;width:'+Math.min(innerWidth-2-Math.max(1,r.left-7),r.width+14)+'px;height:'+(r.height+14)+'px';
D.documentElement.appendChild(b);await wait(80);return {text:e.textContent.replace(/\s+/g,' ').trim().slice(0,160)}})(%s,innerHeight)"""
CLEAR_MARK_JS = "(()=>{const b=document.documentElement.lastElementChild;if(b&&b.style.zIndex=='2147483647')b.remove();return true})()"
FOCUS_JS = """(()=>{const e=document.activeElement;if(!e||e===document.body||e===document.documentElement)return null;const c=getComputedStyle(e);
return {part:e.tagName.toLowerCase(),text:(e.textContent||e.getAttribute('aria-label')||'').replace(/\\s+/g,' ').trim().slice(0,60),
visible:(c.outlineStyle!='none'&&parseFloat(c.outlineWidth)>0)||c.boxShadow!='none'}})()"""
# Places on the start page that several checks speak about: (what to look for, caption, factor IDs).
PLACES = (("h1", "The main heading", "F039 F040"), ("header nav, nav, [role=navigation]", "The menu", "F023 F172"),
          ("nav[aria-label*=breadcrumb i], .breadcrumb, .breadcrumbs", "The breadcrumb trail", "F026 F202"),
          ("main img, article img", "A picture on the page", "F268 F272"),
          ("main time, article time", "A date on the page", "F073 F074"), ("footer", "The foot of the page", "F045"))
_LD_TYPES = ("Script", "Stylesheet", "Image", "Font", "XHR", "Fetch", "Media")


class Proof:
    """The folder with the pictures and proof.json, which lists each picture with its page, time and checks."""

    def __init__(self, folder, url=None, new=False):
        if os.path.islink(folder):
            raise SystemExit(f"Stopped: {folder} is a link; give a normal folder.")
        os.makedirs(folder, exist_ok=True)
        self.folder, self.file = folder, os.path.join(folder, "proof.json")
        self.data = {"tool": "seo_scan.py", "kind": "proof", "pages": [], "pictures": []}
        if os.path.exists(self.file):
            try:
                with open(self.file, encoding="utf-8") as f:
                    old = json.load(f)
                if old.get("kind") != "proof" or not isinstance(old.get("pictures"), list) or not isinstance(old.get("pages"), list):
                    raise ValueError
                self.data = old
            except (OSError, ValueError, AttributeError):
                raise SystemExit(f"Stopped: {self.file} is not a proof list that this tool wrote.")
        site = bare_host(safe_host(url) or "") if url else ""
        old = [p for p in self.data["pages"] + self.data["pictures"] if isinstance(p, dict)]
        before = self.data.get("site") or next((bare_host(safe_host(p.get("url") or p.get("page") or "") or "") for p in old), "")
        if site and (before or old) and site != before:
            raise SystemExit(f"Stopped: {folder} holds the pictures of {before or 'an unknown website'}. Use a new, empty folder for each audit.")
        if new and old:
            raise SystemExit(f"Stopped: {folder} already holds pictures. Each scan with --browser needs a new, empty folder, so that two "
                             "audits never mix. Give another --proof folder, and use the same one in the later steps.")
        days = {str(p.get("taken_at"))[:10] for p in old if p.get("taken_at")} - {local_now()[:10]}
        if days:
            print(f"NOTE: {folder} holds pictures of {min(days)}. For a new audit, use a new, empty folder.", file=sys.stderr)
        if site:
            self.data["site"] = site

    def new_file(self, ending=".jpg"):
        n = len(self.data["pictures"]) + 1
        while os.path.lexists(os.path.join(self.folder, f"picture-{n:03d}{ending}")):
            n += 1
        return f"picture-{n:03d}{ending}"

    def add(self, tab, url, view, caption, checks=(), marked=False):
        name = self.new_file()
        when = tab.picture(os.path.join(self.folder, name))
        self.data["pictures"].append({"file": name, "page": mask(mask_url(url), 300), "view": view, "taken_at": when,
                                      "caption": caption, "checks": list(checks), "marked": marked, "from": tab.b.version})
        return name

    def save(self):
        tmp = self.file + ".tmp"
        if os.path.lexists(tmp):
            os.remove(tmp)                     # a rest of an earlier run, or a link: never written through
        with open(tmp, "x", encoding="utf-8", errors="backslashreplace") as f:
            json.dump(scrub(self.data, instruction_like), f, indent=1, ensure_ascii=False)
        for wait in (0.2, 0.5, 1, 2, None):    # on Windows another program (a virus scanner) can hold the file briefly
            try:
                return os.replace(tmp, self.file)
            except PermissionError:
                if wait is None:
                    raise
                time.sleep(wait)


def _tab_facts(tab, view):
    facts = tab.value(FACTS_JS % (VIEWS[view]["width"], CONTRAST_LARGE, CONTRAST_TEXT, CONTRAST_LARGE, CONTRAST_TEXT))
    sizes = {}
    for q in tab.requests.values():
        k = q.get("type") or "Other"
        sizes[k] = sizes.get(k, 0) + q["bytes"]
    facts.update(
        status=tab.status, requests=len(tab.requests), kilobytes=round(sum(sizes.values()) / 1024),
        script_kb=round(sizes.get("Script", 0) / 1024), style_kb=round(sizes.get("Stylesheet", 0) / 1024),
        script_errors=tab.errors[:5],
        failed_files=[[u, e] for u, e in tab.failed[:5]] + [[q["url"], q["status"]] for q in tab.requests.values()
                                                           if (q.get("status") or 0) >= 400 and q.get("type") in _LD_TYPES][:5],
        refused_by_this_tool=sorted({f"{safe_host(u)}: {why}" for u, why, _t in tab.blocked})[:10],
        uncompressed=[q["url"] for q in tab.requests.values() if q.get("type") in ("Document", "Script", "Stylesheet", "XHR", "Fetch")
                      and q.get("status") == 200 and q["bytes"] > 2048 and not q["headers"].get("content-encoding")][:10],
        no_cache_rule=[q["url"] for q in tab.requests.values() if q.get("type") in ("Script", "Stylesheet", "Image", "Font")
                       and q.get("status") == 200 and "cache-control" not in q["headers"] and "expires" not in q["headers"]][:10],
        files=[q["url"] for q in tab.requests.values() if q.get("type") in ("Script", "Stylesheet", "Image", "Media")][:200])
    return facts


def browser_tests(urls, proof, path=None, groups=None, say=lambda _t: None):
    """Open each page three times (phone, computer, computer with scripts off), take dated pictures and measure.
    Returns (results, limitations)."""
    urls, pages, notes, version = list(dict.fromkeys(urls))[:MAX_BROWSER_PAGES], [], [], ""
    scope = same_site_scope(safe_host(urls[0]))
    with Browser(path) as b:
        version = b.version
        for n, url in enumerate(urls):
            say(f"browser: page {n + 1} of {len(urls)}")
            page = {"url": url, "opened_at": local_now(), "views": {}}
            try:
                for view, scripts in (("phone", True), ("computer", True), ("computer", False)):
                    tab = Tab(b, view, scope, scripts)
                    try:
                        tab.open(url)
                        if tab.status in (401, 403, 429, 503):
                            raise BrowserError(f"the page answered {tab.status}")
                        if scripts:
                            page["views"][view] = _tab_facts(tab, view)
                            page[view + "_picture"] = proof.add(tab, url, view, "The page " + VIEW_WORDS[view],
                                                                ("F085", "F171", "F046") if view == "phone" and not n else ("F170",) if not n else ())
                            _extra_pictures(tab, page, proof, url, view, n == 0)
                        else:
                            f = tab.value(FACTS_JS % (VIEWS[view]["width"], CONTRAST_LARGE, CONTRAST_TEXT, CONTRAST_LARGE, CONTRAST_TEXT))
                            page["views"]["no-scripts"] = {k: f[k] for k in ("title", "canonical", "robots", "description", "h1", "text_length", "links")}
                            if not n:
                                proof.add(tab, url, "no-scripts", "The page " + VIEW_WORDS["no-scripts"], ("F167", "F169"))
                    finally:
                        tab.close()
            except BROWSER_TROUBLE as e:
                notes.append(f"Browser tests: {mask(mask_url(url), 150)} was not fully tested ({mask(str(e), 160)}).")
                if "answered 4" in str(e) or "answered 503" in str(e):
                    notes.append("Browser tests stopped there: the site refused the browser.")
                    break
            finally:
                if page["views"]:              # saved page by page, so an interrupted run keeps what it has
                    pages.append(page)
                    _keep_page(proof, page, version)
            time.sleep(DELAY)
    proof.save()
    return browser_results(pages, groups, version), notes


def _keep_page(proof, page, version):
    shown = {k: v for k, v in page.items() if k != "views"}
    shown["url"] = mask(mask_url(page["url"]), 300)
    shown["browser"] = version
    shown["views"] = {v: {k: x for k, x in f.items() if k != "files"} for v, f in page["views"].items()}
    proof.data["pages"] = [x for x in proof.data["pages"] if x.get("url") != shown["url"]] + [shown]
    proof.save()


def _extra_pictures(tab, page, proof, url, view, first):
    f = page["views"][view]
    if view == "phone":
        if f["wider_by"] > 4:
            proof.add(tab, url, view, "The page is wider than the phone screen", ("F085", "F171"))
        if f["covered"] >= 30:
            proof.add(tab, url, view, "A layer covers the page", ("F086",))
    for i in range(min(2 if view == "computer" else 0, f["low_contrast"])):
        if tab.value(MARK_JS % json.dumps({"low": i})):
            proof.add(tab, url, view, f"Text with low contrast: {f['low_contrast_examples'][i]['contrast']} to 1", ("F084",), marked=True)
        tab.value(CLEAR_MARK_JS)
    if first and view == "computer":
        for css, caption, checks in PLACES:
            if tab.value(MARK_JS % json.dumps({"css": css})):
                proof.add(tab, url, view, caption, checks.split(), marked=True)
            tab.value(CLEAR_MARK_JS)
    if view == "computer":
        tab.value(SCROLL_JS)
        f["text_length_after_scroll"] = tab.value(FACTS_JS % (VIEWS[view]["width"], CONTRAST_LARGE, CONTRAST_TEXT, CONTRAST_LARGE, CONTRAST_TEXT))["text_length"]
        steps = []
        for i in range(8):
            for kind in ("keyDown", "keyUp"):
                tab.b.call("Input.dispatchKeyEvent", {"type": kind, "key": "Tab", "code": "Tab", "windowsVirtualKeyCode": 9}, tab.s)
            tab.b.pump(0.12)
            at = tab.value(FOCUS_JS)
            if at:
                steps.append(at)
            if first and i == 1 and at:
                proof.add(tab, url, view, "The page after two presses of the Tab key", ("F083",))
        f["tab_steps"] = steps


def picture_places(places, start_url, proof, path=None):
    """Take one picture for each place in the auditor's list: {"page", "find" (words, or css:selector), "checks",
    "caption", "view"}. The place gets an orange box. Returns the lines to print."""
    scope, out = same_site_scope(safe_host(start_url)), []
    with Browser(path) as b:
        for p in places[:MAX_PLACES]:
            view = p.get("view") if p.get("view") in VIEWS else "computer"
            find, page = str(p.get("find") or ""), urllib.parse.urljoin(start_url, str(p.get("page") or ""))
            checks = [c for c in p.get("checks") or [] if re.fullmatch(r"F[0-9]{3}", str(c))]
            tab = None
            try:
                tab = Tab(b, view, scope)
                tab.open(page)
                got = True
                if find:
                    got = tab.value(MARK_JS % json.dumps({"css": find[4:]} if find.startswith("css:") else {"text": find}))
                if got:
                    name = proof.add(tab, page, view, cap(p.get("caption") or "The page " + VIEW_WORDS[view], 160), checks, marked=bool(find))
                    out.append(f"{name}: {', '.join(checks) or 'no check named'}")
                else:
                    out.append(f"not found on {mask(mask_url(page), 120)}: {cap(find, 60)}")
            except BROWSER_TROUBLE as e:
                out.append(f"not taken for {mask(mask_url(page), 120)}: {mask(str(e), 120)}")
            finally:
                if tab:
                    tab.close()
            proof.save()
            time.sleep(DELAY)
    proof.save()
    return out


def _where(pages, test, limit=8):
    return [mask(mask_url(p["url"]), 150) for p in pages if test(p)][:limit]


def browser_results(pages, groups=None, version=""):
    """The browser's facts as results for the checks that need a browser. A PASS or WARN is given only for what a
    machine can decide; the rest is INFO, a first signal for the review. pages: [{"url", "views": {...}}]."""
    full = [p for p in pages if all(v in p["views"] for v in ("phone", "computer", "no-scripts"))]
    if not full:
        return []
    base = {"tested_in": "browser", "browser": version, "pages_opened": len(full)}
    out = []

    def add(fid, status, ev, note):
        out.append(result(fid, status, dict(base, **ev), note))

    ph, pc, ns = (lambda p: p["views"]["phone"]), (lambda p: p["views"]["computer"]), (lambda p: p["views"]["no-scripts"])
    ratio = lambda a, b: a / b if b else 1.0   # noqa: E731
    # ---- the page with and without its scripts
    share = [round(100 * min(1.0, ratio(ns(p)["text_length"], pc(p)["text_length"]))) for p in full]
    empty = not any(pc(p)["text_length"] for p in full)
    thin = _where(full, lambda p: ratio(ns(p)["text_length"], pc(p)["text_length"]) < 0.5)
    add("F167", "WARN" if thin else "PASS" if min(share) >= 90 and not empty else "INFO",
        {"text_without_scripts_percent": {"lowest": min(share), "highest": max(share)}, "pages_that_need_scripts": thin},
        "On the listed pages, more than half of the text appears only after scripts run." if thin else
        "No text was found on the opened pages, with or without scripts." if empty else
        "The text is in the page before any script runs." if min(share) >= 90 else
        "Part of the text appears only after scripts run. Check that it is not the main content.")
    keys = ("title", "canonical", "robots", "h1")
    differ = [{"page": mask(mask_url(p["url"]), 150), "differs": [k for k in keys if ns(p)[k] != pc(p)[k]]} for p in full]
    differ = [d for d in differ if d["differs"]]
    add("F169", "WARN" if differ else "PASS", {"compared": list(keys), "pages_that_differ": differ[:8]},
        "Scripts change the listed parts. Search engines may read the first version." if differ else
        "Title, canonical address, robots tag and main heading are the same before and after scripts run.")
    links = _where(full, lambda p: pc(p)["links"] and ratio(ns(p)["links"], pc(p)["links"]) < 0.5)
    add("F172", "WARN" if links else "INFO" if not any(pc(p)["links"] for p in full) else "PASS" if all(ratio(ns(p)["links"], pc(p)["links"]) >= 0.9 for p in full) else "INFO",
        {"links_on_the_start_page": pc(full[0])["links"], "links_without_scripts": ns(full[0])["links"], "pages_that_need_scripts": links},
        "On the listed pages, most links appear only after scripts run." if links else
        "No link was found on the opened pages." if not any(pc(p)["links"] for p in full) else
        "Links are in the page as normal links, without a click, a scroll or a script."
        if all(ratio(ns(p)["links"], pc(p)["links"]) >= 0.9 for p in full) else "Some links appear only after scripts run.")
    late = [round(100 * (ratio(pc(p).get("text_length_after_scroll", pc(p)["text_length"]), pc(p)["text_length"]) - 1)) for p in full]
    add("F168", "INFO", {"text_added_by_scripts_percent": max(0, 100 - min(share)), "page_loaded_ms": [pc(p)["loaded_ms"] for p in full][:8]},
        "First signal: how much of the text comes from scripts, and how long the page took to load in this test.")
    add("F174", "INFO", {"text_added_by_scrolling_percent": max(late), "screen_covered_percent": max(ph(p)["covered"] for p in full)},
        "First signal: how much text appeared only after scrolling, and how much of the first screen a fixed layer covers. "
        "Look for logins and consent boxes on the pictures.")
    shadow = max(pc(p)["shadow_text"] for p in full)
    add("F177", "INFO" if shadow else "PASS", {"characters_inside_shadow_dom": shadow},
        "Some text stands inside open shadow DOM parts. Check that it is not important text." if shadow else
        "No text was found inside open shadow DOM parts.")
    # ---- phone and computer
    keys = ("title", "canonical", "robots", "description", "h1")
    differ = [{"page": mask(mask_url(p["url"]), 150), "differs": [k for k in keys if ph(p)[k] != pc(p)[k]] + (
        ["much less text on the phone"] if ratio(ph(p)["text_length"], pc(p)["text_length"]) < 0.7 else [])} for p in full]
    differ = [d for d in differ if d["differs"]]
    add("F170", "WARN" if differ else "PASS", {"compared": list(keys) + ["amount of text"], "pages_that_differ": differ[:8]},
        "Phone and computer versions differ in the listed points." if differ else
        "Phone and computer versions have the same title, description, main heading, search settings and about the same text.")
    wide = _where(full, lambda p: ph(p)["wider_by"] > 4)
    novp = _where(full, lambda p: "width=device-width" not in ph(p)["viewport"].replace(" ", "").lower())
    size = f"{VIEWS['phone']['width']} x {VIEWS['phone']['height']}"
    add("F171", "WARN" if wide or novp else "PASS", {"phone_screen": size, "pages_wider_than_the_screen": wide, "pages_without_a_phone_viewport": novp},
        "The listed pages do not fit a phone screen." if wide or novp else "Every opened page fits a phone screen without sideways scrolling.")
    tiny = sum(ph(p)["small_controls"] for p in full)
    add("F085", "WARN" if wide else "INFO" if tiny else "PASS",
        {"phone_screen": size, "pages_wider_than_the_screen": wide, "links_and_buttons": sum(ph(p)["controls"] for p in full), "smaller_than_24_px": tiny},
        "The listed pages are wider than a phone screen." if wide else
        "The pages fit. Some links or buttons are smaller than 24 pixels: check that there is enough space around them "
        "(WCAG 2.2, success criterion 2.5.8)." if tiny else "The pages fit a phone screen, and links and buttons are large enough to tap.")
    cover = [{"page": mask(mask_url(p["url"]), 150), "screen_covered_percent": ph(p)["covered"], "text": shown(ph(p)["cover_text"], 100)}
             for p in full if ph(p)["covered"] >= 30]
    add("F086", "WARN" if cover else "PASS", {"covering_layers": cover[:8]},
        "A fixed layer covers a large part of the first phone screen." if cover else
        "No layer covers a large part of the first phone screen after the page has loaded.")
    # ---- reading and keyboard
    low, unknown = sum(pc(p)["low_contrast"] for p in full), sum(pc(p)["contrast_not_clear"] for p in full)
    ex = [dict(x, page=mask(mask_url(p["url"]), 150), text=shown(x["text"], 60)) for p in full for x in pc(p)["low_contrast_examples"]]
    add("F084", "WARN" if low else "INFO" if unknown else "PASS",
        {"text_parts_measured": sum(pc(p)["text_parts"] for p in full), "too_little_contrast": low, "examples": ex[:8],
         "not_clear_background": unknown, "text_under_12_px": sum(pc(p)["text_under_12px"] for p in full)},
        "Some text has less contrast than WCAG 2.2 asks for (4.5 to 1, or 3 to 1 for large text; success criterion 1.4.3)." if low else
        "No measured text fails the contrast rule. Text over pictures or colour changes could not be measured: look at it."
        if unknown else "All measured text meets the contrast rule of WCAG 2.2 (success criterion 1.4.3).")
    steps = [s for p in full for s in pc(p).get("tab_steps") or []]
    hidden = sum(1 for s in steps if not s["visible"])
    add("F083", "INFO", {"tab_presses_that_reached_something": len(steps), "without_a_visible_outline": hidden,
                         "first_stops": [f"{s['part']}: {shown(s['text'], 60)}" for s in (pc(full[0]).get("tab_steps") or [])[:6]]},
        "First signal: where the Tab key goes, and whether the place is marked on the screen. Go through one whole page by keyboard to finish this check.")
    # ---- files, scripts and speed (one visit in this test, not real visitors)
    errors = [{"page": mask(mask_url(p["url"]), 150), "script_errors": [cap(e, 150) for e in pc(p)["script_errors"][:3]],
               "failed_files": [f"{mask(mask_url(u), 150)}: {why}" for u, why in pc(p)["failed_files"][:5]]}
              for p in full if pc(p)["script_errors"] or pc(p)["failed_files"]]
    refused = sorted({x for p in full for x in pc(p)["refused_by_this_tool"]})
    add("F173", "INFO" if errors and refused else "WARN" if errors else "PASS", {"pages_with_errors": errors[:8], "refused_by_this_tool": refused[:10]},
        "Errors were seen, but this tool also refused some requests of the page, which can cause errors. Check them in a normal browser."
        if errors and refused else "Scripts or files fail on the listed pages." if errors else "No script error and no failed file on the opened pages.")
    if groups is not None:
        site, barred, other = bare_host(safe_host(full[0]["url"])), set(), 0
        for u in {u for p in full for u in pc(p).get("files") or []}:
            if bare_host(safe_host(u)) != site:
                other += 1
            elif not robots_allows(groups, "Googlebot", path_and_query(u)):
                barred.add(mask(mask_url(u), 150))
        add("F101", "WARN" if barred else "PASS", {"blocked_for_googlebot": sorted(barred)[:10], "files_on_other_hosts_not_checked": other},
            "robots.txt keeps Googlebot from files that the pages use." if barred else
            "robots.txt lets Googlebot load the scripts, styles and pictures of the opened pages that stand on this site.")
    add("F184", "INFO", {"main_part_shown_ms": [pc(p)["main_part_ms"] for p in full][:8], "main_part": pc(full[0])["main_part"],
                         "layout_shift": [pc(p)["layout_shift"] for p in full][:8]},
        "One visit per page from this computer, not real visitors: when the largest part of the first screen appeared, and how much the layout moved.")
    add("F185", "INFO", {"long_tasks": [pc(p)["long_tasks"] for p in full][:8], "longest_task_ms": max(pc(p)["longest_task_ms"] for p in full)},
        "First signal: script work of more than 50 ms while the page loaded. It can delay the answer to a tap or a click.")
    add("F187", "INFO", {"script_kb": [pc(p)["script_kb"] for p in full][:8], "style_kb": [pc(p)["style_kb"] for p in full][:8],
                         "all_files_kb": [pc(p)["kilobytes"] for p in full][:8]},
        "Size of scripts and styles as sent. This does not show how much of them is unused.")
    fonts = {(f["family"], f["display"]) for p in full for f in pc(p)["fonts"]}
    slow = sorted(cap(a, 60) for a, d in fonts if d in ("auto", "block"))
    add("F188", "WARN" if slow else "PASS", {"font_files_loaded": sorted(f"{cap(a, 60)} ({d})" for a, d in fonts)[:12], "can_hide_text": slow[:12]},
        "Text in the listed fonts can stay hidden until the font file arrives (font-display is auto or block)." if slow else
        "No font file is loaded." if not fonts else "Text shows at once while the font files load.")
    raw = sorted({mask(mask_url(u), 150) for p in full for u in pc(p)["uncompressed"] if bare_host(safe_host(u)) == bare_host(safe_host(p["url"]))})
    nocache = sorted({mask(mask_url(u), 150) for p in full for u in pc(p)["no_cache_rule"] if bare_host(safe_host(u)) == bare_host(safe_host(p["url"]))})
    add("F190", "WARN" if raw else "INFO" if nocache else "PASS", {"sent_without_compression": raw[:10], "without_a_cache_rule": nocache[:10]},
        "The listed text files of this site are sent without compression." if raw else
        "Text files are compressed. The listed files name no cache time." if nocache else
        "This site's text files are compressed, and its scripts, styles, pictures and fonts name a cache time.")
    return out
