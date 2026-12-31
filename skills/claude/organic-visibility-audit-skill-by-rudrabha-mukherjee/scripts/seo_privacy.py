#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Privacy masking for the SEO evidence scanner (part of seo_scan.py; run that script, not this module).

Masks e-mail addresses, phone numbers, Indian ID-like numbers, UPI IDs and secret-looking URL values,
including common encoded forms, and removes invisible and control characters. It also holds the pattern for dates
written in English text.
Python 3.8+ standard library only.
"""
import html as html_lib, re, unicodedata, urllib.parse

# ---------------------------------------------------------------- privacy masking
# Each pattern starts only at the start of a run (look-behind), so long runs of letters or digits cost
# linear time. Order matters: e-mail forms first, then Indian IDs, then phone numbers, then long numbers.
_EMAIL_RX = re.compile(r"(?<![\w.%+-])[\w.%+-]+@[\w-]+(?:\.[\w-]+)*\.[^\W\d_]{2,}")
# JSON Web Token: three base64url parts joined by dots; the first two are JSON objects, so they start with 'eyJ'.
_JWT_TEXT_RX = re.compile(r"(?<![\w-])eyJ[\w-]{2,}\.eyJ[\w-]{2,}\.[\w-]*")
_MASKS = [
    (_JWT_TEXT_RX, "[secret-masked]"),
    (_EMAIL_RX, "[email-masked]"),
    # Written-out e-mail: 'name [at] example [dot] com', 'name(at)example.com', 'name at example dot com'.
    (re.compile(r"(?<![\w.+-])[\w.+-]+\s*(?:[\[({]\s*at\s*[\])}])\s*[\w-]+(?:\s*(?:[\[({]\s*dot\s*[\])}]|\.)\s*[\w-]+)+", re.I),
     "[email-masked]"),
    (re.compile(r"(?<![\w.+-])[\w.+-]+\s+at\s+[\w-]+(?:\s+dot\s+[\w-]+)+", re.I), "[email-masked]"),
    # UPI payment address: handle@bank, with no dot after the '@'.
    (re.compile(r"(?<![\w.-])[\w.-]{2,}@[A-Za-z]{2,}(?![\w.@-])"), "[upi-masked]"),
    # Well-known key forms of web services, and the value after "Bearer".
    (re.compile(r"(?<![\w-])(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_\w{16,}|AIza[\w-]{30,}"
                r"|(?:sk|rk|pk)[_-](?:live|test|proj|ant)[_-][\w-]{12,}|xox[abeprs]-[\w-]{10,})"), "[secret-masked]"),
    (re.compile(r"(?<!\w)(Bearer\s+)(?=[A-Za-z._~+/=-]*\d)[\w.~+/=-]{12,}", re.I), r"\1[secret-masked]"),
    # GSTIN (contains a PAN), then PAN: in any letter case when written in one piece, in capitals also with spaces or
    # hyphens. Small letters with spaces are ordinary words ("March 2026 a report").
    (re.compile(r"(?<![A-Za-z0-9])\d{2}[A-Za-z]{5}\d{4}[A-Za-z][1-9A-Za-z][Zz][0-9A-Za-z](?![A-Za-z0-9])"), "[id-masked]"),
    (re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z]{5}\d{4}[A-Za-z]|[A-Z]{5}[\s-]?\d{4}[\s-]?[A-Z])(?![A-Za-z0-9])"), "[id-masked]"),
    (re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"), "[phone-masked]"),
    # Aadhaar-like number (12 digits, written 4-4-4). It must run before the generic number pattern below,
    # which would otherwise take every such number first.
    (re.compile(r"(?<![\d+])\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"), "[id-masked]"),
    (re.compile(r"(?<!\d)\+?\d[\d\s().-]{8,}\d(?!\d)"), "[number-masked]"),
]


# Dates, times and IP addresses are evidence, not personal data: protect them from the generic number mask.
_PROTECT = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?\b"
                      r"|\b(?:0?[1-9]|[12]\d|3[01])([-/.])(?:0?[1-9]|1[0-2])\1(?:19|20)\d{2}\b"
                      r"|\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b(?![.\d])")
# Words that make a URL parameter name secret-looking. A name is split into words on '-', '_', '.' and
# camelCase, so 'refresh_token', 'X-Amz-Security-Token', 'api-key' and 'apiKey' all match.
_SECRET_WORDS = {"token", "tokens", "secret", "sig", "signature", "password", "passwd", "pwd", "pass", "passcode",
                 "session", "sessionid", "sessid", "jsessionid", "phpsessid", "sid", "auth", "authorization",
                 "apikey", "key", "credential", "credentials", "jwt", "bearer", "otp", "code", "nonce", "hash",
                 "pw", "sk", "pat", "pin", "csrf", "xsrf", "cookie", "cookies", "appkey", "private", "oauth"}
_SECRET_JOINED = re.compile(r"token|secret|passw|apikey|appkey|csrf|xsrf|sessionid|sessid|credential|signature", re.I)


def secret_key(name):
    """True if a URL parameter name looks like it carries a secret (token, key, password, session...)."""
    k = urllib.parse.unquote(name or "").strip()
    if not k:
        return False
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", k).lower()
    parts = [w for w in re.split(r"[\s_.\-\[\]]+", words) if w]
    return any(w in _SECRET_WORDS for w in parts) or bool(_SECRET_JOINED.search(k))


_FORMAT_CHARS = re.compile("[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]")
_ANSI_ESC = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")


_KEEP_CHARS = frozenset("\n\t‌‍")


_NFKC_PIECE = 1024
_SPACE = re.compile(r"\s")


def _safe_cut(s, j):
    """True if normalising s[:j] and s[j:] apart gives the same text as normalising them together (checked on a
    window of 4 characters on each side; Hangul jamo and some Indic vowel signs join without a combining class)."""
    if unicodedata.combining(s[j]):
        return False
    a, b = s[max(0, j - 4):j], s[j:j + 4]
    return unicodedata.normalize("NFKC", a + b) == unicodedata.normalize("NFKC", a) + unicodedata.normalize("NFKC", b)


def nfkc(s):
    """unicodedata.normalize('NFKC', s) in pieces of about 1 KB, cut at a space where one is near, and never before
    a character that joins with the one before it. CPython's NFKC slows down sharply on long runs of characters that expand (such as U+FDFA),
    so in one piece a hostile 5 MB page could stall the scan for many minutes."""
    s = s or ""
    if len(s) <= 4 * _NFKC_PIECE:
        return unicodedata.normalize("NFKC", s)
    out, i, n = [], 0, len(s)
    while i < n:
        j = min(n, i + _NFKC_PIECE)
        if j < n:
            m = _SPACE.search(s, j, min(n, j + 64))
            j = m.start() if m else j
            k = j
            while k < n and k - j < 64 and not _safe_cut(s, k):
                k += 1
            j = k if k < n and k - j < 64 else j
        out.append(unicodedata.normalize("NFKC", s[i:j]))
        i = j
    return "".join(out)


def _strip_unsafe_chars(s):
    """Remove ANSI escape sequences and control/BiDi format characters.

    Kept: newlines, tabs, and the two joiners U+200C (ZWNJ) and U+200D (ZWJ). The joiners are
    part of correct spelling in Indic and Persian scripts and of emoji sequences; they cannot
    reorder or hide text. The hidden-instruction check (`instruction_like`) strips them itself."""
    s = _ANSI_ESC.sub("", s)
    return "".join(ch for ch in s if ch in _KEEP_CHARS or unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))


def _apply_masks(s):
    kept = {}
    def keep(m):
        kept[f"\x00{len(kept)}\x00"] = m.group(0)
        return f"\x00{len(kept) - 1}\x00"
    s = _PROTECT.sub(keep, s)
    for rx, rep in _MASKS:
        s = rx.sub(rep, s)
    for k, v in kept.items():
        s = s.replace(k, v)
    return s


def _reveal(s):
    """A second, decoded view of the text: zero-width and other invisible format characters removed,
    HTML character references decoded, and percent-encoding decoded up to three times."""
    t = _FORMAT_CHARS.sub("", s)
    if "&" in t:
        t = html_lib.unescape(t)
    for _ in range(3):
        if "%" not in t:
            break
        u = urllib.parse.unquote(t)
        if u == t:
            break
        t = u
    return nfkc(t)


_WORDS_AND_SPACES = re.compile(r"(\s+)")


def _mask_with_decoded_parts(s, masked_decoded):
    """Masked text in which only the space-separated parts that hide personal data in an encoded form are
    shown decoded. Other encoded parts (such as '&lt;', '&amp;' or '%20') are kept exactly as they were. A part that
    holds both escaped markup and an encoded hidden item is shown decoded as a whole, so the result can contain real
    markup: always escape it for the output format (the report renderers do). Encoded references never contain white space,
    so each part can be decoded on its own. If a hidden item is found only when the whole text is decoded
    (one split over several parts), the fully decoded and masked text is used, as before."""
    pieces = _WORDS_AND_SPACES.split(s)
    for i in range(0, len(pieces), 2):
        p = pieces[i]
        if p and ("&" in p or "%" in p or _FORMAT_CHARS.search(p)):
            d = _reveal(p)
            if d != p and _apply_masks(d) != d:
                pieces[i] = d
    out = _apply_masks("".join(pieces))
    if out.count("-masked]") < masked_decoded.count("-masked]"):
        return masked_decoded
    return out


def mask(value, limit=160):
    """Mask personal-data patterns. Also checks a decoded view (Unicode-normalised, zero-width characters
    removed, HTML references and percent-encoding decoded), so hidden or encoded e-mail addresses are caught.
    Dates, times and IP addresses are kept."""
    if value is None:
        return None
    value = str(value)
    if limit and len(value) > 4096 + 8 * limit:
        # Only the first `limit` characters are kept, so mask a prefix first (normalising a huge hostile value is slow).
        # The prefix is used only when its result is clearly longer than the limit: no mask near the kept part
        # can then reach the cut (a masked item is far shorter than 512 characters). Otherwise the prefix grows.
        size = 4096 + 8 * limit
        while size < len(value):
            out = mask(value[:size], limit=0)
            if len(out) > limit + 512:
                return out[:limit] + "..."
            size *= 4
    s = nfkc(value)
    out = _apply_masks(s)
    decoded = _reveal(s)
    if decoded != s:
        masked_decoded = _apply_masks(decoded)
        if masked_decoded != decoded:
            out = _mask_with_decoded_parts(s, masked_decoded)
    out = _strip_unsafe_chars(out)
    return out[:limit] + ("..." if len(out) > limit else "") if limit else out


_URL_PARTS = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)([^/?#]*@)?([^?#]*)(\?[^#]*)?(#.*)?$", re.S)
# Path words after which the next path segment is usually a one-time secret (reset links, invitations...).
_SECRET_PATH_WORDS = {"reset", "reset-password", "password-reset", "token", "tokens", "verify", "verification",
                      "confirm", "confirmation", "activate", "activation", "invite", "invitation", "magic",
                      "magic-link", "unsubscribe", "share", "secret"}
_RANDOM_SEGMENT = re.compile(r"^[A-Za-z0-9_~+=-]{24,}$")


def _secret_path_segment(seg, previous):
    if previous.lower() in _SECRET_PATH_WORDS and len(seg) >= 8:
        return True
    # Long random-looking segment (base64url or hex): has letters and digits and is not a word slug.
    return bool(_RANDOM_SEGMENT.match(seg)) and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg) \
        and seg.count("-") < 3


def _clean_params(params):
    """Path or host parameters after a ';' (such as 'jsessionid=...'), separated by ';'."""
    kept = []
    for prm in params.split(";"):
        k, eq, v = prm.partition("=")
        if eq and (secret_key(k) or k.lower().endswith("sessionid")):
            kept.append(f"{k}=[secret-masked]")
        elif eq:
            kept.append(k + "=" + _clean_value(v))
        else:
            kept.append(prm)
    return ";".join(kept)


# Three base64url parts joined by dots. A JSON Web Token's first part starts with 'eyJ' (or 'ew' when the JSON
# starts with white space); without that start, every part must be long, so host names and version numbers pass.
_JWT_VALUE = re.compile(r"(?:eyJ|ew)[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*"
                        r"|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")


def _clean_value(v, depth=0):
    """A query, fragment or path-parameter value. JWT-looking values are masked. A value that holds an address
    or a query string, plain or percent-encoded (such as ?next=https%3A%2F%2Fx%2F%3Faccess_token%3D...), is
    cleaned the same way; the cleaned value is percent-encoded again when it was encoded."""
    d = v
    for _ in range(3):
        if "%" not in d:
            break
        u = urllib.parse.unquote(d)
        if u == d:
            break
        d = u
    if _JWT_VALUE.fullmatch(d.strip()):
        return "[secret-masked]"
    if depth >= 3:
        return v
    if "://" in d:
        c = _mask_url(d, depth + 1)
    elif "=" in d:
        c = _clean_query(d, depth + 1)
    else:
        return v
    if c == d:
        return v
    return urllib.parse.quote(c, safe="/:[]") if d != v else c


def _clean_query(qs, depth=0):
    if not qs or "=" not in qs:
        return qs
    # Separators: '&', '&amp;' or '&#38;' written in HTML, and ';' (an older form, also used for session ids).
    pieces = re.split(r"(&amp;|&#0*38;|&|;)", qs)
    for i in range(0, len(pieces), 2):
        k, sep, v = pieces[i].partition("=")
        if sep and (secret_key(k) or k.lower().endswith("sessionid")):
            pieces[i] = f"{k}=[secret-masked]"
        elif sep:
            pieces[i] = k + "=" + _clean_value(v, depth)
    return "".join(pieces)


def _clean_path(path):
    segs = path.split("/")
    out, prev = [], ""
    for seg in segs:
        name, semi, params = seg.partition(";")
        if semi:   # path parameters such as ';jsessionid=...'
            seg = name + ";" + _clean_params(params)
        if name and _secret_path_segment(urllib.parse.unquote(name), prev):
            seg = "[path-token-masked]" + seg[len(name):]
        out.append(seg)
        prev = urllib.parse.unquote(name) if name else prev
    return _EMAIL_RX.sub("[email-masked]", "/".join(out))


def mask_url(u):
    """Remove user name and password (any scheme, such as postgres://, redis:// or ftp://); mask secret-looking
    query, fragment and path-parameter values (also ';'-separated ones and JWT-looking values), addresses and
    query strings inside parameter values (also percent-encoded redirect targets), one-time tokens in the path,
    and e-mail addresses in the path. '&amp;' separators are understood."""
    return _mask_url(u, 0)


def _mask_url(u, depth):
    if not isinstance(u, str) or "://" not in u:
        return u
    m = _URL_PARTS.match(u)
    if not m:
        return u
    scheme, cred, hostpath, query, frag = m.groups()
    host, slash, path = hostpath.partition("/")
    host, semi, hparams = host.partition(";")
    host += (";" + _clean_params(hparams)) if semi else ""
    out = scheme + ("[credentials-removed]@" if cred else "") + host + (slash + _clean_path(path) if slash else "")
    if query is not None:
        out += "?" + _clean_query(query[1:], depth)
    if frag is not None:
        out += "#" + _clean_query(frag[1:], depth)
    return out


# Addresses in free text, with any scheme (https, postgres, redis, ftp, ...).
_URL_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s\"'<>]+")


def scrub(obj, withhold=None):
    """Final pass over the whole output tree: every string (and dict key) is URL-cleaned and masked. With `withhold`
    (a test for one string), a string that the test flags, also in its percent-encoded form, is not copied at all."""
    if isinstance(obj, dict):
        return {scrub(k, withhold): scrub(v, withhold) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v, withhold) for v in obj]
    if isinstance(obj, str):
        if withhold and (withhold(obj) or "%" in obj and withhold(urllib.parse.unquote_plus(obj))):
            return "[text withheld: instruction-like text]"
        return mask(_URL_IN_TEXT.sub(lambda m: mask_url(m.group(0)), obj), limit=0)
    return obj


# ---------------------------------------------------------------- dates written in text (read by seo_page)
_MONTHS = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november",
           "december")
_MONTH = "(" + "|".join(m.capitalize() for m in _MONTHS) + ")"
TEXT_DATE = re.compile(r"(?:\b([0-9]{1,2})(?:st|nd|rd|th)? )?\b" + _MONTH + r"(?: ([0-9]{1,2})(?:st|nd|rd|th)?,)? ((?:19|20)[0-9]{2})\b")
