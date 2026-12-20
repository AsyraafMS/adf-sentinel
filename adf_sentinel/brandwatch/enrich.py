"""Injectable DNS, RDAP, TLS, HTTP and favicon enrichment for brandwatch.

All network calls are encapsulated behind :class:`Transport` so unit tests run
strictly offline with fake functions and zero sockets.

Security guardrails:
- SSRF guard (:func:`is_public_ip` / :func:`all_public_ips` via ``ipaddress.is_global``):
  private, loopback, link-local, multicast, unspecified, reserved, and IPv4-mapped
  private IPv6 addresses are refused before every HTTP, redirect, favicon, and TLS step.
- Strict byte caps (``http_max_bytes``, favicon cap 100 KB), per-op timeouts, and a
  3-hop redirect ceiling where every hop is re-checked for scheme and public IPs.
- On-demand CLI use only (never imported or invoked by streaming log detectors).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Callable, Sequence

from adf_sentinel import __version__
from adf_sentinel.model import TimeParseError, iso, parse_ts, sanitise

MAX_REDIRECTS = 3
FAVICON_MAX_BYTES = 100_000
RDAP_BASE_URL = "https://rdap.org/domain/"

DnsLookupFn = Callable[[str], list[str]]
HttpFetchFn = Callable[[str, int, float], tuple[int, dict[str, str], bytes, str]]
TlsCertFn = Callable[[str, float], dict[str, Any] | None]
NowFn = Callable[[], float]

_LOGIN_HINT_RE = re.compile(
    r"(?i)(?:login|log[-_]?in|signin|sign[-_]?in|auth|verify|credential|passwd|password|sso|oauth|account)"
)
_WHITESPACE_RE = re.compile(r"\s+")
_CHARSET_RE = re.compile(r"(?i)charset=([A-Za-z0-9._-]+)")


class EnrichmentError(Exception):
    """Base error for brandwatch enrichment transport failures."""


class SsrfBlockedError(EnrichmentError):
    """Raised when an HTTP/TLS target resolves to a non-global/private IP."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Stop urllib from auto-following redirects so every hop can be SSRF-checked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


# ------------------------------------------------------------------ SSRF guard

def is_public_ip(ip_str: str) -> bool:
    """Return True iff *ip_str* is a globally routable public IP address."""
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def all_public_ips(ips: Sequence[str]) -> bool:
    """Return True iff *ips* is non-empty and every address is globally routable."""
    return bool(ips) and all(is_public_ip(ip) for ip in ips)


def _host_is_public(host: str, dns_fn: DnsLookupFn, pre_ips: Sequence[str] | None = None) -> tuple[bool, list[str]]:
    if not host:
        return False, []
    try:
        ipaddress.ip_address(host)
        return is_public_ip(host), [host]
    except ValueError:
        pass
    ips = list(pre_ips) if pre_ips is not None else list(dns_fn(host))
    return all_public_ips(ips), ips


# ----------------------------------------------------------- default transports

def default_dns_lookup(name: str) -> list[str]:
    """Resolve A/AAAA records for *name* via ``socket.getaddrinfo``."""
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    ips: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw = str(sockaddr[0]).split("%", 1)[0]
        try:
            ips.add(str(ipaddress.ip_address(raw)))
        except ValueError:
            continue
    return sorted(ips)


def _norm_headers(headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if headers is None:
        return out
    items = headers.items() if hasattr(headers, "items") else ()
    for k, v in items:
        out[str(k).lower()] = str(v)
    return out


def safe_http_fetch(
    url: str,
    max_bytes: int,
    timeout: float,
    *,
    dns_fn: DnsLookupFn = default_dns_lookup,
    opener_fn: Callable[[urllib.request.Request, float], Any] | None = None,
    max_redirects: int = MAX_REDIRECTS,
) -> tuple[int, dict[str, str], bytes, str]:
    """GET *url* with bounded timeout, size cap, and SSRF-checked redirects (<= 3 hops)."""
    cap = max(1, int(max_bytes))
    current = url
    opener = urllib.request.build_opener(_NoRedirect())

    for hop in range(max_redirects + 1):
        parsed = urllib.parse.urlsplit(current)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise EnrichmentError(f"unsupported URL scheme: {scheme!r}")
        host = parsed.hostname or ""
        ok_ip, _ = _host_is_public(host, dns_fn)
        if not ok_ip:
            raise SsrfBlockedError(f"refused non-public or unresolvable host: {host}")

        req = urllib.request.Request(
            current,
            headers={
                "User-Agent": f"adf-sentinel/{__version__}",
                "Accept": "*/*",
            },
            method="GET",
        )
        try:
            resp = opener_fn(req, timeout) if opener_fn is not None else opener.open(req, timeout=timeout)
            with resp:
                status = int(getattr(resp, "status", 200))
                hdrs = _norm_headers(getattr(resp, "headers", None))
                body = resp.read(cap)
                final = str(getattr(resp, "url", current) or current)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            hdrs = _norm_headers(exc.headers)
            if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
                loc = hdrs["location"]
                exc.close()
                if hop >= max_redirects:
                    raise EnrichmentError(f"too many redirects (> {max_redirects})") from None
                current = urllib.parse.urljoin(current, loc)
                continue
            try:
                body = exc.read(cap) if exc.fp is not None else b""
            except OSError:
                body = b""
            finally:
                exc.close()
            return status, hdrs, body, current
        except urllib.error.URLError as exc:
            raise EnrichmentError(f"connection error: {exc.reason}") from None
        except (OSError, ValueError) as exc:
            raise EnrichmentError(str(exc)) from None

        if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
            if hop >= max_redirects:
                raise EnrichmentError(f"too many redirects (> {max_redirects})")
            current = urllib.parse.urljoin(current, hdrs["location"])
            continue
        return status, hdrs, body, final

    raise EnrichmentError(f"too many redirects (> {max_redirects})")


def default_http_fetch(url: str, max_bytes: int, timeout: float) -> tuple[int, dict[str, str], bytes, str]:
    """Default SSRF-guarded HTTP/HTTPS GET transport."""
    return safe_http_fetch(url, max_bytes, timeout)


def default_tls_cert(name: str, timeout: float) -> dict[str, Any] | None:
    """Connect to *name*:443 with certificate verification ON and return ``getpeercert()``."""
    ok_ip, _ = _host_is_public(name, default_dns_lookup)
    if not ok_ip:
        return None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((name, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=name) as ssock:
                cert = ssock.getpeercert()
                return cert if isinstance(cert, dict) else None
    except (ssl.SSLError, OSError, ValueError):
        return None


@dataclass
class Transport:
    """Injectable network/clock primitives for :mod:`adf_sentinel.brandwatch.enrich`."""

    dns_lookup: DnsLookupFn = default_dns_lookup
    http_fetch: HttpFetchFn = default_http_fetch
    tls_cert: TlsCertFn = default_tls_cert
    now: NowFn = time.time


# ----------------------------------------------------------- parsing helpers

def _rdn_value(rdns: Any, key: str) -> str:
    if not isinstance(rdns, (list, tuple)):
        return ""
    for rdn in rdns:
        if not isinstance(rdn, (list, tuple)):
            continue
        for pair in rdn:
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] == key:
                return sanitise(str(pair[1]), 256).strip()
    return ""


def parse_peercert(cert: dict[str, Any] | None) -> dict[str, Any] | None:
    """Decode an ``ssl`` ``getpeercert()`` dict into normalised summary fields."""
    if not isinstance(cert, dict) or not cert:
        return None
    subject = _rdn_value(cert.get("subject"), "commonName") or _rdn_value(cert.get("subject"), "organizationName")
    issuer = _rdn_value(cert.get("issuer"), "organizationName") or _rdn_value(cert.get("issuer"), "commonName")

    san: list[str] = []
    seen_san: set[str] = set()
    raw_san = cert.get("subjectAltName")
    if isinstance(raw_san, (list, tuple)):
        for entry in raw_san:
            if isinstance(entry, (list, tuple)) and len(entry) == 2 and str(entry[0]).upper() == "DNS":
                val = sanitise(str(entry[1]), 256).strip()
                if val and val not in seen_san:
                    seen_san.add(val)
                    san.append(val)

    not_before_utc: str | None = None
    raw_nb = cert.get("notBefore")
    if isinstance(raw_nb, str) and raw_nb.strip():
        try:
            not_before_utc = iso(float(ssl.cert_time_to_seconds(raw_nb.strip())))
        except ValueError:
            try:
                not_before_utc = iso(parse_ts(raw_nb.strip()))
            except TimeParseError:
                not_before_utc = None

    return {
        "subject": subject,
        "san": san,
        "issuer": issuer,
        "not_before_utc": not_before_utc,
    }


def _extract_rdap_registrar(doc: dict[str, Any]) -> str | None:
    entities = doc.get("entities")
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = ent.get("roles")
            if not isinstance(roles, list) or "registrar" not in [str(r).lower() for r in roles]:
                continue
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
                        val = sanitise(str(prop[3]), 200).strip()
                        if val:
                            return val
            handle = ent.get("handle")
            if isinstance(handle, str) and handle.strip():
                return sanitise(handle.strip(), 200)
    top = doc.get("registrar")
    if isinstance(top, str) and top.strip():
        return sanitise(top.strip(), 200)
    return None


def parse_rdap(doc: Any, *, now_ts: float) -> dict[str, Any]:
    """Extract registration timestamp, registrar, and age in days from an RDAP JSON dict."""
    empty = {"registered_utc": None, "registrar": None, "age_days": None}
    if not isinstance(doc, dict):
        return empty
    reg_ts: float | None = None
    events = doc.get("events")
    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if str(ev.get("eventAction", "")).strip().lower() == "registration":
                raw_date = ev.get("eventDate")
                if raw_date is not None:
                    try:
                        reg_ts = parse_ts(raw_date)
                        break
                    except TimeParseError:
                        continue
    registered_utc = iso(reg_ts) if reg_ts is not None else None
    age_days = round(max(0.0, (now_ts - reg_ts) / 86400.0), 2) if reg_ts is not None else None
    registrar = _extract_rdap_registrar(doc)
    return {"registered_utc": registered_utc, "registrar": registrar, "age_days": age_days}


class _PageHTMLParser(HTMLParser):
    """Minimal stdlib HTML parser for brandwatch page signals."""

    def __init__(self, page_host: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self._page_host = page_host.lower()
        self._in_title = False
        self._title_parts: list[str] = []
        self._form_depth = 0
        self._form_login_hint = False
        self._form_has_input = False
        self._form_is_post = False
        self.title = ""
        self.password_inputs = 0
        self.form_posts = False
        self.has_password_form = False
        self.login_form = False
        self.external_script_hosts: set[str] = set()
        self.icon_hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs if k}
        if t == "title":
            self._in_title = True
        elif t == "form":
            self._form_depth += 1
            method = amap.get("method", "").strip().lower()
            is_post = method == "post"
            if is_post:
                self.form_posts = True
            self._form_is_post = is_post
            self._form_has_input = False
            hint_blob = " ".join(amap.get(k, "") for k in ("action", "id", "name", "class"))
            self._form_login_hint = bool(_LOGIN_HINT_RE.search(hint_blob))
        elif t == "input":
            itype = amap.get("type", "").strip().lower()
            if self._form_depth > 0:
                self._form_has_input = True
                if self._form_login_hint:
                    self.login_form = True
            if itype == "password":
                self.password_inputs += 1
                if self._form_depth > 0:
                    self.has_password_form = True
                    self.login_form = True
            elif self._form_depth > 0:
                in_blob = " ".join(amap.get(k, "") for k in ("name", "id", "placeholder", "autocomplete"))
                if "password" in in_blob.lower() or "passcode" in in_blob.lower():
                    self.login_form = True
        elif t == "script":
            src = amap.get("src", "").strip()
            if src:
                host = (urllib.parse.urlsplit(src).hostname or "").lower()
                if host and host != self._page_host:
                    self.external_script_hosts.add(sanitise(host, 200))
        elif t == "link":
            rel = amap.get("rel", "").lower()
            href = amap.get("href", "").strip()
            rel_tokens = set(rel.split())
            if href and ("icon" in rel_tokens or "apple-touch-icon" in rel_tokens):
                if href not in self.icon_hrefs:
                    self.icon_hrefs.append(href)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
            if not self.title and self._title_parts:
                joined = _WHITESPACE_RE.sub(" ", "".join(self._title_parts)).strip()
                self.title = sanitise(joined, 300)
        elif t == "form" and self._form_depth > 0:
            if self._form_login_hint and (self._form_is_post or self._form_has_input):
                self.login_form = True
            self._form_depth -= 1
            if self._form_depth == 0:
                self._form_login_hint = False
                self._form_has_input = False
                self._form_is_post = False

    def handle_data(self, data: str) -> None:
        if self._in_title and not self.title and len(self._title_parts) < 64:
            self._title_parts.append(data)


def parse_html(html_text: str, *, page_host: str = "") -> dict[str, Any]:
    """Parse HTML text for title, password/login forms, external script hosts, and icon hrefs."""
    parser = _PageHTMLParser(page_host=page_host)
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:  # noqa: BLE001 - hostile HTML must never crash enrichment
        pass
    title = parser.title
    if not title and parser._title_parts:
        title = sanitise(_WHITESPACE_RE.sub(" ", "".join(parser._title_parts)).strip(), 300)
    password_form = bool(parser.password_inputs > 0 or parser.has_password_form or parser.login_form)
    return {
        "title": title,
        "password_inputs": parser.password_inputs,
        "form_posts": parser.form_posts,
        "has_password_form": parser.has_password_form,
        "login_form": parser.login_form,
        "password_form": password_form,
        "external_script_hosts": sorted(parser.external_script_hosts),
        "icon_hrefs": list(parser.icon_hrefs[:8]),
    }


def _decode_body(body: bytes, headers: dict[str, str]) -> str:
    ctype = headers.get("content-type", "")
    m = _CHARSET_RE.search(ctype)
    if m:
        try:
            return body.decode(m.group(1), errors="replace")
        except LookupError:
            pass
    return body.decode("utf-8", errors="replace")


# ----------------------------------------------------------- high-level ops

def _empty_http_result(*, blocked_private_ip: bool = False, error: str | None = None) -> dict[str, Any]:
    return {
        "blocked_private_ip": blocked_private_ip,
        "url": None,
        "status": None,
        "title": "",
        "password_inputs": 0,
        "form_posts": False,
        "password_form": False,
        "external_script_hosts": [],
        "favicon_sha256": None,
        "error": error,
    }


def dns_lookup(name: str, *, transport: Transport | None = None) -> list[str]:
    """Look up A/AAAA records for *name* using *transport*."""
    return list((transport or Transport()).dns_lookup(name))


def fetch(
    url: str, max_bytes: int, timeout: float, *, transport: Transport | None = None
) -> tuple[int, dict[str, str], bytes, str]:
    """Fetch *url* through *transport* with size and timeout caps."""
    return (transport or Transport()).http_fetch(url, max_bytes, timeout)


def rdap(
    domain: str, *, transport: Transport | None = None, timeout_s: float = 5.0, max_bytes: int = 200_000
) -> dict[str, Any]:
    """Query ``rdap.org`` for *domain* registration metadata; tolerant of 404/errors."""
    empty = {"registered_utc": None, "registrar": None, "age_days": None}
    t = transport or Transport()
    url = RDAP_BASE_URL + urllib.parse.quote(domain.strip().lower(), safe="")
    try:
        status, _hdrs, body, _final = t.http_fetch(url, max_bytes, timeout_s)
    except Exception:  # noqa: BLE001 - RDAP failures are tolerated
        return empty
    if int(status) != 200 or not body:
        return empty
    try:
        doc = json.loads(body[:max_bytes].decode("utf-8", errors="replace"))
    except ValueError:
        return empty
    return parse_rdap(doc, now_ts=t.now())


def tls(
    name: str, *, transport: Transport | None = None, timeout_s: float = 5.0, ips: Sequence[str] | None = None
) -> dict[str, Any] | None:
    """Fetch and decode the verified TLS certificate for *name* (SSRF-guarded)."""
    t = transport or Transport()
    ok_ip, _ = _host_is_public(name, t.dns_lookup, pre_ips=ips)
    return parse_peercert(t.tls_cert(name, timeout_s)) if ok_ip else None


def _fetch_favicon_sha256(
    final_url: str, icon_hrefs: Sequence[str], *, transport: Transport, timeout_s: float,
    max_bytes: int, page_host: str, page_ips: Sequence[str] | None,
) -> str | None:
    cap = min(FAVICON_MAX_BYTES, max(1, int(max_bytes)))
    candidates: list[str] = []
    for href in (*icon_hrefs, "/favicon.ico"):
        resolved = urllib.parse.urljoin(final_url, href)
        if resolved not in candidates:
            candidates.append(resolved)
    for icon_url in candidates:
        parsed = urllib.parse.urlsplit(icon_url)
        if parsed.scheme.lower() not in ("http", "https"):
            continue
        icon_host = (parsed.hostname or "").lower()
        ok_ip, _ = _host_is_public(icon_host, transport.dns_lookup,
                                   pre_ips=page_ips if icon_host == page_host else None)
        if not ok_ip:
            continue
        try:
            status, _hdrs, body, _final = transport.http_fetch(icon_url, cap, timeout_s)
        except Exception:  # noqa: BLE001 - favicon fetch is best-effort
            continue
        if int(status) == 200 and body:
            return hashlib.sha256(body[:cap]).hexdigest()
    return None


def http(
    name: str, *, transport: Transport | None = None, timeout_s: float = 5.0,
    max_bytes: int = 200_000, ips: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Fetch ``https://<name>/`` (falling back to ``http://``), parse HTML, and hash favicon."""
    t = transport or Transport()
    ok_ip, resolved_ips = _host_is_public(name, t.dns_lookup, pre_ips=ips)
    if not ok_ip:
        return _empty_http_result(blocked_private_ip=True)

    resp_tuple: tuple[int, dict[str, str], bytes, str] | None = None
    last_err: str | None = None
    for scheme in ("https", "http"):
        try:
            resp_tuple = t.http_fetch(f"{scheme}://{name}/", max_bytes, timeout_s)
            last_err = None
            break
        except Exception as exc:  # noqa: BLE001 - fallback to http, then record error
            last_err = sanitise(str(exc) or type(exc).__name__, 200)
    if resp_tuple is None:
        return _empty_http_result(error=last_err)

    status, headers, body, final_url = resp_tuple
    norm_hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    final_host = (urllib.parse.urlsplit(final_url).hostname or name).lower()
    parsed = parse_html(_decode_body(body[:max_bytes], norm_hdrs), page_host=final_host)
    favicon_sha256 = _fetch_favicon_sha256(
        final_url, parsed["icon_hrefs"], transport=t, timeout_s=timeout_s,
        max_bytes=max_bytes, page_host=final_host,
        page_ips=resolved_ips if final_host == name.lower() else None,
    )
    return {
        "blocked_private_ip": False,
        "url": final_url,
        "status": int(status),
        "title": parsed["title"],
        "password_inputs": parsed["password_inputs"],
        "form_posts": parsed["form_posts"],
        "password_form": parsed["password_form"],
        "external_script_hosts": parsed["external_script_hosts"],
        "favicon_sha256": favicon_sha256,
        "error": None,
    }


def baseline(
    brand_domain: str, *, transport: Transport | None = None, timeout_s: float = 5.0, max_bytes: int = 200_000
) -> dict[str, Any]:
    """Fetch HTTP title and favicon SHA-256 baseline for a protected *brand_domain*."""
    t = transport or Transport()
    fetched_utc = iso(t.now())
    try:
        info = http(brand_domain, transport=t, timeout_s=timeout_s, max_bytes=max_bytes)
    except Exception:  # noqa: BLE001 - baseline lookup must never abort a scan
        return {"favicon_sha256": None, "title": "", "fetched_utc": fetched_utc}
    return {
        "favicon_sha256": info.get("favicon_sha256"),
        "title": info.get("title") or "",
        "fetched_utc": fetched_utc,
    }


@dataclass
class EnrichmentResult:
    """Combined enrichment output for a single candidate domain."""

    domain: str
    resolves: bool
    resolved_ips: list[str] = field(default_factory=list)
    ssrf_blocked: bool = False
    rdap: dict[str, Any] = field(
        default_factory=lambda: {"registered_utc": None, "registrar": None, "age_days": None}
    )
    tls: dict[str, Any] | None = None
    http: dict[str, Any] | None = None
    errors: list[str] = field(default_factory=list)


def enrich_candidate(
    domain: str, *, transport: Transport | None = None, timeout_s: float = 5.0, max_bytes: int = 200_000
) -> EnrichmentResult:
    """Enrich one candidate domain safely; catches and records all transport exceptions."""
    t = transport or Transport()
    errors: list[str] = []
    try:
        ips = list(t.dns_lookup(domain))
    except Exception as exc:  # noqa: BLE001 - never fatal
        errors.append(f"dns: {sanitise(str(exc) or type(exc).__name__, 200)}")
        return EnrichmentResult(domain=domain, resolves=False, errors=errors)
    if not ips:
        return EnrichmentResult(domain=domain, resolves=False)

    rdap_info = {"registered_utc": None, "registrar": None, "age_days": None}
    try:
        rdap_info = rdap(domain, transport=t, timeout_s=timeout_s, max_bytes=max_bytes)
    except Exception as exc:  # noqa: BLE001 - never fatal
        errors.append(f"rdap: {sanitise(str(exc) or type(exc).__name__, 200)}")

    if not all_public_ips(ips):
        return EnrichmentResult(
            domain=domain, resolves=True, resolved_ips=ips, ssrf_blocked=True,
            rdap=rdap_info, errors=errors,
        )

    tls_info: dict[str, Any] | None = None
    try:
        tls_info = tls(domain, transport=t, timeout_s=timeout_s, ips=ips)
    except Exception as exc:  # noqa: BLE001 - never fatal
        errors.append(f"tls: {sanitise(str(exc) or type(exc).__name__, 200)}")

    http_info: dict[str, Any] | None = None
    try:
        http_info = http(domain, transport=t, timeout_s=timeout_s, max_bytes=max_bytes, ips=ips)
        if http_info.get("error"):
            errors.append(f"http: {http_info['error']}")
    except Exception as exc:  # noqa: BLE001 - never fatal
        errors.append(f"http: {sanitise(str(exc) or type(exc).__name__, 200)}")

    return EnrichmentResult(
        domain=domain, resolves=True, resolved_ips=ips, ssrf_blocked=False,
        rdap=rdap_info, tls=tls_info, http=http_info, errors=errors,
    )
