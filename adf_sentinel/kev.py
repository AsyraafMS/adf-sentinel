"""CISA KEV feed synchronisation and local offline cache loader.

``adf_sentinel kev sync`` is the **only** outbound network I/O outside
:mod:`adf_sentinel.notify.channels`. At runtime, detectors never touch the network:
they read the local cache JSON once at startup via :func:`load_kev_cache` and
degrade cleanly if the cache is missing or malformed.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from adf_sentinel import __version__
from adf_sentinel.model import iso, sanitise

DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_TIMEOUT_S = 20.0
KEV_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB download cap
KEV_CACHE_MAX_BYTES = 10 * 1024 * 1024  # local file safety cap

_LOG = logging.getLogger("adf_sentinel.kev")
_LOG.addHandler(logging.NullHandler())

KevFetcher = Callable[[str], bytes]


class KevError(Exception):
    """Raised when fetching, parsing, or writing the KEV cache fails."""


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Allow redirects only to ``https://`` targets (never downgrade or ``file://``)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if not str(newurl).lower().startswith("https://"):
            raise urllib.error.HTTPError(
                req.full_url, code, f"refused redirect to non-https URL ({msg})", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_kev_fetch(url: str, *, timeout_s: float = KEV_TIMEOUT_S,
                      max_bytes: int = KEV_MAX_BYTES) -> bytes:
    """GET an ``https://`` KEV feed with bounded timeout and response size."""
    if not isinstance(url, str) or not url.lower().startswith("https://"):
        raise KevError(f"refused non-https URL: {str(url)[:64]}")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"adf-sentinel/{__version__}",
            "Accept": "application/json",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(_HttpsOnlyRedirect())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", 200))
            if not 200 <= status < 300:
                raise KevError(f"unexpected HTTP status {status}")
            data = resp.read(max_bytes + 1)
    except KevError:
        raise
    except urllib.error.HTTPError as exc:
        code, reason = exc.code, exc.reason
        exc.close()
        raise KevError(f"HTTP {code}: {reason}") from None
    except urllib.error.URLError as exc:
        raise KevError(f"connection error: {exc.reason}") from None
    except (OSError, ValueError) as exc:
        raise KevError(str(exc)) from None
    if len(data) > max_bytes:
        raise KevError(f"KEV response exceeds max size ({max_bytes} bytes)")
    return data


def parse_kev_feed(raw: bytes, *, fetched_utc: str | None = None) -> dict[str, Any]:
    """Parse CISA's KEV JSON bytes into the compact local cache document."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise KevError(f"invalid KEV JSON: {exc}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise KevError("KEV JSON missing 'vulnerabilities' array")

    cves: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in doc["vulnerabilities"]:
        if not isinstance(item, dict):
            continue
        cid = sanitise(item.get("cveID") or item.get("id") or "", 64).strip()
        if not cid:
            continue
        key = cid.upper()
        if key in seen:
            continue
        seen.add(key)
        cves.append({
            "id": cid,
            "vendor": sanitise(item.get("vendorProject") or item.get("vendor") or "", 128).strip(),
            "product": sanitise(item.get("product") or "", 128).strip(),
            "date_added": sanitise(item.get("dateAdded") or item.get("date_added") or "", 32).strip(),
            "ransomware": sanitise(
                item.get("knownRansomwareCampaignUse") or item.get("ransomware") or "", 64
            ).strip(),
        })
    ts_str = sanitise(fetched_utc, 64) if fetched_utc else iso(time.time())
    return {"fetched_utc": ts_str, "count": len(cves), "cves": cves}


def _atomic_write(path: str, data: dict[str, Any]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, path)
    except OSError as exc:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise KevError(f"cannot write KEV cache {path}: {exc}") from None


def sync_kev(out_path: str, *, url: str = DEFAULT_KEV_URL,
             fetcher: KevFetcher | None = None,
             max_bytes: int = KEV_MAX_BYTES,
             fetched_utc: str | None = None) -> dict[str, Any]:
    """Fetch the KEV feed via *fetcher* (default :func:`default_kev_fetch`) and save *out_path*."""
    if not out_path:
        raise KevError("output path is required")
    if not url:
        raise KevError("KEV URL is required")
    fetch_fn = fetcher if fetcher is not None else (lambda u: default_kev_fetch(u, max_bytes=max_bytes))
    try:
        raw = fetch_fn(url)
    except KevError:
        raise
    except Exception as exc:  # noqa: BLE001 - wrap arbitrary injected fetcher errors cleanly
        raise KevError(f"fetch failed: {exc}") from None
    if not isinstance(raw, (bytes, bytearray)):
        raise KevError("KEV fetcher must return bytes")
    if len(raw) > max_bytes:
        raise KevError(f"KEV response exceeds max size ({max_bytes} bytes)")
    cache = parse_kev_feed(bytes(raw), fetched_utc=fetched_utc)
    _atomic_write(out_path, cache)
    return cache


def resolve_kev_path(cve_kev_path: str, state_dir: str) -> str:
    """Return the effective KEV cache path (configured override or ``state_dir/kev.json``)."""
    return cve_kev_path if cve_kev_path else os.path.join(state_dir, "kev.json")


@dataclass(frozen=True)
class KevCache:
    """In-memory view of the local KEV cache file."""

    loaded: bool
    path: str
    fetched_utc: str = ""
    cves: dict[str, dict[str, str]] = field(default_factory=dict)

    @property
    def count(self) -> int:
        return len(self.cves)

    @property
    def ids(self) -> frozenset[str]:
        """Upper-cased CVE identifiers present in the cache."""
        return frozenset(self.cves)

    def __contains__(self, cve_id: object) -> bool:
        return isinstance(cve_id, str) and cve_id.strip().upper() in self.cves


def load_kev_cache(path: str) -> KevCache:
    """Load the local KEV cache JSON once; return an empty unloaded cache on any error."""
    if not path or not os.path.isfile(path):
        return KevCache(loaded=False, path=path)
    try:
        size = os.path.getsize(path)
        if size > KEV_CACHE_MAX_BYTES:
            _LOG.warning("KEV cache %s exceeds safety cap (%d bytes); ignoring", path, KEV_CACHE_MAX_BYTES)
            return KevCache(loaded=False, path=path)
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        _LOG.warning("cannot load KEV cache %s: %s", path, exc)
        return KevCache(loaded=False, path=path)

    if not isinstance(doc, dict) or not isinstance(doc.get("cves"), list):
        _LOG.warning("malformed KEV cache %s: expected object with 'cves' list", path)
        return KevCache(loaded=False, path=path)

    entries: dict[str, dict[str, str]] = {}
    for item in doc["cves"]:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("id") or "").strip()
        if not cid:
            continue
        entries[cid.upper()] = {
            "id": cid,
            "vendor": str(item.get("vendor") or ""),
            "product": str(item.get("product") or ""),
            "date_added": str(item.get("date_added") or ""),
            "ransomware": str(item.get("ransomware") or ""),
        }
    return KevCache(
        loaded=True,
        path=path,
        fetched_utc=str(doc.get("fetched_utc") or ""),
        cves=entries,
    )
