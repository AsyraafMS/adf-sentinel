"""Pure, deterministic lookalike domain candidate generation.

Generates typosquats (deletion, transposition, duplication, QWERTY keyboard
replacement), homoglyphs (ASCII/leet lookalikes and IDNA punycode Cyrillic/Greek
confusables), combosquats, TLD swaps, and hyphenated-label variants for a
protected brand domain.

All output candidates are validated against DNS label rules (<= 63 chars/label,
<= 253 total length, ASCII letters/digits/hyphen, ``xn--`` punycode allowed),
deduplicated with merged algorithm reason tags, filtered to exclude protected
domains and their subdomains, capped via round-robin across algorithm buckets
so smaller/later algorithms are never starved, and sorted deterministically.
"""

from __future__ import annotations

import re
from typing import Sequence

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Adjacent keys on a standard US QWERTY keyboard (a-z rows).
QWERTY_ADJ: dict[str, str] = {
    "q": "wa",
    "w": "qesa",
    "e": "wrds",
    "r": "etfd",
    "t": "rygf",
    "y": "tuhg",
    "u": "yijh",
    "i": "uokj",
    "o": "iplk",
    "p": "ol",
    "a": "qwsz",
    "s": "qwedxza",
    "d": "werfcxs",
    "f": "ertgvcd",
    "g": "rtyhbvf",
    "h": "tyujnbg",
    "j": "yuikmnh",
    "k": "uiolmj",
    "l": "iopk",
    "z": "asx",
    "x": "zsdc",
    "c": "xdfv",
    "v": "cfgb",
    "b": "vghn",
    "n": "bhjm",
    "m": "njk",
}

# Curated ASCII/Latin visual lookalike substitutions.
ASCII_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("4",),
    "b": ("6", "d"),
    "d": ("b", "cl"),
    "e": ("3",),
    "g": ("9", "q"),
    "i": ("1", "l"),
    "l": ("1", "i"),
    "m": ("rn", "nn", "n"),
    "n": ("m",),
    "o": ("0",),
    "q": ("g",),
    "s": ("5",),
    "t": ("7",),
    "u": ("v",),
    "v": ("u",),
    "w": ("vv",),
    "z": ("2",),
    "0": ("o",),
    "1": ("l", "i"),
}

# Curated Latin-lookalike Unicode confusables (Cyrillic and Greek) for IDNA punycode.
UNICODE_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("\u0430",),          # Cyrillic small a
    "c": ("\u0441",),          # Cyrillic small es
    "e": ("\u0435",),          # Cyrillic small ie
    "i": ("\u0456",),          # Cyrillic small dotted i
    "j": ("\u0458",),          # Cyrillic small je
    "o": ("\u043e", "\u03bf"), # Cyrillic small o, Greek small omicron
    "p": ("\u0440",),          # Cyrillic small er
    "s": ("\u0455",),          # Cyrillic small dze
    "v": ("\u03bd",),          # Greek small nu
    "x": ("\u0445",),          # Cyrillic small ha
    "y": ("\u0443",),          # Cyrillic small u
}

# Reverse map used by TLS lookalike matching to fold Cyrillic/Greek confusables back to ASCII.
_UNICODE_TO_ASCII: dict[str, str] = {
    glyph: ascii_ch
    for ascii_ch, glyphs in UNICODE_HOMOGLYPHS.items()
    for glyph in glyphs
}

DEFAULT_ALGO_CAP = 80
DEFAULT_IDN_CAP = 64


def normalize_domain(raw: str) -> str:
    """Normalise a hostname to stripped lowercase without a trailing dot."""
    return raw.strip().lower().rstrip(".")


def is_valid_label(label: str) -> bool:
    """Return True if *label* is a valid DNS LDH label (<=63 chars, ``xn--`` allowed)."""
    if not isinstance(label, str) or not 1 <= len(label) <= 63:
        return False
    if not label.isascii() or not _LABEL_RE.match(label):
        return False
    if len(label) >= 4 and label[2:4] == "--":
        if not label.startswith("xn--") or len(label) == 4:
            return False
        try:
            label.encode("ascii").decode("idna")
        except UnicodeError:
            return False
    return True


def is_valid_domain(name: str) -> bool:
    """Return True if *name* is a valid lowercase ASCII hostname with 2+ DNS labels."""
    if not isinstance(name, str) or not 1 <= len(name) <= 253:
        return False
    if not name.isascii() or name != name.lower():
        return False
    labels = name.split(".")
    if len(labels) < 2:
        return False
    if not all(is_valid_label(lbl) for lbl in labels):
        return False
    if labels[-1].isdigit():
        return False
    return True


def split_domain(domain: str) -> tuple[str, str]:
    """Split a normalised domain into ``(label, tld)`` where ``label`` has no dots."""
    norm = normalize_domain(domain)
    if "." not in norm:
        raise ValueError(f"domain must have at least two labels: {domain!r}")
    label, tld = norm.split(".", 1)
    return label, tld


def fold_unicode_homoglyphs(text: str) -> str:
    """Decode punycode labels and fold known Cyrillic/Greek confusables to ASCII Latin."""
    parts: list[str] = []
    for raw_lbl in text.lower().split("."):
        lbl = raw_lbl
        if lbl.startswith("xn--"):
            try:
                lbl = lbl.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        parts.append("".join(_UNICODE_TO_ASCII.get(ch, ch) for ch in lbl))
    return ".".join(parts)


def _is_excluded(candidate: str, protected: set[str]) -> bool:
    for dom in protected:
        if candidate == dom or candidate.endswith("." + dom):
            return True
    return False


def _gen_deletions(label: str, tld: str, cap: int) -> list[tuple[str, tuple[str, ...]]]:
    if len(label) < 2:
        return []
    out: list[tuple[str, tuple[str, ...]]] = []
    for i in range(len(label)):
        cand = f"{label[:i]}{label[i + 1:]}.{tld}"
        out.append((cand, ("typo:deletion",)))
        if len(out) >= cap:
            break
    return out


def _gen_transpositions(label: str, tld: str, cap: int) -> list[tuple[str, tuple[str, ...]]]:
    out: list[tuple[str, tuple[str, ...]]] = []
    for i in range(len(label) - 1):
        if label[i] == label[i + 1]:
            continue
        swapped = f"{label[:i]}{label[i + 1]}{label[i]}{label[i + 2:]}"
        out.append((f"{swapped}.{tld}", ("typo:transposition",)))
        if len(out) >= cap:
            break
    return out


def _gen_duplications(label: str, tld: str, cap: int) -> list[tuple[str, tuple[str, ...]]]:
    out: list[tuple[str, tuple[str, ...]]] = []
    for i, ch in enumerate(label):
        if ch == "-":
            continue
        dup = f"{label[:i]}{ch}{ch}{label[i + 1:]}"
        out.append((f"{dup}.{tld}", ("typo:duplication",)))
        if len(out) >= cap:
            break
    return out


def _gen_keyboard(label: str, tld: str, cap: int) -> list[tuple[str, tuple[str, ...]]]:
    out: list[tuple[str, tuple[str, ...]]] = []
    for i, ch in enumerate(label):
        for adj in QWERTY_ADJ.get(ch, ""):
            cand = f"{label[:i]}{adj}{label[i + 1:]}.{tld}"
            out.append((cand, ("typo:keyboard",)))
            if len(out) >= cap:
                return out
    return out


def _gen_ascii_homoglyphs(label: str, tld: str, cap: int) -> list[tuple[str, tuple[str, ...]]]:
    out: list[tuple[str, tuple[str, ...]]] = []
    # Single-position substitutions first.
    for i, ch in enumerate(label):
        for sub in ASCII_HOMOGLYPHS.get(ch, ()):
            cand = f"{label[:i]}{sub}{label[i + 1:]}.{tld}"
            out.append((cand, ("homoglyph:ascii",)))
            if len(out) >= cap:
                return out
    # Replace all occurrences of a repeated lookalike character (bounded, no explosion).
    seen_chars: set[str] = set()
    for ch in label:
        if ch in seen_chars or label.count(ch) < 2:
            continue
        seen_chars.add(ch)
        for sub in ASCII_HOMOGLYPHS.get(ch, ()):
            cand = f"{label.replace(ch, sub)}.{tld}"
            out.append((cand, ("homoglyph:ascii",)))
            if len(out) >= cap:
                return out
    return out


def _encode_idn_label(unicode_label: str) -> str | None:
    try:
        puny = unicode_label.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not puny.startswith("xn--") or not is_valid_label(puny):
        return None
    return puny


def _gen_idn_homoglyphs(label: str, tld: str, cap: int) -> list[tuple[str, tuple[str, ...]]]:
    # Decode punycode protected labels if needed; only apply Unicode swaps to ASCII chars.
    out: list[tuple[str, tuple[str, ...]]] = []
    positions: list[tuple[int, tuple[str, ...]]] = []
    for i, ch in enumerate(label):
        subs = UNICODE_HOMOGLYPHS.get(ch)
        if subs:
            positions.append((i, subs))

    # 1. Single-position substitutions.
    for i, subs in positions:
        for glyph in subs:
            puny = _encode_idn_label(f"{label[:i]}{glyph}{label[i + 1:]}")
            if puny is not None:
                out.append((f"{puny}.{tld}", ("homoglyph:idn",)))
                if len(out) >= cap:
                    return out

    # 2. All-occurrences per character (e.g. both 'a's replaced with Cyrillic 'а').
    seen_chars: set[str] = set()
    for ch in label:
        if ch in seen_chars or label.count(ch) < 2:
            continue
        seen_chars.add(ch)
        for glyph in UNICODE_HOMOGLYPHS.get(ch, ()):
            puny = _encode_idn_label(label.replace(ch, glyph))
            if puny is not None:
                out.append((f"{puny}.{tld}", ("homoglyph:idn",)))
                if len(out) >= cap:
                    return out

    # 3. Limited 2-position pairs from the first few substitutable positions (avoid explosion).
    limited = positions[:5]
    for a_idx in range(len(limited)):
        i1, subs1 = limited[a_idx]
        for b_idx in range(a_idx + 1, len(limited)):
            i2, subs2 = limited[b_idx]
            chars = list(label)
            chars[i1] = subs1[0]
            chars[i2] = subs2[0]
            puny = _encode_idn_label("".join(chars))
            if puny is not None:
                out.append((f"{puny}.{tld}", ("homoglyph:idn",)))
                if len(out) >= cap:
                    return out
    return out


def _gen_combosquats(
    label: str,
    orig_tld: str,
    keywords: Sequence[str],
    tlds: Sequence[str],
    cap: int,
) -> list[tuple[str, tuple[str, ...]]]:
    norm_kws: list[str] = []
    seen_kw: set[str] = set()
    for kw in keywords:
        k = kw.strip().lower()
        if k and k not in seen_kw:
            seen_kw.add(k)
            norm_kws.append(k)
    if not norm_kws:
        return []

    ordered_tlds: list[str] = [orig_tld]
    seen_t: set[str] = {orig_tld}
    for t in tlds:
        nt = t.strip().lower().lstrip(".")
        if nt and nt not in seen_t:
            seen_t.add(nt)
            ordered_tlds.append(nt)

    out: list[tuple[str, tuple[str, ...]]] = []
    for t in ordered_tlds:
        tags = ("combosquat",) if t == orig_tld else ("combosquat", "tld-swap")
        for kw in norm_kws:
            for cand_label in (
                f"{label}-{kw}",
                f"{label}{kw}",
                f"{kw}-{label}",
                f"{kw}{label}",
            ):
                out.append((f"{cand_label}.{t}", tags))
                if len(out) >= cap:
                    return out
    return out


def _gen_tld_swaps(label: str, orig_tld: str, tlds: Sequence[str], cap: int) -> list[tuple[str, tuple[str, ...]]]:
    out: list[tuple[str, tuple[str, ...]]] = []
    seen: set[str] = {orig_tld}
    for t in tlds:
        nt = t.strip().lower().lstrip(".")
        if not nt or nt in seen:
            continue
        seen.add(nt)
        out.append((f"{label}.{nt}", ("tld-swap",)))
        if len(out) >= cap:
            break
    return out


def _gen_hyphenations(label: str, orig_tld: str, cap: int) -> list[tuple[str, tuple[str, ...]]]:
    out: list[tuple[str, tuple[str, ...]]] = []
    for i in range(1, len(label)):
        if label[i - 1] == "-" or label[i] == "-":
            continue
        out.append((f"{label[:i]}-{label[i:]}.{orig_tld}", ("hyphenation",)))
        if len(out) >= cap:
            break
    return out


def _filter_bucket(
    raw: list[tuple[str, tuple[str, ...]]],
    protected: set[str],
) -> list[tuple[str, tuple[str, ...]]]:
    cleaned: list[tuple[str, tuple[str, ...]]] = []
    seen_in_bucket: set[str] = set()
    for cand, tags in raw:
        c = normalize_domain(cand)
        if c in seen_in_bucket:
            continue
        if not is_valid_domain(c):
            continue
        if _is_excluded(c, protected):
            continue
        seen_in_bucket.add(c)
        cleaned.append((c, tags))
    return cleaned


def generate_candidates(
    domain: str,
    *,
    keywords: Sequence[str] = (),
    tlds: Sequence[str] = (),
    max_candidates: int = 500,
    exclude: set[str] | None = None,
    per_algo_cap: int = DEFAULT_ALGO_CAP,
) -> list[tuple[str, list[str]]]:
    """Generate deterministic lookalike candidates for one protected *domain*.

    Returns a deterministically sorted list of ``(candidate_domain, [reasons...])``
    capped at *max_candidates* using round-robin selection across algorithm buckets.
    """
    norm = normalize_domain(domain)
    if not is_valid_domain(norm):
        raise ValueError(f"invalid protected domain: {domain!r}")
    if max_candidates <= 0:
        return []

    label, orig_tld = split_domain(norm)
    protected = {norm}
    if exclude:
        protected.update(normalize_domain(d) for d in exclude if d)

    cap = max(1, int(per_algo_cap))
    combo_cap = max(cap, int(max_candidates))
    idn_cap = min(cap, DEFAULT_IDN_CAP)

    raw_buckets = [
        _gen_deletions(label, orig_tld, cap),
        _gen_transpositions(label, orig_tld, cap),
        _gen_duplications(label, orig_tld, cap),
        _gen_keyboard(label, orig_tld, cap),
        _gen_ascii_homoglyphs(label, orig_tld, cap),
        _gen_idn_homoglyphs(label, orig_tld, idn_cap),
        _gen_combosquats(label, orig_tld, keywords, tlds, combo_cap),
        _gen_tld_swaps(label, orig_tld, tlds, max(cap, len(tlds))),
        _gen_hyphenations(label, orig_tld, cap),
    ]
    buckets = [_filter_bucket(b, protected) for b in raw_buckets]

    # Collect merged reason tags across all valid candidates before round-robin capping.
    all_reasons: dict[str, set[str]] = {}
    for bucket in buckets:
        for cand, tags in bucket:
            all_reasons.setdefault(cand, set()).update(tags)

    # Round-robin across non-empty buckets so no algorithm is starved by max_candidates.
    selected: list[str] = []
    selected_set: set[str] = set()
    positions = [0] * len(buckets)
    while len(selected) < max_candidates:
        progressed = False
        for b_idx, bucket in enumerate(buckets):
            pos = positions[b_idx]
            while pos < len(bucket) and bucket[pos][0] in selected_set:
                pos += 1
            if pos < len(bucket):
                cand = bucket[pos][0]
                positions[b_idx] = pos + 1
                selected.append(cand)
                selected_set.add(cand)
                progressed = True
                if len(selected) >= max_candidates:
                    break
            else:
                positions[b_idx] = pos
        if not progressed:
            break

    selected.sort()
    return [(cand, sorted(all_reasons[cand])) for cand in selected]


def generate_candidates_for_domains(
    domains: Sequence[str],
    *,
    keywords: Sequence[str] = (),
    tlds: Sequence[str] = (),
    max_candidates: int = 500,
) -> list[tuple[str, str, list[str]]]:
    """Generate candidates across multiple protected domains, capped globally at *max_candidates*.

    Returns deterministically sorted ``(brand_domain, candidate_domain, [reasons...])`` tuples.
    Round-robins across domains so earlier domains do not starve later ones, and excludes
    every protected domain and its subdomains from all candidates.
    """
    norm_domains: list[str] = []
    seen_dom: set[str] = set()
    for raw in domains:
        d = normalize_domain(raw)
        if not is_valid_domain(d):
            raise ValueError(f"invalid protected domain: {raw!r}")
        if d not in seen_dom:
            seen_dom.add(d)
            norm_domains.append(d)

    if not norm_domains or max_candidates <= 0:
        return []

    protected = set(norm_domains)
    per_domain: list[tuple[str, list[tuple[str, list[str]]]]] = [
        (
            brand,
            generate_candidates(
                brand,
                keywords=keywords,
                tlds=tlds,
                max_candidates=max_candidates,
                exclude=protected,
            ),
        )
        for brand in norm_domains
    ]

    # Round-robin across brands, deduplicating candidate domains globally.
    chosen: list[tuple[str, str, list[str]]] = []
    seen_cands: set[str] = set()
    positions = [0] * len(per_domain)
    while len(chosen) < max_candidates:
        progressed = False
        for idx, (brand, cands) in enumerate(per_domain):
            pos = positions[idx]
            while pos < len(cands) and cands[pos][0] in seen_cands:
                pos += 1
            if pos < len(cands):
                cand, reasons = cands[pos]
                positions[idx] = pos + 1
                seen_cands.add(cand)
                chosen.append((brand, cand, reasons))
                progressed = True
                if len(chosen) >= max_candidates:
                    break
            else:
                positions[idx] = pos
        if not progressed:
            break

    chosen.sort(key=lambda row: (row[0], row[1]))
    return chosen
