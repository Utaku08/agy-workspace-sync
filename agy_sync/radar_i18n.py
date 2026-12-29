"""agy_sync.radar_i18n — Text sanitization, English-segment extraction & EN->FR Radar translation cache."""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import RADAR_I18N_CACHE_PATH, VERSION, atomic_write

RADAR_I18N_TTL_S = 7 * 86400
RADAR_I18N_TIMEOUT_S = 2.5
RADAR_I18N_URL = "https://api.mymemory.translated.net/get"

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_DANGLING_TAIL_WORDS = frozenset(
    {"a", "an", "the", "and", "or", "for", "with", "to", "of", "in", "on", "by", "from", "via", "into"}
)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_BARE_URL_RE = re.compile(r"https?://\S+", re.I)
_MD_NOISE_RE = re.compile(r"[`*_~]+")
_LEAD_NOISE_RE = re.compile(r"^[\W_]+")
_LATIN_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_'-]*")
_BILINGUAL_SPLIT_RE = re.compile(r"\s*(?:\||—|–|。|；|：)\s*|\s+[-/]\s+|:\s+")


def _sanitize_text(raw: Any, max_len: int = 180) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw)
    collapsed = " ".join(cleaned.split())
    if len(collapsed) <= max_len:
        return collapsed
    cutoff = max(0, max_len - 3)
    trimmed = collapsed[:cutoff]
    if cutoff > 0 and " " in trimmed:
        word_trimmed = trimmed.rsplit(" ", 1)[0]
        if word_trimmed:
            trimmed = word_trimmed
    return trimmed.rstrip(" ,;:-/(") + "..."


def _is_non_latin_letter(ch: str) -> bool:
    return ord(ch) > 0x024F and unicodedata.category(ch).startswith("L")


def _prefer_latin_segment(text: str) -> str:
    """When a description starts with non-Latin/CJK prose followed by English, keep the English segment."""
    non_latin_indices = [i for i, ch in enumerate(text) if _is_non_latin_letter(ch)]
    if not non_latin_indices:
        return text
    if len(_LATIN_WORD_RE.findall(text[: non_latin_indices[0]])) >= 3:
        return text
    seen_non_latin = False
    for seg in _BILINGUAL_SPLIT_RE.split(text):
        cand = seg.strip(" \t\r\n()[]{}|/-—–:：。，,;")
        if not cand:
            continue
        if any(_is_non_latin_letter(ch) for ch in cand):
            seen_non_latin = True
            continue
        if seen_non_latin and len(_LATIN_WORD_RE.findall(cand)) >= 3:
            return cand
    tail = text[non_latin_indices[-1] + 1 :].lstrip(" \t\r\n()[]{}|/-—–:：。，,;")
    if tail.endswith(")") and tail.count(")") > tail.count("("):
        tail = tail[:-1].rstrip()
    if tail.endswith("]") and tail.count("]") > tail.count("["):
        tail = tail[:-1].rstrip()
    if len(_LATIN_WORD_RE.findall(tail)) >= 3:
        return tail
    return text


def _clean_desc_prose(raw: str) -> str:
    txt = _CONTROL_CHARS_RE.sub(" ", raw or "")
    txt = _MD_LINK_RE.sub(r"\1", txt)
    txt = _BARE_URL_RE.sub(" ", txt)
    txt = _MD_NOISE_RE.sub("", txt)
    txt = " ".join(txt.split()).strip()
    return _LEAD_NOISE_RE.sub("", txt).strip() if txt and not txt[0].isalnum() else txt


def _trim_word_boundary(text: str, max_len: int) -> str:
    txt = " ".join(text.split()).strip()
    if len(txt) <= max_len:
        return txt
    limit = max(1, max_len - 1)
    cut = txt[:limit]
    if limit < len(txt) and txt[limit].isalnum() and " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    cut = cut.rstrip(" ,;:-/(.!?")
    while " " in cut:
        last_w = cut.rsplit(" ", 1)[1].lower().rstrip(" ,;:-/(")
        if last_w in _DANGLING_TAIL_WORDS:
            cut = cut.rsplit(" ", 1)[0].rstrip(" ,;:-/(.!?")
        else:
            break
    return (cut + ".") if cut else txt[:max_len]


def _build_mini_desc(
    description: str,
    category: str,
    matched_stack: list[str],
    language: str,
    topics: set[str],
    max_len: int = 160,
) -> str:
    role_map = {
        "Antigravity Skill": "Antigravity skill",
        "Antigravity Plugin": "Antigravity plugin",
        "MCP Server": "MCP server",
    }
    role = role_map.get(category) or (f"{language} CLI" if language else "Dev CLI")
    role_low = role.lower()
    stack_items = [s for s in matched_stack if s and s.lower() not in role_low][:3]
    stack_txt = "/".join(stack_items)
    if stack_txt:
        role_sent = f"Role: {role} for {stack_txt} workflows."
        short_sent = f"For {stack_txt}."
    else:
        role_sent = f"Role: {role} for your workspace stack."
        short_sent = f"({role})"

    cleaned = _prefer_latin_segment(_clean_desc_prose(description))
    if not cleaned:
        return _trim_word_boundary(role_sent.replace("Role: ", ""), max_len)

    sent1 = cleaned if cleaned[-1] in ".!?" else f"{cleaned}."
    combined = f"{sent1} {role_sent}"
    if len(combined) <= max_len:
        return combined
    if len(sent1) <= max_len:
        compact = f"{sent1} {short_sent}"
        return compact if len(compact) <= max_len else sent1
    return _trim_word_boundary(sent1, max_len)


def _local_fr_fallback(item: dict[str, Any]) -> str:
    """Deterministic offline French fallback describing role & stack without network."""
    role_fr_map = {
        "Antigravity Skill": "Competence Antigravity",
        "Antigravity Plugin": "Plugin Antigravity",
        "MCP Server": "Serveur MCP",
    }
    cat = str(item.get("category") or "Dev CLI")
    lang = str(item.get("language") or "").strip()
    role_fr = role_fr_map.get(cat) or (f"CLI {lang}" if lang else "Outil CLI dev")
    stack = [str(s) for s in (item.get("matched_stack") or []) if s][:3]
    if stack:
        return f"{role_fr} pour workflows {'/'.join(stack)}."
    return f"{role_fr} pour votre espace de travail."


def _load_radar_i18n_cache() -> dict[str, Any]:
    if not RADAR_I18N_CACHE_PATH.is_file():
        return {}
    try:
        data = json.loads(RADAR_I18N_CACHE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _fetch_fr_translation(src_text: str, timeout_s: float = RADAR_I18N_TIMEOUT_S) -> str | None:
    """Translate a public short GitHub description EN->FR via stdlib HTTPS (no PII/paths)."""
    cleaned = _sanitize_text(src_text, max_len=240)
    if not cleaned:
        return None
    qs = urllib.parse.urlencode({"q": cleaned, "langpair": "en|fr"})
    url = f"{RADAR_I18N_URL}?{qs}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"agy-workspace-sync/{VERSION}", "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read(65536)
        payload = json.loads(raw.decode("utf-8", errors="replace"))
        if isinstance(payload, dict) and int(payload.get("responseStatus") or 200) == 200:
            rd = payload.get("responseData")
            if isinstance(rd, dict):
                tr = _sanitize_text(rd.get("translatedText"), max_len=240)
                if tr and "MYMEMORY WARNING" not in tr.upper():
                    return tr
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
        return None
    return None


def translate_radar_descriptions_fr(
    items: list[dict[str, Any]],
    enabled: bool = True,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    """Populate mini_desc_orig and mini_desc_fr using 7d SHA-256 disk cache + HTTPS fallback."""
    if not items:
        return items
    for rec in items:
        if isinstance(rec, dict) and not rec.get("mini_desc_orig"):
            rec["mini_desc_orig"] = str(rec.get("mini_desc") or rec.get("description") or "")
    if not enabled:
        for rec in items:
            if isinstance(rec, dict) and not rec.get("mini_desc_fr"):
                rec["mini_desc_fr"] = rec.get("mini_desc_orig") or ""
        return items

    now_ts = time.time()
    cache = _load_radar_i18n_cache()
    entries = cache.get("entries") if isinstance(cache.get("entries"), dict) else {}
    pending: dict[str, str] = {}
    key_by_idx: dict[int, str] = {}

    for idx, rec in enumerate(items):
        if not isinstance(rec, dict):
            continue
        orig = str(rec.get("mini_desc_orig") or "").strip()
        if not orig:
            rec["mini_desc_fr"] = _local_fr_fallback(rec)
            continue
        sha_key = hashlib.sha256(orig.encode("utf-8")).hexdigest()[:24]
        key_by_idx[idx] = sha_key
        cached_ent = entries.get(sha_key)
        if (
            isinstance(cached_ent, dict)
            and isinstance(cached_ent.get("ts"), (int, float))
            and (now_ts - float(cached_ent["ts"])) < RADAR_I18N_TTL_S
            and isinstance(cached_ent.get("fr"), str)
            and cached_ent["fr"].strip()
        ):
            rec["mini_desc_fr"] = cached_ent["fr"]
        else:
            pending[sha_key] = orig

    dirty = False
    if pending:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = {pool.submit(_fetch_fr_translation, txt, RADAR_I18N_TIMEOUT_S): k for k, txt in pending.items()}
            for fut in concurrent.futures.as_completed(futs):
                k = futs[fut]
                tr = fut.result()
                if tr:
                    entries[k] = {"fr": tr, "ts": now_ts}
                    dirty = True

    for idx, rec in enumerate(items):
        if not isinstance(rec, dict) or rec.get("mini_desc_fr"):
            continue
        k = key_by_idx.get(idx)
        cached_ent = entries.get(k) if k else None
        if isinstance(cached_ent, dict) and isinstance(cached_ent.get("fr"), str) and cached_ent["fr"].strip():
            rec["mini_desc_fr"] = cached_ent["fr"]
        else:
            rec["mini_desc_fr"] = _local_fr_fallback(rec)

    if dirty and not dry_run:
        # Prune oldest entries if cache grows large
        if len(entries) > 500:
            ordered = sorted(
                entries.items(),
                key=lambda kv: float((kv[1] or {}).get("ts", 0)) if isinstance(kv[1], dict) else 0.0,
                reverse=True,
            )[:500]
            entries = dict(ordered)
        try:
            atomic_write(
                RADAR_I18N_CACHE_PATH,
                json.dumps({"schema": "1", "entries": entries}, indent=2, ensure_ascii=False) + "\n",
                dry_run=dry_run,
                private=True,
            )
        except OSError:
            pass
    return items


__all__ = [
    "RADAR_I18N_TIMEOUT_S",
    "RADAR_I18N_TTL_S",
    "RADAR_I18N_URL",
    "translate_radar_descriptions_fr",
]
