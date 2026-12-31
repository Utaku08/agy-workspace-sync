"""agy_sync.credentials_bridge — Read-only credential detection & RAM-only subprocess bridge."""
from __future__ import annotations

import json
import os
import re
import shutil
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .audit_log import record_audit_event
from .config import HOME, RE_ENV_VAR_NAME, load_or_init_config
from .platform_compat import run_cmd_platform
from .security import redact_secrets

_RE_YAML_TOKEN = re.compile(r"^\s*oauth_token\s*:\s*['\"]?([^\s'\"]+)['\"]?\s*$")
_RE_NETRC_TOKEN = re.compile(r"password\s+(\S+)", re.IGNORECASE)
_RE_GIT_CRED_GH = re.compile(r"^https?://[^:@/\s]+:([^@/\s]+)@github\.com(?:/.*)?$", re.IGNORECASE)
_RE_GPG_SEC = re.compile(r"^sec\s+\S+/([A-F0-9]{8,40})\b", re.MULTILINE | re.IGNORECASE)
_RE_KEY_FIELD = re.compile(r"(api[_-]?key|token|secret)", re.IGNORECASE)

_LLM_ENV_KEYS: tuple[tuple[str, str, str], ...] = (
    ("GEMINI_API_KEY", "gemini", "Google Gemini API"),
    ("GOOGLE_API_KEY", "google", "Google API"),
    ("OPENAI_API_KEY", "openai", "OpenAI API"),
    ("ANTHROPIC_API_KEY", "anthropic", "Anthropic API"),
    ("DEEPSEEK_API_KEY", "deepseek", "DeepSeek API"),
)


def _mask_secret(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if len(val) < 8:
        return "****"
    return f"{val[:4]}...****"


def _make_entry(
    cred_id: str,
    provider: str,
    source: str,
    available: bool,
    masked: str = "",
    scopes: list[str] | None = None,
    writable: bool = False,
) -> dict[str, Any]:
    return {
        "id": cred_id,
        "provider": provider,
        "source": source,
        "available": bool(available),
        "masked": masked if available else "",
        "scopes": list(scopes or []),
        "writable": bool(writable),
    }


def _safe_read_text(path: Path, max_bytes: int = 131_072) -> str:
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _read_gh_cli_token() -> tuple[str, bool, list[str]]:
    if not shutil.which("gh"):
        return "", False, []
    try:
        st = run_cmd_platform(["gh", "auth", "status"], timeout=4)
        st_out = f"{st.stdout or ''}\n{st.stderr or ''}"
        logged_in = st.returncode == 0 or "Logged in to github.com" in st_out
        scopes: list[str] = []
        m = re.search(r"Token scopes:\s*(.+)", st_out, re.IGNORECASE)
        if m:
            scopes = [s.strip().strip("'\"") for s in m.group(1).split(",") if s.strip().strip("'\"")]
        if not logged_in:
            return "", False, []
        tk = run_cmd_platform(["gh", "auth", "token"], timeout=4)
        token = (tk.stdout or "").strip() if tk.returncode == 0 else ""
        return token, bool(token), scopes
    except Exception:
        return "", False, []


def _read_gh_hosts_yml_token() -> str:
    txt = _safe_read_text(HOME / ".config" / "gh" / "hosts.yml")
    if not txt:
        return ""
    in_github = False
    for line in txt.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            in_github = stripped.startswith("github.com:")
            continue
        if in_github:
            m = _RE_YAML_TOKEN.match(line)
            if m:
                return m.group(1).strip()
    return ""


def _read_git_credentials_gh_token() -> str:
    txt = _safe_read_text(HOME / ".git-credentials")
    for line in txt.splitlines():
        m = _RE_GIT_CRED_GH.match(line.strip())
        if m:
            return m.group(1).strip()
    return ""


def _read_netrc_gh_token() -> str:
    txt = _safe_read_text(HOME / ".netrc")
    if not txt:
        return ""
    tokens = txt.split()
    i = 0
    while i < len(tokens) - 1:
        if tokens[i].lower() == "machine" and tokens[i + 1].lower() in {"github.com", "api.github.com"}:
            j = i + 2
            while j < len(tokens) - 1 and tokens[j].lower() != "machine":
                if tokens[j].lower() == "password":
                    return tokens[j + 1].strip()
                j += 2
            i = j
            continue
        i += 1
    m = _RE_NETRC_TOKEN.search(txt)
    if m and "github.com" in txt.lower():
        return m.group(1).strip()
    return ""


def _detect_ssh_keys() -> tuple[bool, str]:
    ssh_dir = HOME / ".ssh"
    found: list[str] = []
    for name in ("id_ed25519", "id_rsa"):
        p = ssh_dir / name
        if p.is_file() and not p.is_symlink():
            found.append(name)
    agent_keys = 0
    if shutil.which("ssh-add"):
        try:
            r = run_cmd_platform(["ssh-add", "-l"], timeout=3)
            if r.returncode == 0 and r.stdout:
                agent_keys = len([ln for ln in r.stdout.splitlines() if ln.strip() and "no identities" not in ln.lower()])
        except Exception:
            pass
    if found or agent_keys:
        parts = list(found)
        if agent_keys:
            parts.append(f"agent:{agent_keys}")
        return True, ",".join(parts)
    return False, ""


def _detect_gpg_signing_key() -> tuple[bool, str]:
    if not shutil.which("gpg"):
        return False, ""
    try:
        r = run_cmd_platform(["gpg", "--list-secret-keys", "--keyid-format", "LONG"], timeout=4)
        if r.returncode != 0 or not r.stdout:
            return False, ""
        m = _RE_GPG_SEC.search(r.stdout)
        if m:
            kid = m.group(1).upper()
            return True, f"...{kid[-8:]}"
    except Exception:
        pass
    return False, ""


def _detect_agy_provider_configs() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    candidates = (
        ("agy_config_json", HOME / ".gemini" / "config" / "config.json"),
        ("agy_settings_json", HOME / ".gemini" / "antigravity" / "settings.json"),
        ("agy_custom_plan", HOME / ".gemini" / "antigravity" / "custom_plan_v1.json"),
    )
    for cid, path in candidates:
        raw = _safe_read_text(path)
        if not raw:
            entries.append(_make_entry(cid, "antigravity", path.name, False))
            continue
        has_key = False
        masked = "present"
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if _RE_KEY_FIELD.search(str(k)) and isinstance(v, str) and v.strip():
                        has_key = True
                        masked = _mask_secret(v)
                        break
        except ValueError:
            pass
        entries.append(_make_entry(cid, "antigravity", path.name, True, masked if has_key else "configured"))
    return entries


def _probe_github_token(token: str) -> dict[str, Any]:
    if not token:
        return {"probed": False, "ok": False, "login": "", "scopes": [], "error": "no_token"}
    req = urllib.request.Request(
        "https://api.github.com/user",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "agy-workspace-sync",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            body = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
            raw_scopes = resp.headers.get("X-OAuth-Scopes", "")
            scopes = [s.strip() for s in raw_scopes.split(",") if s.strip()]
            login = str(body.get("login") or "") if isinstance(body, dict) else ""
            return {"probed": True, "ok": True, "login": login, "scopes": scopes, "error": ""}
    except urllib.error.HTTPError as exc:
        return {"probed": True, "ok": False, "login": "", "scopes": [], "error": f"http_{exc.code}"}
    except Exception as exc:
        return {"probed": True, "ok": False, "login": "", "scopes": [], "error": redact_secrets(str(exc))[:120]}


def resolve_github_token_in_memory(cfg: dict[str, Any] | None = None) -> tuple[str, str]:
    """Resolve a GitHub token strictly in RAM. Never logs or persists the token."""
    eff = cfg if isinstance(cfg, dict) else load_or_init_config([])
    env_var = str(eff.get("github_token_env_var") or "GITHUB_TOKEN").strip()
    seen_env: list[str] = []
    for name in (env_var, "GITHUB_TOKEN", "GH_TOKEN"):
        if name and RE_ENV_VAR_NAME.fullmatch(name) and name not in seen_env:
            seen_env.append(name)
            val = os.environ.get(name, "").strip()
            if val:
                return val, f"env:{name}"

    gh_tok, gh_ok, _ = _read_gh_cli_token()
    if gh_ok and gh_tok:
        return gh_tok, "gh_cli"

    hosts_tok = _read_gh_hosts_yml_token()
    if hosts_tok:
        return hosts_tok, "gh_hosts_yml"

    git_tok = _read_git_credentials_gh_token()
    if git_tok:
        return git_tok, "git_credentials"

    netrc_tok = _read_netrc_gh_token()
    if netrc_tok:
        return netrc_tok, "netrc"

    return "", "none"


def build_sanitized_subprocess_env(
    base_env: dict[str, str] | None = None,
    *,
    gh_token: str = "",
) -> dict[str, str]:
    """Build subprocess env injecting GitHub token strictly via env (never argv)."""
    env = dict(os.environ if base_env is None else base_env)
    env["GIT_TERMINAL_PROMPT"] = "0"
    if gh_token:
        tok = gh_token.strip()
        if tok:
            env["GH_TOKEN"] = tok
            env["GITHUB_TOKEN"] = tok
    return env


def discover_credentials(
    cfg: dict[str, Any] | None = None,
    *,
    probe_network: bool = False,
) -> dict[str, Any]:
    """Read-only inventory of GitHub, LLM API, and signing credentials (masked only)."""
    eff = cfg if isinstance(cfg, dict) else load_or_init_config([])
    entries: list[dict[str, Any]] = []

    cfg_env_name = str(eff.get("github_token_env_var") or "GITHUB_TOKEN").strip()
    env_names: list[str] = []
    for name in (cfg_env_name, "GITHUB_TOKEN", "GH_TOKEN"):
        if name and RE_ENV_VAR_NAME.fullmatch(name) and name not in env_names:
            env_names.append(name)
            val = os.environ.get(name, "").strip()
            entries.append(_make_entry(f"gh_env_{name.lower()}", "github", f"env:{name}", bool(val), _mask_secret(val)))

    gh_tok, gh_ok, gh_scopes = _read_gh_cli_token()
    entries.append(_make_entry("gh_cli", "github", "gh auth status", gh_ok, _mask_secret(gh_tok), gh_scopes))

    hosts_tok = _read_gh_hosts_yml_token()
    entries.append(_make_entry("gh_hosts_yml", "github", "~/.config/gh/hosts.yml", bool(hosts_tok), _mask_secret(hosts_tok)))

    git_tok = _read_git_credentials_gh_token()
    entries.append(_make_entry("git_credentials", "github", "~/.git-credentials", bool(git_tok), _mask_secret(git_tok)))

    netrc_tok = _read_netrc_gh_token()
    entries.append(_make_entry("netrc_github", "github", "~/.netrc", bool(netrc_tok), _mask_secret(netrc_tok)))

    ssh_ok, ssh_detail = _detect_ssh_keys()
    entries.append(_make_entry("ssh_keys", "github", "~/.ssh", ssh_ok, ssh_detail))

    for env_key, provider, _label in _LLM_ENV_KEYS:
        val = os.environ.get(env_key, "").strip()
        entries.append(_make_entry(f"api_{provider}_{env_key.lower()}", provider, f"env:{env_key}", bool(val), _mask_secret(val)))

    entries.extend(_detect_agy_provider_configs())

    gpg_ok, gpg_masked = _detect_gpg_signing_key()
    entries.append(_make_entry("gpg_signing_key", "gpg", "gpg --list-secret-keys", gpg_ok, gpg_masked))

    active_tok, active_src = resolve_github_token_in_memory(eff)
    github_probe: dict[str, Any] = {"probed": False, "ok": bool(active_tok), "login": "", "scopes": [], "error": ""}
    if probe_network:
        github_probe = _probe_github_token(active_tok)
        try:
            record_audit_event(
                "INFO" if github_probe.get("ok") else "WARN",
                "credentials_bridge",
                f"GitHub probe source={active_src} ok={github_probe.get('ok')}",
                code="CREDS_PROBE_OK" if github_probe.get("ok") else "CREDS_PROBE_FAIL",
            )
        except Exception:
            pass

    return {
        "github_ready": bool(active_tok) or ssh_ok,
        "github_source": active_src,
        "github_probe": github_probe,
        "gpg_ready": gpg_ok,
        "credentials": entries,
    }


__all__ = [
    "discover_credentials",
    "resolve_github_token_in_memory",
    "build_sanitized_subprocess_env",
]
