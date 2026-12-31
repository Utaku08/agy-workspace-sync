#!/usr/bin/env bash
# Idempotent, fail-closed release orchestrator for Agy-Workspace-Sync (A -> B -> C -> D).
# Stdlib-only tooling; ZERO sudo; ZERO hardcoded user paths or secrets.
set -euo pipefail
IFS=$'\n\t'
umask 077

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT INT TERM

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

REPO="Utaku08/agy-workspace-sync"; VISIBILITY="public"
DRY_RUN=0; SKIP_BUILD=0; SKIP_PUSH=0; SKIP_WATCH=0; CLEAN_OLD_DIST=0
GIT_NAME_ARG=""; GIT_EMAIL_ARG=""
DEFAULT_GIT_NAME="Johan Crokaert"; DEFAULT_GIT_EMAIL="agata.sensei@gmail.com"

usage() {
    cat <<'EOF'
Usage: scripts/release.sh [OPTIONS]
  --repo OWNER/REPO           GitHub repo slug (default: Utaku08/agy-workspace-sync)
  --visibility public|private Repo visibility when creating origin (default: public)
  --git-name NAME             Git commit author name (sets local git config user.name)
  --git-email EMAIL           Git commit author email (sets local git config user.email)
  --clean-old-dist            Remove older v* zips (and .sha256) from dist/
  --dry-run                   Print actions without mutating git, builds, or remotes
  --skip-build                Skip Block A (local portable builds & desktop sync)
  --skip-push                 Skip git push & Block D (CI watch / release download)
  --skip-watch                Skip Block D (CI watch / Windows .exe download & upload)
  -h, --help                  Show this help message
EOF
}

while (($# > 0)); do
    case "$1" in
        --repo) [[ $# -ge 2 ]] || { printf '[ERROR] --repo requires a value\n' >&2; exit 2; }; REPO="$2"; shift 2 ;;
        --visibility)
            [[ $# -ge 2 && ( "$2" == "public" || "$2" == "private" ) ]] || { printf '[ERROR] --visibility requires public|private\n' >&2; exit 2; }
            VISIBILITY="$2"; shift 2 ;;
        --git-name) [[ $# -ge 2 ]] || { printf '[ERROR] --git-name requires a value\n' >&2; exit 2; }; GIT_NAME_ARG="$2"; shift 2 ;;
        --git-email) [[ $# -ge 2 ]] || { printf '[ERROR] --git-email requires a value\n' >&2; exit 2; }; GIT_EMAIL_ARG="$2"; shift 2 ;;
        --clean-old-dist) CLEAN_OLD_DIST=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --skip-push) SKIP_PUSH=1; shift ;;
        --skip-watch) SKIP_WATCH=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) printf '[ERROR] Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
done

run() { if ((DRY_RUN)); then printf '[DRY-RUN]'; printf ' %q' "$@"; printf '\n'; else "$@"; fi; }
log() { printf '\n==> %s\n' "$1"; }
warn() { printf '[WARN] %s\n' "$1" >&2; }
dry_warn() { printf '[DRY-RUN][WARN] %s\n' "$1" >&2; }
die() { printf '[ERROR] %s\n' "$1" >&2; exit 1; }

VERSION="$(python3 -c 'import re,sys;from pathlib import Path;m=re.search(r"^VERSION\s*=\s*[\x27\"]([^\x27\"]+)[\x27\"]",Path(sys.argv[1]).read_text("utf-8"),re.M);print(m.group(1)) if m else sys.exit("VERSION not found")' "${REPO_ROOT}/agy_sync/config.py")"
TAG="v${VERSION}"; DIST_DIR="${REPO_ROOT}/dist"
SUMS_FILE="${DIST_DIR}/SHA256SUMS"; SUMS_ASC="${DIST_DIR}/SHA256SUMS.asc"; HAS_GPG=0

scope_checksums() {
    python3 -c 'import hashlib,sys;from pathlib import Path;d,v=Path(sys.argv[1]),sys.argv[2];fs=[p for p in [d/n for n in("agy-workspace-sync-linux-portable.pyz","agy-workspace-sync-linux-x64","Agy-Workspace-Sync.exe")]+sorted(d.glob(f"agy-workspace-sync-v{v}-*.zip"))+sorted(d.glob(f"agy-workspace-sync_{v}-*.deb")) if p.is_file()];fs or sys.exit(f"No v{v} artifacts in {d}");(d/"SHA256SUMS").write_text("\n".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in fs)+"\n","utf-8");print(f"Wrote SHA256SUMS ({len(fs)} v{v} artifact(s))")' "$DIST_DIR" "$VERSION"
    (cd "$DIST_DIR" && sha256sum -c SHA256SUMS)
}

clean_old_dist() {
    python3 -c 'import re,sys;from pathlib import Path
d,v,dry=Path(sys.argv[1]),sys.argv[2],int(sys.argv[3])
pat=re.compile(r"^agy-workspace-sync-v(\d+\.\d+\.\d+)-.*\.zip(\.sha256)?$")
unver={"Agy-Workspace-Sync.exe","Agy-Workspace-Sync.exe.sha256","agy-workspace-sync-linux-x64","agy-workspace-sync-linux-x64.sha256"}
rs=[p for p in (sorted(d.iterdir()) if d.is_dir() else []) if p.is_file() and (p.name in unver or ((m:=pat.match(p.name)) and m.group(1)!=v))]
[print(("[DRY-RUN] " if dry else "")+f"remove old dist: {p.name}") or (dry or p.unlink()) for p in rs]
rs or print(f"No older v* zips or stale unversioned binaries to remove (keeping v{v}).")' "$DIST_DIR" "$VERSION" "$DRY_RUN"
}

log "Agy-Workspace-Sync Release Orchestrator — ${TAG} (${REPO}, ${VISIBILITY})"

# Pre-Flight Gate
log "Pre-Flight: py_compile, pytest, graphify cycles, .gitignore & PII/secret scan"
python3 -m py_compile agy_workspace_sync.py agy_sync/*.py scripts/build_*.py
PYTHONDONTWRITEBYTECODE=1 pytest -o cache_dir="${TMP_DIR}/pytest_cache" -q tests/
command -v graphify >/dev/null 2>&1 || die "graphify CLI not found; required for strict 0-cycle gate."
graphify update .
cycles_out="$(graphify cycles 2>&1 || true)"
printf '%s\n' "$cycles_out"
[[ "$cycles_out" == *"No circular import dependencies detected"* ]] || die "Graphify reported circular import dependencies."
[[ -f .gitignore ]] || die "Missing .gitignore"
for pat in "dist/" "build/" ".env" ".agy-portable/" "graphify-out/" "*.bak*" "__pycache__/" ".agent/HANDOFF.md"; do
    grep -Fxq "$pat" .gitignore || die ".gitignore missing required entry: ${pat}"
done
python3 -c 'import os,re,sys;from pathlib import Path
r,h=Path(sys.argv[1]),str(Path.home()).rstrip("/")
rx=re.compile(r"ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{20,}|sk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----")
hits=[]
def sc(p):
 rel=p.relative_to(r).as_posix()
 if rel=="agy_sync/security.py": return
 for i,l in enumerate(p.read_text("utf-8",errors="ignore").splitlines(),1):
  if h and h!="/" and h in l: hits.append(f"{rel}:{i}: home path leak")
  if not (rel=="agy_workspace_sync.py" and "fake_gh" in l) and rx.search(l): hits.append(f"{rel}:{i}: secret leak")
for t in (r/x for x in ("agy_workspace_sync.py","agy_sync","scripts","packaging",".github","docs","README.md","SECURITY.md","CONTRIBUTING.md","CHANGELOG.md")):
 if t.is_file(): sc(t)
 elif t.is_dir():
  for dp,dns,fns in os.walk(t):
   dns[:]=[d for d in dns if d not in ("__pycache__",".git")]
   for fn in fns: sc(Path(dp)/fn)
hits and (print("\n".join(f"[LEAK] {x}" for x in hits),file=sys.stderr),sys.exit(1))
print("PII/secret pre-flight scan: OK (0 leaks)")' "$REPO_ROOT"

# Pre-Flight Docs Parity Gate (README badge/filenames + non-empty CHANGELOG section)
python3 -c 'import re,sys;from pathlib import Path
r,v=Path(sys.argv[1]),sys.argv[2]
errs=[]
rm=r/"README.md"
if not rm.is_file():
    errs.append("README.md missing")
else:
    rt=rm.read_text("utf-8",errors="replace")
    if not re.search(rf"version-v?{re.escape(v)}(?:-|\b)",rt):
        errs.append(f"README.md missing version badge for {v}")
    if not re.search(r"tests-\d+(?:%20|\s|\+)*PASS",rt):
        errs.append("README.md missing test count badge")
    for fn in (f"agy-workspace-sync-v{v}-windows-portable.zip",f"agy-workspace-sync-v{v}-windows-standalone.zip",f"agy-workspace-sync_{v}-1_all.deb"):
        if fn not in rt:
            errs.append(f"README.md missing release filename: {fn}")
cl=r/"CHANGELOG.md"
if not cl.is_file():
    errs.append("CHANGELOG.md missing")
else:
    ct=cl.read_text("utf-8",errors="replace")
    m=re.search(rf"^##\s*\[v?{re.escape(v)}\][^\n]*\n(.*?)(?=^##\s|\Z)",ct,re.M|re.S)
    if not m or not m.group(1).strip():
        errs.append(f"CHANGELOG.md missing non-empty section for [{v}]")
if errs:
    print("\n".join(f"[DOCS-PARITY] {e}" for e in errs),file=sys.stderr)
    sys.exit(1)
print(f"Docs parity gate: OK (README.md & CHANGELOG.md aligned with v{v})")' "$REPO_ROOT" "$VERSION" || die "Docs parity gate failed; update README.md and CHANGELOG.md before releasing ${TAG}."

# Block A: Local Portable Builds & Scoped SHA256SUMS
if ((CLEAN_OLD_DIST)); then log "Block A: Cleaning older v* zips from dist/"; clean_old_dist; fi
if ((SKIP_BUILD)); then
    log "Block A: Skipped (--skip-build)"
else
    log "Block A: Local portable builds, native .deb & desktop launcher sync"
    if [[ -f scripts/linux/sync_all_installs.sh && -w "${HOME}" ]]; then
        run bash scripts/linux/sync_all_installs.sh || warn "Parity sync skipped (non-fatal)."
    elif [[ -f scripts/linux/install_portable_desktop.sh && -w "${HOME}" && -n "${DISPLAY:-}" ]]; then
        run bash scripts/linux/install_portable_desktop.sh || warn "Desktop launcher install skipped (non-fatal)."
    else
        warn "Headless/non-writable HOME detected; skipping user install parity sync."
    fi
    LAUNCHER="${HOME}/.local/bin/agy-sync-portable-live"
    if [[ -x "$LAUNCHER" ]]; then
        run "$LAUNCHER" --rebuild-all; run "$LAUNCHER" --build-windows
    else
        run python3 scripts/build_portable_linux.py --out "${DIST_DIR}/agy-workspace-sync-linux-portable.pyz"
        run python3 scripts/build_portable_zip.py --portable-marker --include-pyz
        run python3 scripts/build_windows_standalone.py
    fi
    if [[ -f scripts/build_deb.py ]] && command -v dpkg-deb >/dev/null 2>&1; then
        run python3 scripts/build_deb.py --out-dir "$DIST_DIR"
    else
        warn "dpkg-deb not found; skipping native .deb build."
    fi
    if ((DRY_RUN)); then
        printf '[DRY-RUN] Generate and verify %s (v%s artifacts only)\n' "$SUMS_FILE" "$VERSION"
    else
        mkdir -p "$DIST_DIR"; scope_checksums
    fi
fi

# Block B: Optional GPG Signature
log "Block B: Optional GPG signature"
if command -v gpg >/dev/null 2>&1 && gpg --list-secret-keys --keyid-format LONG 2>/dev/null | grep -q '^sec'; then
    HAS_GPG=1
    if [[ -f "$SUMS_FILE" ]]; then
        run gpg --armor --detach-sign --yes -o "$SUMS_ASC" "$SUMS_FILE"; run gpg --verify "$SUMS_ASC" "$SUMS_FILE"
    else
        warn "${SUMS_FILE} not found; skipping GPG sign."
    fi
else
    printf 'GPG secret key not found — using SHA256SUMS-only verification.\n'
fi

# Block C: Idempotent Git Init, Identity, Commit, Tag & Bulletproof Push
log "Block C: Git commit, tag & push"
[[ -d .git ]] || run git init -b main
git_name="${GIT_NAME_ARG:-$(git config --get user.name 2>/dev/null || true)}"
git_email="${GIT_EMAIL_ARG:-$(git config --get user.email 2>/dev/null || true)}"
if [[ -z "$git_name" || -z "$git_email" ]]; then
    if ((DRY_RUN)); then
        dry_warn "Git identity unset (pass --git-name/--git-email or run interactively)."
    elif [[ -t 0 ]]; then
        printf 'Git identity is unset for this repository.\n'
        read -r -p "Git user.name [${DEFAULT_GIT_NAME}]: " in_name
        read -r -p "Git user.email [${DEFAULT_GIT_EMAIL}]: " in_email
        git_name="${in_name:-$DEFAULT_GIT_NAME}"; git_email="${in_email:-$DEFAULT_GIT_EMAIL}"
    else
        die "Git identity unset. Pass --git-name \"Name\" --git-email \"email\" or run interactively."
    fi
fi
if [[ -n "$git_name" && -n "$git_email" ]]; then
    if ((DRY_RUN)); then
        [[ -n "$GIT_NAME_ARG" ]] && printf '[DRY-RUN] git config user.name %q\n' "$git_name"
        [[ -n "$GIT_EMAIL_ARG" ]] && printf '[DRY-RUN] git config user.email %q\n' "$git_email"
    elif [[ -n "$GIT_NAME_ARG" || -z "$(git config --get user.name 2>/dev/null || true)" || -n "$GIT_EMAIL_ARG" || -z "$(git config --get user.email 2>/dev/null || true)" ]]; then
        git config user.name "$git_name"; git config user.email "$git_email"
    fi
fi

if ((DRY_RUN)); then
    printf '[DRY-RUN] git fetch origin --tags (merge -X ours if diverged), git add -A (guard dist/.env) && commit && tag %s\n' "$TAG"
else
    if git remote get-url origin >/dev/null 2>&1; then
        git fetch origin --tags || warn "git fetch origin --tags failed (continuing offline)."
        if git rev-parse -q --verify origin/main >/dev/null 2>&1; then
            behind_cnt="$(git rev-list --count HEAD..origin/main 2>/dev/null || printf '0')"
            if [[ "$behind_cnt" =~ ^[0-9]+$ ]] && ((behind_cnt > 0)); then
                printf 'Reconciling %s commit(s) from origin/main via merge -X ours (no --force)...\n' "$behind_cnt"
                git merge -X ours --no-edit origin/main || { git merge --abort 2>/dev/null || true; die "Failed to reconcile origin/main cleanly."; }
            fi
        fi
    fi
    git add -A; git status --short
    if git diff --cached --name-only | grep -Eq '^(dist/|\.env($|\.))'; then
        git reset -q; die "Refusing to commit: dist/ or .env artifact was staged!"
    fi
    if ! git diff --cached --quiet; then
        git commit -m "feat(release): publish agy-workspace-sync ${TAG}"
    else
        printf 'No staged changes to commit.\n'
    fi
    if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
        printf 'Tag %s already exists; keeping existing tag.\n' "$TAG"
    elif ((HAS_GPG)); then
        git tag -s "$TAG" -m "Release ${TAG}"
    else
        git tag -a "$TAG" -m "Release ${TAG}"
    fi
fi

if ((SKIP_PUSH)); then log "Block C push & Block D: Skipped (--skip-push)"; exit 0; fi

GH_INSTALLED=0; GH_OK=0
if command -v gh >/dev/null 2>&1; then
    GH_INSTALLED=1
    if gh auth status >/dev/null 2>&1; then GH_OK=1; fi
fi
if ((DRY_RUN && !GH_OK)); then
    dry_warn "gh CLI absent or unauthenticated; remote push & Block D would require login on host."
elif ((GH_INSTALLED && !GH_OK)) && [[ -t 0 ]]; then
    read -r -p "gh is installed but unauthenticated. Run 'gh auth login --web --git-protocol https' now? [Y/n]: " ans
    if [[ -z "$ans" || "$ans" =~ ^[Yy]$ ]]; then
        gh auth login --web --git-protocol https || warn "gh auth login failed or cancelled."
        if gh auth status >/dev/null 2>&1; then GH_OK=1; fi
    fi
fi

REMOTE_URL="https://github.com/${REPO}.git"
if ! git remote get-url origin >/dev/null 2>&1; then
    if ((GH_OK)); then
        if ((DRY_RUN)); then
            printf '[DRY-RUN] Check gh repo view %q; add origin or create --%s; push main FIRST then %s\n' "$REPO" "$VISIBILITY" "$TAG"
        elif gh repo view "$REPO" >/dev/null 2>&1; then
            git remote add origin "$REMOTE_URL"
            git push -u origin main || die "Push of main failed; aborting before pushing tag ${TAG}."
            git push origin "$TAG" || die "Push of tag ${TAG} failed."
        else
            gh repo create "$REPO" "--${VISIBILITY}" --source=. --remote=origin --push || die "gh repo create/push main failed; aborting before pushing tag ${TAG}."
            git push origin "$TAG" || die "Push of tag ${TAG} failed."
        fi
    elif ((DRY_RUN)); then
        printf '[DRY-RUN] git remote add origin %q && git push -u origin main && git push origin %q\n' "$REMOTE_URL" "$TAG"
    else
        git remote add origin "$REMOTE_URL"
        git push -u origin main || die "Push of main failed; aborting before pushing tag ${TAG}."
        git push origin "$TAG" || die "Push of tag ${TAG} failed."
    fi
elif ((DRY_RUN)); then
    printf '[DRY-RUN] git push -u origin main && git push origin %q (verify HEAD == origin/main)\n' "$TAG"
else
    git push -u origin main || die "Push of main failed; aborting before pushing tag ${TAG}."
    head_sha="$(git rev-parse HEAD)"
    origin_sha="$(git rev-parse origin/main 2>/dev/null || true)"
    [[ -n "$origin_sha" && "$head_sha" == "$origin_sha" ]] || die "Branch desync detected after push: HEAD=${head_sha} != origin/main=${origin_sha}"
    git push origin "$TAG" || die "Push of tag ${TAG} failed."
fi

# Block D: Resilient CI Watch, Windows Asset Sync & Integrity Check
if ((SKIP_WATCH)); then log "Block D: Skipped (--skip-watch)"; exit 0; fi
if ((!GH_OK)); then
    if ((DRY_RUN)); then dry_warn "Skipping Block D dry-run details (gh unauthenticated)."; else warn "gh CLI absent or unauthenticated; skipping Block D."; fi
    exit 0
fi
log "Block D: Watch build-portable.yml, download Windows .exe ZIP & upload standalone ZIP"
if ((DRY_RUN)); then
    printf '[DRY-RUN] wait <=15s for build-portable.yml run (%s), watch, download, zipfile -t, upload\n' "$TAG"; exit 0
fi
run_id=""
for _ in 1 2 3 4 5; do
    run_id="$(gh run list --workflow=build-portable.yml --event push --limit 5 --json databaseId,headBranch --jq "map(select(.headBranch == \"${TAG}\"))[0].databaseId // empty" 2>/dev/null || true)"
    [[ -n "$run_id" ]] && break
    sleep 3
done
[[ -n "$run_id" ]] || die "Could not locate build-portable.yml push run for ${TAG} after 15s."
gh run watch "$run_id" --exit-status
gh release download "$TAG" -D "$DIST_DIR" --clobber
win_zip="${DIST_DIR}/agy-workspace-sync-${TAG}-windows-portable.zip"; win_exe="${DIST_DIR}/Agy-Workspace-Sync.exe"
[[ -f "$win_zip" ]] || die "Missing downloaded archive: ${win_zip}"
[[ -f "$win_exe" ]] || die "Missing downloaded executable: ${win_exe}"
python3 -m zipfile -t "$win_zip"
python3 -c 'import sys,zipfile;ns=set(zipfile.ZipFile(sys.argv[1]).namelist());miss=[r for r in("Agy-Workspace-Sync.exe",".portable") if r not in ns];miss and sys.exit(f"Missing {miss} in {sys.argv[1]}");print(f"Verified {sys.argv[1]}: Agy-Workspace-Sync.exe + .portable")' "$win_zip"
scope_checksums
upload_files=()
standalone_zip="${DIST_DIR}/agy-workspace-sync-${TAG}-windows-standalone.zip"
deb_pkg="${DIST_DIR}/agy-workspace-sync_${VERSION}-1_all.deb"
[[ -f "$standalone_zip" ]] && upload_files+=("$standalone_zip")
[[ -f "${standalone_zip}.sha256" ]] && upload_files+=("${standalone_zip}.sha256")
[[ -f "$deb_pkg" ]] && upload_files+=("$deb_pkg")
[[ -f "${deb_pkg}.sha256" ]] && upload_files+=("${deb_pkg}.sha256")
[[ -f "$SUMS_ASC" ]] && upload_files+=("$SUMS_ASC")
if ((${#upload_files[@]} > 0)); then gh release upload "$TAG" "${upload_files[@]}" --clobber; fi
# Ensure GitHub repo description and release notes include the extracted CHANGELOG section
gh repo edit "$REPO" --description "Cockpit local 0-Token M3 pour Antigravity & 12 codeurs IA (Linux/Windows, stdlib-only Python 3.11-3.14)" >/dev/null 2>&1 || warn "gh repo edit --description skipped (non-fatal)."
notes_file="${TMP_DIR}/release-notes.md"
existing_notes="$(gh release view "$TAG" --json body --jq '.body // ""' 2>/dev/null || true)"
if python3 -c 'import re,sys;from pathlib import Path
v,tag,existing,out_p=sys.argv[1],sys.argv[2],sys.argv[3],Path(sys.argv[4])
ct=Path("CHANGELOG.md").read_text("utf-8",errors="replace") if Path("CHANGELOG.md").is_file() else ""
m=re.search(rf"^##\s*\[v?{re.escape(v)}\][^\n]*\n(.*?)(?=^##\s|\Z)",ct,re.M|re.S)
sec=m.group(1).strip() if m else ""
if not sec or f"Changements ({tag})" in existing or sec[:60] in existing:
    sys.exit(1)
out_p.write_text(f"### Changements ({tag})\n\n{sec}\n\n{existing.strip()}\n","utf-8")' "$VERSION" "$TAG" "$existing_notes" "$notes_file" 2>/dev/null; then
    gh release edit "$TAG" --notes-file "$notes_file" || warn "gh release edit --notes-file failed (non-fatal)."
fi
log "RELEASE COMPLETE: ${TAG} (${REPO})"
