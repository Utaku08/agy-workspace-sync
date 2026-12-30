# agy-workspace-sync — FORENSIC_REPORT (v8.2.2)
_Generated 2026-12-30 09:16 UTC · Fingerprint `bd45079d3edf43fb3472bd67` (SHA256-deep) · Cache hits: 23/40_

## 1. Changements & Intégrité (Delta vs Baseline Graphify)
- Delta cumulé: `+4` ajoutés · `-0` supprimés · `~13` modifiés · mutations furtives: `0`
- Ajoutés: `.github/workflows/ci.yml`, `agy_sync/web_lifecycle.py`, `scripts/build_windows_standalone.py`, `scripts/release.sh`
- Modifiés: `.github/workflows/build-portable.yml`, `agy_sync/cleaner_rules.py`, `agy_sync/config.py`, `agy_sync/dashboard_assets.py`, `agy_sync/web_app.py`, `agy_workspace_sync.py`, `scripts/build_portable_zip.py`, `tests/conftest.py`, `tests/test_agy_sync_v5.py`, `tests/test_audit_remediator_v8.py`

## 2. Fonctionnalités, Points d'Entrée & Architecture
- Inventaire multi-langages: `19` types/classes · `658` fonctions/exports · `0` routes/composants · `8` TODO/FIXME

## 3. Interconnexions & Couplage Inter-Modules
- Arêtes d'imports internes détectées (local): `103` · Graphify: `1133` nœuds / `3755` arêtes / `0` cycles
- Hubs internes (fan-in): `agy_sync/config.py` (19←), `agy_sync/platform_compat.py` (16←), `agy_sync/security.py` (10←), `agy_sync/forensics.py` (7←), `agy_sync/scanner.py` (6←), `agy_sync/audit_log.py` (5←), `agy_sync/updater.py` (5←), `agy_workspace_sync.py` (5←)
- Dépendances majeures: `__future__` (35), `pathlib` (32), `os` (26), `json` (23), `typing` (23), `re` (20), `sys` (18), `shutil` (17), `datetime` (16), `urllib` (12), `argparse` (11), `hashlib` (11)

## 5. Audit UI / UX
- Frameworks détectés: `PyQt5, PyQt6, PySide6, customtkinter` · Score Hygiène UI/UX: `N/A`
- Fichiers UI web: `0` · Compose: `0` · Android XML: `0` · CSS vars: `0` · `@media`: `0` · Thème dark/light: `0`
- Risques UI/A11y: inline styles=`0` · `!important`=`0` · inline handlers=`0` · couleurs hex=`0` · ARIA=`0` · roles=`0` · `<img>` sans `alt`=`0`

## 6. Dette Ponytail (`shortcut:` / `ponytail:`)
- `agy_workspace_sync.py`: simplify cache when traffic > 1k\n    return run()\n",

## 7. Skills Antigravity Recommandées (Auto-Routed)
- `/ponytail-debt` — 1 marqueur(s) shortcut:/ponytail:

## 8. Audit DLP & Sécurité (0-Token, Redacted)
- Fichiers scannés: `46` · Findings: `0` (`0` critical, `0` high)
  - `[test_fixture]` `tests/test_agy_sync_v5.py:231` (`pem_private_key`) -> `***REDACTED***`
  - `[test_fixture]` `tests/test_agy_sync_v5.py:232` (`jwt_token`) -> `***REDACTED***`

## 9. Antigravity Optimization Advisor
- **Routing recommandé:** `DIRECT (Helium Med)` — perimetre cible (40 fichiers, 1133 noeuds, 0 cycle, 0 monolithe >2000L)
- **`P2` Direct Execution:** Projet sain — utiliser batch_search + quick_outline + edits groupes (`batch_search(queries=[{"type":"symbol","pattern":"<sym>","enclosing":true}])`)
- **Commandes `agy-fast`:** `batch_search(queries=[{"type":"symbol","pattern":"<sym>","enclosing":true}])` · `run_checks(outputMode="compact", failFast=True)`
