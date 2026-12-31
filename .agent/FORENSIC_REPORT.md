# agy-workspace-sync — FORENSIC_REPORT (v9.2.0)
_Generated 2026-12-31 10:03 UTC · Fingerprint `b5e598fde89614a5dc841981` (SHA256-deep) · Cache hits: 27/52_

## 1. Changements & Intégrité (Delta vs Baseline Graphify)
- Delta cumulé: `+8` ajoutés · `-0` supprimés · `~17` modifiés · mutations furtives: `0`
- Ajoutés: `agy_sync/dashboard_publish.py`, `agy_sync/dashboard_views.py`, `agy_sync/git_publisher.py`, `agy_sync/project_optimizer.py`, `agy_sync/telemetry_agy.py`, `agy_sync/web_routes_ext.py`, `tests/test_optimizer_publisher_v92.py`, `tests/test_telemetry_discovery_v91.py`
- Modifiés: `agy_sync/__init__.py`, `agy_sync/audit_log.py`, `agy_sync/config.py`, `agy_sync/dashboard.py`, `agy_sync/dashboard_assets.py`, `agy_sync/menu.py`, `agy_sync/radar_installer.py`, `agy_sync/remediator.py`, `agy_sync/scanner.py`, `agy_sync/toolchain.py`

## 2. Fonctionnalités, Points d'Entrée & Architecture
- Inventaire multi-langages: `19` types/classes · `814` fonctions/exports · `0` routes/composants · `8` TODO/FIXME

## 3. Interconnexions & Couplage Inter-Modules
- Arêtes d'imports internes détectées (local): `142` · Graphify: `1363` nœuds / `4652` arêtes / `10` cycles
- Hubs internes (fan-in): `agy_sync/config.py` (25←), `agy_sync/platform_compat.py` (19←), `agy_sync/security.py` (15←), `agy_sync/audit_log.py` (8←), `agy_sync/agent_discovery.py` (7←), `agy_sync/forensics.py` (7←), `agy_sync/scanner.py` (7←), `agy_sync/updater.py` (5←)
- Dépendances majeures: `__future__` (46), `pathlib` (42), `os` (31), `json` (30), `typing` (30), `re` (24), `shutil` (22), `sys` (22), `datetime` (18), `hashlib` (14), `threading` (14), `agy_sync` (13)

## 5. Audit UI / UX
- Frameworks détectés: `PyQt5, PyQt6, PySide6, customtkinter` · Score Hygiène UI/UX: `N/A`
- Fichiers UI web: `0` · Compose: `0` · Android XML: `0` · CSS vars: `0` · `@media`: `0` · Thème dark/light: `0`
- Risques UI/A11y: inline styles=`0` · `!important`=`0` · inline handlers=`0` · couleurs hex=`0` · ARIA=`0` · roles=`0` · `<img>` sans `alt`=`0`

## 6. Dette Ponytail (`shortcut:` / `ponytail:`)
- `agy_workspace_sync.py`: simplify cache when traffic > 1k\n    return run()\n",

## 7. Skills Antigravity Recommandées (Auto-Routed)
- `/ponytail-debt` — 1 marqueur(s) shortcut:/ponytail:
- `/graphify` — 1363 noeuds, 10 cycle(s)
- `context-engineering` — gros graphe multi-couches

## 8. Audit DLP & Sécurité (0-Token, Redacted)
- Fichiers scannés: `58` · Findings: `0` (`0` critical, `0` high)
  - `[test_fixture]` `tests/test_agy_sync_v5.py:231` (`pem_private_key`) -> `***REDACTED***`
  - `[test_fixture]` `tests/test_agy_sync_v5.py:232` (`jwt_token`) -> `***REDACTED***`

## 9. Antigravity Optimization Advisor
- **Routing recommandé:** `ORCHESTRATOR (Neon High + Helium Med)` — 10 cycle(s) graphify
- **`P1` Break Import Cycles:** 10 cycle(s) d'import detecte(s) — casser la dependance circulaire (`graphify cycles --json && graphify path <src> <dst>`)
- **Commandes `agy-fast`:** `graphify cycles --json` · `batch_search(queries=[{"type":"symbol","pattern":"<sym>","enclosing":true}])` · `run_checks(outputMode="compact", failFast=True)`
