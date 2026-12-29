# agy-workspace-sync — FORENSIC_REPORT (v8.0.1)
_Generated 2026-12-29 14:20 UTC · Fingerprint `4c28318014dc5324adc275ce` (SHA256-deep) · Cache hits: 25/36_

## 1. Changements & Intégrité (Delta vs Baseline Graphify)
- Delta cumulé: `+0` ajoutés · `-0` supprimés · `~0` modifiés · mutations furtives: `0`

## 2. Fonctionnalités, Points d'Entrée & Architecture
- Inventaire multi-langages: `16` types/classes · `608` fonctions/exports · `0` routes/composants · `8` TODO/FIXME

## 3. Interconnexions & Couplage Inter-Modules
- Arêtes d'imports internes détectées (local): `99` · Graphify: `1023` nœuds / `3517` arêtes / `0` cycles
- Hubs internes (fan-in): `agy_sync/config.py` (18←), `agy_sync/platform_compat.py` (15←), `agy_sync/security.py` (10←), `agy_sync/forensics.py` (7←), `agy_sync/scanner.py` (6←), `agy_sync/updater.py` (5←), `agy_workspace_sync.py` (5←), `agy_sync/audit_log.py` (4←)
- Dépendances majeures: `__future__` (33), `pathlib` (30), `os` (24), `json` (22), `typing` (22), `re` (19), `sys` (17), `shutil` (16), `datetime` (15), `urllib` (11), `agy_sync` (10), `argparse` (10)

## 5. Audit UI / UX
- Frameworks détectés: `PyQt5, PyQt6, PySide6, customtkinter` · Score Hygiène UI/UX: `N/A`
- Fichiers UI web: `0` · Compose: `0` · Android XML: `0` · CSS vars: `0` · `@media`: `0` · Thème dark/light: `0`
- Risques UI/A11y: inline styles=`0` · `!important`=`0` · inline handlers=`0` · couleurs hex=`0` · ARIA=`0` · roles=`0` · `<img>` sans `alt`=`0`

## 6. Dette Ponytail (`shortcut:` / `ponytail:`)
- `agy_workspace_sync.py`: simplify cache when traffic > 1k\n    return run()\n",

## 7. Skills Antigravity Recommandées (Auto-Routed)
- `/ponytail-debt` — 1 marqueur(s) shortcut:/ponytail:

## 8. Audit DLP & Sécurité (0-Token, Redacted)
- Fichiers scannés: `37` · Findings: `0` (`0` critical, `0` high)
  - `[test_fixture]` `tests/test_agy_sync_v5.py:231` (`pem_private_key`) -> `***REDACTED***`
  - `[test_fixture]` `tests/test_agy_sync_v5.py:232` (`jwt_token`) -> `***REDACTED***`

## 9. Antigravity Optimization Advisor
- **Routing recommandé:** `DIRECT (Helium Med)` — perimetre cible (36 fichiers, 1023 noeuds, 0 cycle, 0 monolithe >2000L)
- **`P2` Direct Execution:** Projet sain — utiliser batch_search + quick_outline + edits groupes (`batch_search(queries=[{"type":"symbol","pattern":"<sym>","enclosing":true}])`)
- **Commandes `agy-fast`:** `batch_search(queries=[{"type":"symbol","pattern":"<sym>","enclosing":true}])` · `run_checks(outputMode="compact", failFast=True)`
