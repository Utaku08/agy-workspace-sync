# Guide de contribution (`CONTRIBUTING.md`)

Merci de contribuer à **Agy-Workspace-Sync**. Le projet privilégie la simplicité, l'exécution hors-ligne et une hygiène stricte d'architecture.

## Installation de l'environnement de développement

```bash
# Cloner le dépôt puis vérifier l'auto-test sans aucune dépendance externe
python3 agy_workspace_sync.py --selftest

# Lancer la suite de tests (pytest est uniquement requis en dev/CI)
python3 -m pip install pytest
pytest -q tests/
```

Versions Python ciblées : **Python 3.11 à 3.14+** (avec compatibilité `argparse` Python 3.14 : échapper les `%` littéraux en `%%`).

## Invariants d'architecture (obligatoires)

1. **Stdlib-only à l'exécution** : aucune dépendance pip tierce dans `agy_sync/` ou `agy_workspace_sync.py`.
2. **DAG d'imports strict (`0` cycle)** : aucune importation circulaire ni `from . import ...` au niveau package. Les modules bas niveau (`platform_compat`, `config`, `security`, `audit_log`, `web_lifecycle`) ne doivent jamais dépendre des couches supérieures.
3. **Taille maîtrisée des modules** : garder chaque fichier `.py` sous **1 500 lignes** (objectif `< 1 450L` pour éviter les monolithes).
4. **Zéro PII codée en dur** : utiliser `Path.home()`, `$HOME` ou des variables d'environnement (ex: `AGY_SYNC_SRC_DIR`), jamais de chemin utilisateur personnel dans le code ou les scripts livrés.
5. **Zéro `sudo` / UAC** : toute fonctionnalité doit fonctionner avec les droits utilisateur standard.
6. **Qualité UI (`detect.js`)** : toute modification d'interface (`dashboard.py`, `dashboard_assets.py`) doit rester propre (`0` critical, `0` noticeable, `0` minor).
7. **Isolation des tests (`tests/conftest.py`)** : ne jamais lire ou modifier la configuration/cache réelle de l'utilisateur dans un test unitaire.

## Vérifications avant une Pull Request

```bash
# 1. Compilation statique
python3 -m py_compile agy_workspace_sync.py agy_sync/*.py scripts/build_*.py

# 2. Syntaxe des scripts shell Linux
bash -n scripts/linux/agy-sync-portable-live scripts/linux/install_portable_desktop.sh

# 3. Suite de tests complète
pytest -q tests/

# 4. Auto-test CLI
python3 agy_workspace_sync.py --selftest
```

Si vous modifiez les scripts de packaging, vérifiez aussi :
```bash
python3 scripts/build_portable_zip.py --dry-run
```

## Convention de commits (Conventional Commits)

Format recommandé : `<type>(<scope>): <résumé concis>`

Types courants :
- `feat` : nouvelle fonctionnalité
- `fix` : correction de bug
- `sec` : durcissement sécurité / PII / validation
- `docs` : documentation
- `refactor` : refactorisation sans changement fonctionnel
- `test` : ajout ou amélioration de tests
- `ci` / `chore` : workflows GitHub, packaging, maintenance
