# Politique de sécurité (`SECURITY.md`)

## Versions supportées

| Version | Supportée |
| --- | --- |
| `8.x` | Oui (mises à jour de sécurité et correctifs) |
| `< 8.0` | Non (mettre à jour vers `8.2.0+`) |

## Modèle de menace & garanties intégrées

Agy-Workspace-Sync est conçu comme un outil **local, non privilégié et fail-closed** :

1. **Isolation réseau (Loopback-only)**
   - Le serveur HTTP/SSE intégré écoute exclusivement sur `127.0.0.1` sur un port éphémère.
   - Validation stricte de l'en-tête `Host`, de l'`Origin` (avec prise en charge restreinte de `sendBeacon` sur `/api/client/bye` via `?token=`), limite de taille de requête (`64 KiB`) et politique **CSP** stricte.
   - Authentification locale par jeton **256 bits** comparé en temps constant (`hmac.compare_digest`).

2. **Zéro élévation de privilèges**
   - Aucune commande `sudo` sous Linux, aucun prompt UAC sous Windows.
   - Les fichiers d'état locaux sensibles (`web_instance.json`, journaux privés) sont écrits atomiquement avec des permissions restrictives (`0o600` sous POSIX).

3. **Hard Sanctuary & opérations destructives**
   - Le moteur de nettoyage sépare strictement les éléments `SAFE`, `REVIEW` et `SYSTEM_RO`.
   - Les répertoires système, profils personnels et dépôts critiques sont protégés par des listes d'exclusion explicites (**Hard Sanctuary** Linux Mint & Windows).
   - Les symlinks ne sont jamais suivis lors des suppressions ou du packaging.

4. **Téléchargements, archives et chaîne d'approvisionnement**
   - Les téléchargements du constructeur Windows standalone (`scripts/build_windows_standalone.py`) appliquent une liste blanche stricte (`https://www.python.org`), y compris sur les redirections HTTP.
   - Vérification **SHA-256 fail-closed** et validation d'intégrité `zipfile.testzip()` avant remplacement atomique.
   - Protection contre les **Zip/Tar bombs** et les traversées de chemin (`..`, chemins absolus, lecteurs Windows `C:`).
   - Les releases GitHub publient un manifeste unifié **`SHA256SUMS`**.

5. **Confidentialité & anonymisation des PII**
   - Zéro télémétrie et zéro envoi automatique de données vers un service externe.
   - Les exports d'audit destinés aux LLM (`#logs` -> profil `llm`) masquent automatiquement les chemins personnels (`/home/<user>`, `C:\Users\<user>`), adresses IP locales, e-mails, numéros sensibles et jetons (ex: `ghp_...`).

## Signaler une vulnérabilité

Ne publiez **pas** de vulnérabilité active dans une issue publique.

- **E-mail direct :** `crokaertjohan@gmail.com`
- **GitHub Security Advisories :** utilisez l'onglet *Security → Advisories* du dépôt officiel (`https://github.com/Utaku08`).

Merci d'inclure :
- La version concernée (`python3 agy_workspace_sync.py --selftest` ou version dans `agy_sync/config.py`).
- Les étapes minimales de reproduction.
- L'impact estimé et, si possible, une proposition de correctif.
