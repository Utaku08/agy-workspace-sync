# Agy-Fast Tooling, Skills & Context-Hygiene Workflow

- **Graphify First (0-LLM):** Query `.agent/REPO_MAP.md`, `.agent/FORENSIC_REPORT.md` & `graphify-out/graph.json` via `graphify def`, `callers`, `outline`, `affected`, `god-nodes`, `cycles` before reading files. Never rebuild `graphify-out/` inside an LLM turn (use `agy-sync` or `graphify update .` locally).
- **Agy-Fast:** Pack queries in 1 `batch_search` (`symbol`/`related`/`enclosing: true`) -> `quick_outline` (`skeleton`) on `>800`-line files -> `read_slices` (`<=200` lines) -> `apply_edits` -> `run_checks` (`compact`, `failFast: true`).
- **Installed Skills Routing:** Check `## Recommended Antigravity Skills` in `.agent/REPO_MAP.md` first — mandatory `/unslop-anything` (+ `frontend-ui-engineering` / `accessibility-engineering`) for UI/UX, `/ponytail` (`/ponytail-audit`, `/ponytail-debt`) for minimalism & refactors, and `using-agent-skills` (`addyosmani/agent-skills`) for specs, TDD & security reviews.
- **Rule 3 Hygiene:** NEVER load images, PDFs, SQLite binaries (`.png`, `.jpg`, `.webp`, `.pdf`, `.db`), or whole `>800`-line files into LLM context. Use `.agent/DB_SCHEMA_MAP.md` & `.agent/FORENSIC_REPORT.md`.
- **Doc-Drift Guard:** `.agent/HANDOFF.md` + live code always supersede stale static `.agent/*.md` docs.
