# Next AI Agent Prompt & Spec — Complete CyberGuard (RT-IDS) UI Rebuild (`ui-rebuild-v2`)

**Branch:** `ui-rebuild-v2` (branched cleanly off `main` at `36f808d` — keep all UI rebuild commits on `ui-rebuild-v2` until user approves merge into `main`)  
**Repository:** `c:\Users\wwwsa\OneDrive\Desktop\sec` (`https://github.com/sajjadraad2006-sys/RT-IDS.git`)  
**Goal:** Completely rebuild the web frontend from scratch to eliminate generic "AI slop" styling (no cyber-grids, no glowing neon gradients, no fake bloated KPI cards) and replace it with a sharp, high-density **Cyber-Physical & SOC Engineering Console** powered by **100% locally bundled fonts, SVG icons, and charting assets** (zero runtime CDN dependencies).

---

## Copy-Paste Prompt for the Next AI Agent

```text
You are working on branch `ui-rebuild-v2` in `c:\Users\wwwsa\OneDrive\Desktop\sec` (CyberGuard / RT-IDS, University of Basrah — Mechatronics Engineering).

Read `docs/NEXT_AGENT_UI_REBUILD_PROMPT.md` first for all exact constraints, API contracts, CSP rules, and verification requirements, then rebuild the `frontend/` from scratch.

### Your Mission
1. **Replace the current `frontend/` completely from scratch** — remove the generic AI-slop aesthetic (`cyber-grid`, glowing neon blobs, decorative loader rings, generic card clutter) and design a clean, precision **Industrial / Cyber-Physical Security (CPS) SOC Console**:
   - Crisp slate/graphite engineering palette (high-contrast dark or dual dark/light tokens, subtle 1px structural hairlines, tabular numbers `font-variant-numeric: tabular-nums`, strict spacing & typographic hierarchy).
   - **Offline-first local assets & fonts (via `npx.cmd` / `npm.cmd` or direct download):** Note that Windows PowerShell blocks bare `npx.ps1`/`npm.ps1` execution policy, so always invoke **`npx.cmd`** or **`npm.cmd`** (`node v24.19.0` & `npm/npx 11.17.0` are installed). You may use available local skills (e.g., `generative_ui`, `antigravity-skills-manager`, `diagram-generator`, `browser-automation`) OR fetch additional frontend/UI design skills and self-hosted packages via `npx.cmd` (e.g., `npx.cmd skills add ...` or `npm.cmd pack` / copying `.woff2` fonts from `@fontsource/inter` / `@fontsource/plus-jakarta-sans` + `@fontsource/jetbrains-mono`, `lucide` SVG icons, and `chart.js` / `echarts` UMD bundles into `frontend/assets/{fonts,vendor,icons}/` — never leave `node_modules` tracked in Git, and throttle large downloads <= 8 MB/s). Serve everything from `/assets/...` (note `backend/main.py` already mounts `frontend/assets` at `/assets`), remove Google Fonts / external CDN links from `frontend/index.html`, and tighten `backend/security.py` CSP to pure `'self'`.
   - **Information Architecture tailored to the real project:**
     1. **Overview & Pipeline Telemetry:** Honest model status badge (`production_approved: false` / `evaluation_only` vs `production`), active bundle + 4-stage pipeline health (Schema/Normalizer, Classifier XGBoost+LGBM, Statistical Z-score, `HybridResAE v2`), real alert distribution, and throughput/telemetry charts using real backend endpoints.
     2. **CPS / OT Physical Safety & Guarded Actuation (`I_5`):** Dedicated panel showcasing the `v4` 46-feature CPS schema (`is_ics_ot_port`, `l2_mac_ip_changes_win`, `ics_write_vs_read_ratio`, `physical_residual_score`, `actuation_safety_conflict`), Smart Log inspection, Z3 formal safety gate invariants (`I_1..I_5`), simulation vs enforcement mode, Two-Person approval fields (`approver_id`), and atomic rollback tokens.
     3. **Live Operations, Sniffer & Suricata Evidence:** Real-time operations snapshot (`LiveOperationsPoller`), raw live sniffer start/stop/status/alerts, Suricata EVE JSON/JSONL upload + event explorer + ATT&CK evidence bridge.
     4. **Flow Ingestion & Independent Benchmark (`v3`/`v4`):** Strict `.csv,.tsv,.json,.ndjson,.jsonl` upload workflow with explicit feature-coverage / schema feedback (`POST /api/detect/upload` & `/api/detect/universal-ingest`), plus `100-Attack` & `Doctoral H-ACD Benchmark` simulator views.
     5. **MITRE ATT&CK / D3FEND Explorer, AI Security Analyst Chat & System Settings:** Bounded local RAG + LLM provider status/switch + hardware telemetry + RBAC login (`viewer`/`analyst`/`admin`).

2. **Optional High-Value Backend Serving Fix (Recommended so the UI can showcase `v4`):**
   - Notice `backend/api/detection.py` (`load_pipeline` lines 71–80) currently hardcodes `len(FEATURE_NAMES)` (32 features), which raises `IntegrityError` if `active_bundle.json` points to `candidate-unified-cps-v4` (46 features). Update `backend/api/detection.py` (and `shadow.py` if needed) to inspect `metadata.get("feature_schema_version")` and support both 32-feature (`v1`/`v3`) and 46-feature (`FEATURE_NAMES_V4`) bundles cleanly while keeping `production_approved: false` honesty intact.

3. **CRITICAL CONSTRAINTS (MUST NOT BREAK EXISTING TESTS & SECURITY):**
   - **CSP & Zero Inline Eval / XSS:** `backend/security.py` enforces strict CSP (`script-src 'self'`). Never use `eval()`, `new Function()`, inline `<script>`, or `.innerHTML` (use `textContent` / `createElement` safely; `tests/test_suricata_bridge.py` explicitly forbids `.innerHTML` and `eval(` in `frontend/js/suricata.js`).
   - **Honesty Contract (`tests/test_honesty_contracts.py`):** NEVER write the forbidden phrases `"zero-day"`, `"zero day"`, `"failed ssh handshake"`, `"authentication ports"`, `"sql/xss payload"`, `"packet payload analysis"`, or `accept=".log` / `accept=".txt` anywhere in `frontend/**/*.{html,js,css}`. You MUST explicitly retain honest UI wording including `"unknown anomaly"`, `"not live packet"` (or `"no live ingestion"`), and exact `accept=".csv,.tsv,.json,.ndjson,.jsonl"`.
   - **Structure Checks (`verify.py` & Node poller test):** Keep `frontend/index.html`, `frontend/css/style.css`, and at least `7` modular JS files under `frontend/js/`, and preserve `CG.LiveOperationsPoller` in `frontend/js/live-operations.js` so `tests/test_frontend_live_operations.py` passes.
   - **Visual Browser Verification:** Start the FastAPI server (`python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`) and visually inspect every view, chart, table, upload flow, and responsive breakpoint in a real browser (`browser` subagent) to guarantee zero console errors, zero broken `/assets/...` requests, and zero overlapping layout issues.
   - **Git & Verification:** Stay on branch `ui-rebuild-v2`, never commit datasets or model weights, run `compileall`, `pip check`, `pytest -q`, `verify.py`, and `bandit`, then commit & push to `origin/ui-rebuild-v2`.
```

---

## Reference Inventory for the UI Agent

### 1. Static Serving & Middleware (`backend/main.py` & `backend/security.py`)
- `/` serves `frontend/index.html` (`Cache-Control: no-store`).
- `/css` mounts `frontend/css/`.
- `/js` mounts `frontend/js/`.
- `/assets` mounts `frontend/assets/` automatically when the directory exists (`backend/main.py#L139`).
- **CSP in `backend/security.py#L283-L290`:** Currently allows `fonts.googleapis.com`, `fonts.gstatic.com`, `cdn.jsdelivr.net`. Once all fonts and JS libs live in `frontend/assets/`, update `SecurityHeadersMiddleware` to pure local `'self'` (`font-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'`).
- **Auth Headers:** Support `Authorization: Bearer <token>` or `X-CyberGuard-Token` (see `backend/security.py#L221-L244`; `viewer`/`auditor` roles are strictly read-only on `/api/*`).

### 2. Verified Backend REST Endpoints (All Available Routes)
- **Auth (`/api/auth`):** `POST /login`, `GET /me`, `GET /users`, `POST /users`
- **Detection (`/api/detect`):**
  - `POST /upload` (`multipart` field `file`; `.csv,.tsv,.json,.ndjson,.jsonl` only)
  - `POST /universal-ingest`, `POST /universal-ingest/raw`
  - `GET /alerts`, `GET /alerts/distribution`, `GET /feature-importance`, `DELETE /alerts/clear`, `GET /stats`, `GET /health`, `GET /export`
  - `POST /explain/{alert_id}`
  - `POST /live/start`, `POST /live/stop`, `GET /live/status`, `GET /live/alerts`
- **Smart Decision & Formal Safety Gate (`/api/decision`):**
  - `GET /smart-log/{alert_id}`, `GET /queue`, `GET /case/{alert_id}`, `GET /export-reviewed`, `GET /audit/verify`
  - `POST /simulate-response/{alert_id}`, `POST /feedback/{alert_id}`, `POST /evaluate/{alert_id}`
  - `POST /actuate/{alert_id}` (`initiator_id`/`approver_id` Two-Person rule), `POST /rollback`, `GET /active-blocks`
- **Live Operations & Incidents (`/api/operations`):**
  - `GET /snapshot`, `POST /refresh`, `GET /vulnerabilities/{cve}`, `POST /osv/query`, `GET /incidents/{incident_id}`, `POST /incidents/{incident_id}/resolve`
- **Suricata Evidence Bridge (`/api/events/suricata`):**
  - `POST /upload`, `GET /events`, `GET /events/{event_id}`, `POST /explain/{event_id}`, `GET /stats`, `GET /attack-status`
  - `POST /stream/start`, `POST /stream/stop`, `GET /stream/status`, `POST /stream/replay`
- **Simulation & H-ACD Benchmark (`/api/simulation`):**
  - `GET /categories`, `GET /scenarios`, `POST /launch`, `POST /benchmark/run`, `POST /benchmark/stream`, `GET /doctoral-benchmark`, `POST /doctoral-benchmark/run`
- **MITRE ATT&CK & D3FEND (`/api/mitre`):**
  - `GET /tactics`, `GET /techniques`, `GET /techniques/{tid}`, `POST /sync`, `GET /stats`, `GET /status`, `GET /d3fend/status`
- **AI Analyst & Settings:**
  - `POST /api/chat`, `GET /api/chat/history/{session_id}`
  - `GET /api/settings`, `POST /api/settings`, `GET /api/settings/provider/health`, `GET /api/settings/system/telemetry`

- **Skills & `npx.cmd` Tooling (PowerShell Note):**
  - Available local skills include `antigravity-skills-manager` (catalog of 300+ installable skills), `generative_ui`, `diagram-generator`, `browser-automation`, `mermaid-expert`.
  - Node `v24.19.0`, `npm.cmd 11.17.0`, and `npx.cmd 11.17.0` are verified working on this machine. **Always call `npx.cmd` / `npm.cmd`** instead of bare `npx` / `npm` (PowerShell blocks `.ps1` wrappers via `ExecutionPolicy`). You can install/invoke UI/frontend design skills or download `@fontsource/*`, `lucide`, `chart.js`, or `echarts` into a temp directory and copy only clean static `.woff2` / `.min.js` / `.svg` assets into `frontend/assets/`. Keep `.gitignore` clean (never commit `node_modules/`).

### 3. Existing Frontend Test & Verification Gates to Satisfy
- `verify.py` lines 229–236: requires `frontend/index.html`, `frontend/css/style.css`, and `>= 7` `.js` files in `frontend/js/`.
- `tests/test_honesty_contracts.py` lines 78–93: string assertions on combined `frontend/` source.
- `tests/test_suricata_bridge.py` lines 1417–1429: forbids `.innerHTML` and `eval(` in `frontend/js/suricata.js`.
- `tests/test_frontend_live_operations.py`: Node behavioral test requiring `frontend/js/live-operations.js` (`CG.LiveOperationsPoller`).
- `tests/test_reproducibility.py`: Note on Windows — `C:\Windows\System32\bash.exe` is an empty WSL stub; run `pytest` with `C:\Program Files\Git\bin` prepended on `PATH` to verify full 578/578 green run.
