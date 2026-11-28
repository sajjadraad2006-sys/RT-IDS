# Security Policy — CyberGuard RT-IDS

CyberGuard takes security seriously. As a real-time intrusion detection and guarded autonomous containment system, defense-in-depth, fail-safe defaults, and mathematical verification are core architectural principles.

---

## 1. Supported Versions

Security fixes and patches are applied to the active `main` branch.

| Version / Branch | Supported          | Python Target | Environment |
| :--------------- | :----------------: | :-----------: | :---------- |
| `main`           | :white_check_mark: | 3.12 (64-bit) | Linux / Windows |
| `< 1.0.0`        | :x:                | Older         | Unsupported |

---

## 2. Reporting a Vulnerability

If you discover a security vulnerability in CyberGuard (including authorization bypasses, containment escape flaws, secret leakage, or input validation gaps):

1. **Do NOT open a public GitHub issue.**
2. Send a detailed report to the maintainers:
   - **Primary Maintainer:** Sajjad Raad Abdul-Sahib (`sajjadraad2006@gmail.com`)
   - **Subject Line:** `[SECURITY] Vulnerability Report: <Component Name>`
3. **Include in your report:**
   - Detailed description of the vulnerability and attack vector.
   - Exact steps to reproduce (or a minimal Proof of Concept).
   - Component affected (`backend/actuators`, `backend/safety`, `backend/auth`, API endpoints, etc.).
   - Potential impact assessment.
4. **Response Timeline:**
   - An acknowledgement will be sent within **48 hours**.
   - A triage assessment and remediation timeline will be provided within **5 business days**.
   - Coordinated disclosure will follow after a patch is validated and merged.

---

## 3. Threat Model & Security Architecture

CyberGuard enforces strict security invariants at every layer of the architecture:

```
┌────────────────────────────────────────────────────────┐
│           UNTRUSTED INCOMING NETWORK FLOWS             │
└──────────────────────────┬─────────────────────────────┘
                           │ Strict Schema & Boundary Validation
                           ▼
┌────────────────────────────────────────────────────────┐
│      LAYER 1: DETERMINISTIC MATHEMATICAL PIPELINE      │
│      - 32-Feature Extraction (Bounded, Sanitized)      │
│      - Multi-Class XGBoost + Deep PyTorch Autoencoder  │
└──────────────────────────┬─────────────────────────────┘
                           │ High-Confidence Detections
                           ▼
┌────────────────────────────────────────────────────────┐
│      LAYER 2: FORMAL SAFETY VERIFIER (SMT / Z3)        │
│      - Invariant I1: Critical Asset Preservation       │
│      - Invariant I2: MITRE D3FEND Ontological Conformance│
│      - Invariant I3: Atomic Invertibility (HMAC-SHA256) │
│      - Invariant I4: Proportionality Constraint        │
└──────────────────────────┬─────────────────────────────┘
                           │ Proven Safe
                           ▼
┌────────────────────────────────────────────────────────┐
│      LAYER 3: DUAL-AUTHORIZATION & TWO-PERSON RULE     │
│      - Enforces Distinct Initiator and Approver Roles  │
│      - Prevents Single-Operator or Rogue Model Action  │
└──────────────────────────┬─────────────────────────────┘
                           │ Authorized
                           ▼
┌────────────────────────────────────────────────────────┐
│      LAYER 4: DEFENSIVE-ONLY ACTUATOR EXECUTION        │
│      - Simulation / Enforcement Execution Gates        │
│      - Cryptographic Rollback Receipts for Inversion   │
└────────────────────────────────────────────────────────┘
```

### 3.1 Defensive-Only Scope & Non-Offensive Mandate
CyberGuard is exclusively a **defensive network monitoring and containment system**.
- It does **not** contain offensive exploit payloads, lateral movement tooling, or reverse shells.
- Actuators are strictly limited to host firewall filtering (`netsh` / `iptables`), process termination of identified malware processes, Suricata dynamic rule drops, and port rate-limiting.
- Actuators are hardcoded to refuse actions targeting critical infrastructure: loopback (`127.0.0.0/8`, `::1`), default gateways, broadcast, and core DNS resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`).

### 3.2 Formal Safety Invariants ($I_1$ to $I_4$)
Every proposed containment action must pass the Neuro-Symbolic Safety Gate (`backend/safety/formal_verifier.py`) before execution:
- **$I_1$ (Critical Asset Preservation):** $\forall a \in \text{Actions}, \text{Target}(a) \notin K_{\text{crit}}$. Prevents self-inflicted Denial of Service against gateways, DNS, domain controllers, and localhost.
- **$I_2$ (Ontological Conformance):** $\forall a \in \text{Actions}, \exists d \in \text{D3FEND} : \text{Type}(a) = \text{ArtifactAction}(d)$. Guarantees all actions strictly conform to authorized defensive taxonomies.
- **$I_3$ (Atomic Invertibility):** $\forall a \in \text{Actions}, \exists! \tau \in \text{Receipts} : \text{Invert}(\tau, \text{State}_{t+1}) = \text{State}_t$. Requires every action to produce a cryptographically verifiable HMAC-SHA256 rollback receipt.
- **$I_4$ (Proportionality Constraint):** $\text{Disruption}(a) \le \alpha \cdot \text{Severity}(\text{alert}) \cdot \text{Confidence}(\text{alert})$. Prevents disruptive network containment actions on ambiguous or low-confidence anomaly signals.

### 3.3 Two-Person Rule Authorization
In enforcement mode, destructive or disruptive containment actions require explicit dual authorization:
- An **initiator** proposes the containment action.
- An independent **approver** validates and signs the action.
- The system rejects enforcement actions where the initiator and approver are identical or where either role is missing.

### 3.4 Secret & Credential Governance
- **Zero Committed Secrets:** The repository tracks **no** private keys, API secrets, database credentials, or persistent auth tokens.
- **Local Secret Isolation:** When `CG_SECRET_KEY` is not provided via environment variables, an ephemeral, unique 256-bit cryptographically random token is generated via `secrets.token_hex(32)`.
- **Production Mode Enforcement (`CG_ENV=production`):**
  - Public default secrets (e.g. `cyberguard-doctoral-defense-...`, `secret`, `changeme`) immediately trigger a fatal `RuntimeError` on startup.
  - Default administrative seed accounts are disabled unless strong passwords are explicitly injected via `CG_ADMIN_PASSWORD`.
  - Strict Bearer token authentication is mandated on all API endpoints.
- **`.gitignore` Exclusion:** `.env`, `.env.*` (excluding `.env.example`), `.secret_key`, and `data/.cg_secret*` are strictly ignored by Git.

### 3.5 Advisory LLM Separation
- The optional advisory Large Language Model (local `llama.cpp` or cloud API) operates purely as an **advisory semantic triage assistant**.
- The LLM **never** participates in low-latency mathematical packet classification.
- The LLM **cannot** execute actuator commands directly; all containment proposals must pass deterministic safety gates and human approval.
- Raw network identifiers (internal IP addresses, sensitive hostnames) are scrubbed before being submitted to external LLM prompts.
