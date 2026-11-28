# Contributing to CyberGuard RT-IDS

Thank you for your interest in contributing to **CyberGuard — RT-IDS (Real-Time Intrusion Detection & Guarded Autonomous Containment System)**.

This project is an open-source engineering initiative developed in association with academic studies in Mechatronics Engineering at the **University of Basrah**. We welcome contributions from cybersecurity engineers, machine learning researchers, software architects, and systems developers.

---

## 1. Development Principles & Code of Ethics

CyberGuard adheres to the following core tenets:

1. **Defensive Mandate:** All contributions must be strictly defensive. Contributions introducing offensive attack tools, unconstrained exploit generation, or unauthorized command escalation will be rejected.
2. **Deterministic Safety:** Safety invariants ($I_1$ to $I_4$), two-person rules, and proof certificates must never be bypassed, weakened, or converted into permissive no-ops.
3. **Empirical Honesty:** Benchmark results, evaluation metrics, and test scores must reflect reproducible reality. Never fabricate benchmark scores or test results.
4. **Security by Design:** No hardcoded secrets, predictable default keys in production mode, or unchecked subprocess executions are permitted.

---

## 2. Setting Up the Development Environment

CyberGuard targets **Python 3.12 (64-bit)** on Linux and Windows.

```bash
# 1. Clone the canonical repository
git clone https://github.com/sajjadraad2006-sys/RT-IDS.git
cd RT-IDS

# 2. Create and activate a virtual environment
python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1
# Linux / macOS (Bash)
source venv/bin/activate

# 3. Install version-constrained development dependencies
python -m pip install --requirement requirements-dev.txt

# 4. Verify system integrity
python verify.py
```

---

## 3. Pre-Commit Verification Checklist

Before submitting a Pull Request, ensure that all verification gates pass locally:

```bash
# 1. Run the entire automated test suite (558+ tests)
pytest -v

# 2. Run repository module integrity check
python verify.py

# 3. Check Python syntax and compilation
python -m compileall -q backend cyberguard tests verify.py

# 4. Run static security analysis with Bandit
python -m bandit -r backend cyberguard -x '*/tests/*' -f txt

# 5. Audit dependencies for known vulnerabilities
python -m pip_audit --local --progress-spinner off
```

---

## 4. Coding Standards

- **Typing:** Use Python type hints (`typing`, `from __future__ import annotations`).
- **Purity:** Pure functions should be preferred for data transformations, feature extraction, and math.
- **Error Handling:** Avoid silent exception swallowing; catch specific exceptions and provide clear logging.
- **Dependencies:** All dependencies must be exact-pinned (`==`) in `requirements.txt` or `requirements-dev.txt`.
- **Operating Systems:** Code must run cross-platform on Linux and Windows. Be mindful of file locking (`shutil.rmtree`, SQLite connection pooling), socket permissions, and path separators (`pathlib.Path`).

---

## 5. Submitting Pull Requests

1. Fork the repository and create a feature branch (`git checkout -b feat/my-improvement`).
2. Implement your changes with accompanying unit and integration tests.
3. Run the verification checklist above.
4. Commit your changes with clear, descriptive commit messages following Conventional Commits (`feat: ...`, `fix: ...`, `docs: ...`, `test: ...`).
5. Open a Pull Request against `main` explaining the rationale, changes made, and verification steps taken.
