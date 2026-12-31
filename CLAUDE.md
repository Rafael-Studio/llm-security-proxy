# CLAUDE.md — LLM Security Proxy & Adversarial Test Harness

## Project Overview
A lightweight, OpenAI-compatible FastAPI security gateway that inspects, redacts, blocks, and audits traffic between applications and LLMs. Designed with a defense-in-depth approach targeting OWASP Top 10 for LLM Applications (focusing on LLM01: Prompt Injection and LLM02: Sensitive Information Disclosure).

## Automated Repository Hygiene (Run First)
Before scaffolding files, running git commands, or preparing any commit:
1. Inspect `.gitignore` in the repository root.
2. Ensure the following entries are present (append them automatically under a `# Local & Secrets` section if missing):
   - `CLAUDE.local.md`
   - `.env`
   - `.venv/`
   - `logs/`
3. Verify via `git status` that `CLAUDE.local.md` and `.env` are untracked/ignored before staging any changes.

## Tech Stack & Standards
- **Language:** Python 3.11+ with strict type hints (`typing` / PEP 604 union syntax).
- **Framework:** FastAPI + Pydantic v2 for request/response validation and OpenAI-compatible schemas.
- **Packaging:** `pyproject.toml` (do not create `requirements.txt`).
- **Testing:** `pytest` + `httpx` (FastAPI `TestClient`) for unit tests and the adversarial test harness.
- **Containerization:** Multi-stage `Dockerfile` running as a non-root user.
- **LLM Backends:** Zero-cost local `MockLLMClient` by default, swappable via `.env` to any OpenAI-compatible endpoint (e.g., Gemini, Ollama, OpenAI).

## Security Engineering Rules
1. **Fail-Closed by Default:** If a security guard raises an unexpected exception, block the request (HTTP 403 or 500) rather than letting uninspected input reach the upstream LLM.
2. **No Raw PII in Logs:** Structured JSON audit logs must NEVER store unredacted PII (e.g., raw CPFs, emails, API keys). Log the action taken, rule matched, request ID, and redacted text or SHA-256 hash only.
3. **Deterministic First:** Implement fast, testable deterministic controls (pattern matching, normalization, Brazilian CPF mod-11 checksum validation) before considering probabilistic/LLM-based checks.
4. **Zero Hardcoded Secrets:** All API keys, base URLs, and thresholds must come from environment variables loaded via `pydantic-settings` with a committed `.env.example`.

## Code & Commit Conventions
- Keep modules small and single-purpose under `src/llm_security_proxy/`.
- Write concise docstrings explaining *why* a security control exists, not just what the code does.
- Every new guard or endpoint requires corresponding passing `pytest` unit tests and adversarial test cases before moving to the next milestone.
- Use Conventional Commits (`docs:`, `feat:`, `fix:`, `test:`, `chore:`).
