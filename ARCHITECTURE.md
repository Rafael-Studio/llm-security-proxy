# Architecture — LLM Security Proxy & Adversarial Test Harness

## 1. Purpose
Organizations integrating LLMs often expose themselves to prompt injection and accidental data leakage (PII, credentials, proprietary data). This project implements a reverse proxy that sits between client applications and upstream LLM providers, enforcing deterministic security policies and generating structured audit trails.

## 2. Threat Model (OWASP LLM Top 10 Alignment)
| Threat | OWASP Mapping | Control in `v0.1.0` |
| :--- | :--- | :--- |
| **Prompt Injection / Jailbreaks** | LLM01: Prompt Injection | Input inspection guard using normalized text matching and weighted heuristic rules to block known override/exfiltration patterns. |
| **PII & Secret Leakage** | LLM02: Sensitive Information Disclosure | Bidirectional DLP guard detecting and redacting Brazilian CPFs (with mod-11 check-digit validation), emails, credit card patterns, and common API key prefixes. |
| **Lack of Observability** | Security Logging & Monitoring | Structured JSON Lines (`.jsonl`) audit log recording `request_id`, timestamp, decision (`ALLOW`, `REDACT`, `BLOCK`), matched rules, and latency without persisting raw PII. |

## 3. Request Lifecycle
1. **Client Request:** Application sends an OpenAI-compatible `POST /v1/chat/completions` payload.
2. **Request ID & Schema Validation:** FastAPI + Pydantic validate the payload and assign a UUID `request_id`.
3. **Input Injection Guard:** Inspects user messages for prompt-injection signatures. If triggered, immediately returns `HTTP 403` with a sanitized error and writes a `BLOCK` audit event.
4. **Input DLP Guard:** Scans and redacts sensitive entities (e.g., replaces a valid CPF with `[REDACTED_CPF]`) before the prompt ever leaves the trust boundary.
5. **Upstream LLM Adapter:** Forwards the sanitized prompt to the configured backend (`MockLLMClient` by default, or an OpenAI-compatible endpoint such as Gemini or Ollama via `.env`).
6. **Output DLP Guard:** Scans the model's response for accidental PII/secret leakage and redacts if necessary.
7. **Audit Logger:** Emits a structured JSON audit entry summarizing the request disposition and returns the safe response to the client.

## 4. Key Architectural Trade-Offs
| Decision | Choice for `v0.1.0` | Trade-Off & Rationale |
| :--- | :--- | :--- |
| **Guard Mechanism** | Deterministic rules + checksums (e.g., CPF mod-11) | Zero latency overhead, 100% reproducible in CI, no extra LLM cost. Cannot catch every semantic jailbreak—documented as a future `v0.2.0` layer. |
| **Failure Mode** | Fail-closed | Slightly higher risk of blocking legitimate traffic on a bug, but prevents silent security bypasses. |
| **Default Upstream** | Local `MockLLMClient` | Enables anyone (and GitHub Actions CI) to run the full proxy and adversarial test suite with zero API keys or cost. |
| **Audit Storage** | Local JSONL file / stdout | Simple, container-friendly, and directly ingestible by SIEMs (Splunk, ELK, Sentinel) without requiring a database in `v0.1.0`. |

## 5. Target Repository Structure
```text
llm-security-proxy/
├── .github/workflows/ci.yml      # Automated pytest + adversarial suite
├── src/
│   └── llm_security_proxy/
│       ├── main.py               # FastAPI app & routes
│       ├── config.py             # Pydantic settings (.env loader)
│       ├── schemas.py            # OpenAI-compatible request/response models
│       ├── audit.py              # Structured JSON audit logger
│       ├── guards/
│       │   ├── injection.py      # Prompt-injection detection guard
│       │   └── dlp.py            # PII, CPF (mod-11), and secret redaction
│       └── clients/
│           ├── base.py           # Abstract LLM client interface
│           ├── mock.py           # Deterministic local Mock LLM
│           └── openai_compat.py  # Adapter for Gemini / Ollama / OpenAI
├── tests/
│   ├── unit/                     # Guard and schema unit tests
│   └── adversarial/              # Automated attack payload test harness
├── ARCHITECTURE.md
├── CLAUDE.md
├── Dockerfile
├── .env.example
└── pyproject.toml
```
