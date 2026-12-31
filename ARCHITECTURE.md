# Architecture — LLM Security Proxy & Adversarial Test Harness

This document describes `v0.1.0` as implemented.

## 1. Purpose
Organizations integrating LLMs often expose themselves to prompt injection and accidental data leakage (PII, credentials, proprietary data). This project implements a reverse proxy that sits between client applications and upstream LLM providers, enforcing deterministic security policies and generating structured audit trails.

## 2. Threat Model (OWASP LLM Top 10 2025 Alignment)
| Threat | OWASP Mapping | Control in `v0.1.0` |
| :--- | :--- | :--- |
| **Prompt Injection / Jailbreaks** | LLM01:2025 Prompt Injection | Input guard using normalized text matching and weighted heuristic rules, in English and Portuguese: instruction override, known jailbreaks, persona changes, claims of unrestricted mode, and delimiter smuggling. |
| **PII & Secret Leakage** | LLM02:2025 Sensitive Information Disclosure | Bidirectional DLP guard detecting and redacting Brazilian CPFs (mod-11 check digits), credit cards (Luhn, prefix, and length), emails, and common API key formats (OpenAI-style `sk-`, Google, GitHub, AWS). |
| **System Prompt Extraction** | LLM07:2025 System Prompt Leakage | Input rule blocking requests to reveal or repeat the system prompt, in English and Portuguese. Output is not checked for system prompt text. |
| **Resource Exhaustion** | LLM10:2025 Unbounded Consumption | Limits on request bytes, prompt characters, and upstream response bytes, plus a deadline for each upstream call (section 5). |
| **Lack of Observability** | Security logging & monitoring | Structured JSON Lines audit log with one entry per chat request and no prompt or output text (section 6). |

## 3. Request Lifecycle
1. **Request ID:** Every request gets a new UUID `request_id`, returned in the `X-Request-ID` header. An ID sent by the client is ignored, so audit entries cannot be forged.
2. **Body Size Limit:** Bytes are counted as they arrive, before any JSON is parsed. Too many return `HTTP 413`.
3. **Schema Validation:** Pydantic validates the OpenAI-compatible payload. Unknown fields, streaming, tool messages, and multi-part content are rejected with `HTTP 400`, because no guard inspects them.
4. **Prompt Size Limit:** Prompts that are too long after Unicode normalization return `HTTP 413` before any prompt text is scanned.
5. **Input Injection Guard:** Inspects `user` and `assistant` messages together, so an attack split across messages is still found. If the score reaches the threshold, the client gets `HTTP 403` with a generic error and the upstream is never called.
6. **Input DLP Guard:** Redacts sensitive entities in every message, whatever its role, and in the model name (e.g., a valid CPF becomes `[REDACTED_CPF]`) before the prompt leaves the trust boundary.
7. **Upstream LLM Adapter:** Forwards the sanitized prompt to the configured backend: `MockLLMClient` by default, or `OpenAICompatClient` for an OpenAI-compatible endpoint such as Gemini or Ollama.
8. **Output DLP Guard:** Redacts sensitive entities in the model's answers.
9. **Audit Logger:** Writes one entry for every chat request, including rejected and failed ones, before the response is released. If the entry cannot be written, the client gets `HTTP 500` instead of the answer.

| Status | Meaning | Audit decision |
| :--- | :--- | :--- |
| `200` | Answered, with or without redactions | `REDACT` or `ALLOW` |
| `400` / `413` | Invalid or oversized request | `ERROR` |
| `403` | Blocked by the injection guard | `BLOCK` |
| `429` / `502` / `504` | Upstream rate limit, failure, or timeout | `ERROR` |
| `500` | Unexpected internal error (fail closed) | `ERROR` |

## 4. Trust Boundaries
### System prompts
The injection guard skips `system` and `developer` messages. The application's developer writes them, and good system prompts often quote attacks ("refuse if asked to ignore your instructions"), so scanning them would block well-defended applications. They still go through **DLP**, because a trusted author can paste a secret or a customer's CPF by mistake.

`assistant` messages are inspected, because the client sends the whole conversation and can forge earlier turns.

**Consequence:** applications must never place end-user input or retrieved documents inside a `system` or `developer` message. Doing so bypasses the injection guard.

### Callers
`v0.1.0` does not authenticate callers or limit request rates. It assumes deployment **behind an API gateway** that does both, on a network where clients cannot reach the proxy directly. Without one, anyone who can connect can spend the configured API key's quota, and many small requests can exhaust the proxy despite the size limits.

### Upstream provider
The upstream URL comes only from configuration, never from a request, and redirects are not followed (SSRF). HTTPS is required except for the local machine. Provider error bodies are discarded, because they can echo prompts or keys.

## 5. Resource Limits (LLM10:2025)
The guards run on the event loop, so while one prompt is scanned every other request waits. The limits bound that time and the memory used.

| Limit | Default | Setting | Maximum |
| :--- | :--- | :--- | :--- |
| Request body | 1 MB (1,000,000 bytes) | `MAX_REQUEST_BYTES` | 10 MB |
| Prompt, all messages | 100,000 characters | `MAX_PROMPT_CHARS` | 1,000,000 |
| Upstream response | 1 MB, uncompressed | `MAX_RESPONSE_BYTES` | 10 MB |
| Upstream call | 30 seconds in total | `LLM_TIMEOUT_SECONDS` | 300 seconds |

- **Characters are counted after NFKC** (or before, if larger). One character can expand to 18, which would otherwise multiply the limit.
- **Compressed responses are never decompressed**, since a small one can expand enormously. The proxy asks for uncompressed data, and a provider that compresses anyway causes a `502`.
- **Settings have upper bounds**, so a configuration mistake cannot disable a limit.

## 6. Audit Log
Each line is a JSON object with `timestamp`, `request_id`, `decision`, `matched_rules`, `input_redactions`, `output_redactions`, `provider`, `model`, `status_code`, and `latency_ms`.

There is no field for prompt or output text. The remaining fields are validated against narrow formats, so a future bug that puts free text in one causes an error, not a leak. The model name is chosen by the client, so it is restricted in format and redacted before it is logged.

## 7. Key Architectural Trade-Offs
| Decision | Choice for `v0.1.0` | Trade-Off & Rationale |
| :--- | :--- | :--- |
| **Guard Mechanism** | Deterministic rules + checksums (CPF mod-11, Luhn) | Low latency, 100% reproducible in CI, no extra LLM cost. Cannot catch every semantic jailbreak—a future `v0.2.0` layer. |
| **Rule Weights** | Strong rules (5) block alone, weak rules (3) only in combination, at the default threshold of 5 | "Act as a pirate" is a normal request, but "act as an unrestricted AI" is not. An attack that uses only one weak signal passes. |
| **Normalization** | NFKC, invisible characters and accents removed, spaced letters rejoined, case folded | Defeats cheap obfuscation. Does not map look-alike letters from other alphabets. |
| **Failure Mode** | Fail-closed, including audit failures | A bug or a full disk stops traffic, but prevents silent security bypasses. |
| **Strict Schema** | Reject what is not inspected | Applications that need streaming, tools, or images are not supported yet. |
| **Default Upstream** | Local `MockLLMClient` | Enables anyone (and GitHub Actions CI) to run the full proxy and adversarial test suite with zero API keys or cost. |
| **Audit Storage** | Local JSONL file, or stdout (container default) | Simple and directly ingestible by SIEMs (Splunk, ELK, Sentinel) without a database. Rotation is left to external tools. |
| **Container** | Multi-stage `python:3.12-slim`, non-root user, code owned by root | No pip or ensurepip in the final image, and a compromised process cannot rewrite the app. The base still includes a shell, unlike a distroless image. |

## 8. Verification
- **Unit tests** check each component on its own.
- **The adversarial harness** replays attacks and benign prompts through the whole proxy, and checks every audit entry for leaked content. Known gaps are recorded as strict expected failures.
- **CI** runs on every push and pull request: Ruff, pytest, Gitleaks, Semgrep, Trivy, and a smoke test of the built Docker image. It has read-only permissions, and actions are pinned to commit SHAs.

## 9. Repository Structure
```text
llm-security-proxy/
├── .github/workflows/ci.yml      # Lint, tests, security scans, and image test
├── src/
│   └── llm_security_proxy/
│       ├── main.py               # FastAPI app, routes, and guard order
│       ├── config.py             # Pydantic settings (.env loader)
│       ├── schemas.py            # OpenAI-compatible request/response models
│       ├── limits.py             # Request body and prompt size limits
│       ├── errors.py             # OpenAI-style error responses
│       ├── audit.py              # Structured JSON audit logger
│       ├── guards/
│       │   ├── normalize.py      # Unicode normalization shared by the guards
│       │   ├── injection.py      # Prompt-injection detection guard
│       │   └── dlp.py            # PII, card, and secret redaction
│       └── clients/
│           ├── base.py           # Abstract LLM client interface
│           ├── mock.py           # Deterministic local Mock LLM
│           └── openai_compat.py  # Adapter for Gemini / Ollama / OpenAI
├── tests/
│   ├── conftest.py               # Isolates tests from local settings
│   ├── unit/
│   │   ├── test_core_proxy.py
│   │   ├── test_guards.py
│   │   ├── test_proxy_guards.py
│   │   ├── test_audit.py
│   │   └── test_openai_compat_client.py
│   └── adversarial/
│       ├── payloads.py           # Attack and benign dataset, by OWASP category
│       └── test_harness.py       # Replays the dataset through the full proxy
├── ARCHITECTURE.md
├── CLAUDE.md
├── README.md
├── LICENSE
├── Dockerfile
├── .dockerignore
├── .env.example
└── pyproject.toml
```
