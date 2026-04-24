# Loan Approval AI Dashboard - Security Deliverable

## 1) System Overview
This project is a Streamlit-based AI decision-support dashboard for loan approval prediction. A user enters structured loan features and optional free-text notes. The backend predicts approval likelihood using a local logistic regression model and optionally generates natural-language explanations through a CrewAI agent flow.

### Problem
AI-assisted systems are vulnerable to malformed input, abuse through repeated requests, and unsafe/harmful prompt content. The goal of this deliverable is to introduce practical security controls that are easy to understand and integrate into the existing app workflow.

### Workflow and Key Components
1. User submits loan form in `app.py`.
2. App calls `agent.run_secure_third_agent_workflow(...)`.
3. Security controls execute before model inference:
   - `InputValidator` validates and sanitizes request data.
   - `RateLimiter` enforces per-session request limits.
   - `EthicalGuard` blocks harmful content.
4. Model and explanation run (`agent.py`).
5. `EthicalGuard` runs again on generated output.
6. Results or security errors are shown to the user.

Core files:
- `security.py`: Security module with three required classes.
- `agent.py`: Secure workflow integration around model + agent execution.
- `app.py`: Streamlit UI and error/warning display.

## 2) Threat Model
The system assumes user input is untrusted and may be malicious.

### Threats in Scope
- **Input abuse:** overly long text, format-breaking strings, script-like payloads.
- **Denial/abuse by high frequency requests:** repeated submissions to degrade service.
- **Harmful prompt/output content:** requests for violence, hacking instructions, or sensitive-data exfiltration.
- **Unsafe content recirculation:** model output echoing harmful requests.

### Out of Scope
- Full adversarial model hardening.
- Network-layer protections (WAF, TLS termination, API gateway controls).
- Authentication/authorization framework for multi-user production deployment.

## 3) Security Measures Implemented

### InputValidator class
`InputValidator` performs request-level validation and sanitization:
- Enforces query length limit (`MAX_QUERY_LENGTH`, default 1000 chars).
- Enforces categorical field length limit (`MAX_STRING_FIELD_LENGTH`, default 64 chars).
- Validates text field format with allow-list regex.
- Sanitizes query text by removing control/script-like characters and normalizing whitespace.
- Returns `ValidationResult` (`sanitized_query`, `warnings`) with user-friendly error messages through `SecurityViolation`.

### RateLimiter class
`RateLimiter` uses an in-memory sliding window:
- Stores request timestamps by `session_id`.
- Enforces default policy: **10 requests per 60 seconds**.
- Raises clear retry guidance when exceeded.
- Automatically resets as old timestamps age out.

### EthicalGuard class
`EthicalGuard` applies pattern-based content filtering:
- Detects harmful patterns (weapon, hacking, self-harm instructions, sensitive data dump intent).
- Blocks flagged content using `SecurityViolation`.
- Logs all flagged content to `artifacts/flagged_content.log` with timestamp, session, stage, reason, and truncated content.
- Supports both **input-stage** and **output-stage** checks.

## 4) How to Use the Security Module

### In the Streamlit app
The app already uses the secure backend path:
- `app.py` -> `agent.run_secure_third_agent_workflow(...)`

Execution order:
1. `RateLimiter.check`
2. `InputValidator.validate`
3. `EthicalGuard.enforce` (input)
4. model + explanation execution
5. `EthicalGuard.enforce` (output)

### Run demo script
```bash
python demo.py
```
This demonstrates:
- query sanitization,
- rate-limit triggering + reset,
- harmful-content blocking + log capture.

### Run tests
```bash
python -m unittest test_security.py
```
Tests cover:
- valid/invalid input behavior,
- rate-limit block and time-window reset,
- ethical guard blocking and logging.

## 5) Limitations and Future Improvements
- **In-memory rate limiting only:** current limiter is process-local; production should use Redis/DB shared counters.
- **Regex-based moderation:** fast and transparent but can produce false positives/negatives; semantic moderation models can improve coverage.
- **No identity/auth integration:** per-session IDs are UI-session based; stronger user identity and API keys are recommended in deployed systems.
- **Local logging only:** flagged logs are on local disk; production should use centralized secure logging, retention, and access controls.
- **No adaptive policy engine:** thresholds and patterns are static; future work can add configurable policies and severity tiers.

