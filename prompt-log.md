# Prompt Log (AI-assisted development process)

## Goal
Build a runnable Streamlit dashboard (`app.py`) that:
- Accepts user input
- Calls a local `agent.py` module
- Displays the agent’s output in the dashboard

## Development Steps
1. **Project inspection**
   - Checked the assignment folder for the dataset (`lending_club_loan_data.csv`).
   - Inspected the CSV structure to identify usable features and the approval label.

2. **Dependency setup**
   - Installed required packages (`streamlit`, `crewai`, and ML libraries).
   - Added a `requirements.txt` so the app is reproducible.

3. **Local CrewAI + regression design (`agent.py`)**
   - Implemented three agents conceptually:
     - Data cleaning/parser agent (deterministic feature engineering)
     - Regression training agent (logistic regression classification)
     - Explanation agent (DeepSeek-based if configured; deterministic fallback otherwise)
   - Added an artifact cache (`artifacts/`) so training runs only when needed.

4. **Dashboard implementation (`app.py`)**
   - Created a clean Streamlit layout:
     - Title + description
     - Sidebar configuration
     - Main input form
     - Tabs for prediction, explanation, and top factors
   - Added UX features:
     - Spinners/status updates
     - Validation + friendly error messages
     - Error details expander for debugging

5. **Model interaction + UX**
   - Added user free-text notes to steer the explanation.
   - Added threshold and explanation style configuration.
   - Ensured the app behaves sensibly without DeepSeek API credentials.

## Notes
- DeepSeek is optional: the system runs with a deterministic explanation if no API key is configured.
- No secrets are hard-coded in the repository.

## Security Implementation Addendum
6. **Security module design (`security.py`)**
   - Implemented three required classes:
     - `InputValidator`
     - `RateLimiter`
     - `EthicalGuard`
   - Added a common `SecurityViolation` exception and `ValidationResult` dataclass for clear app-level handling.
   - Preserved backward-compatible function wrappers so existing backend integration remained stable.

7. **Secure workflow integration (`agent.py` + `app.py`)**
   - Added `run_secure_third_agent_workflow(...)` to enforce controls before/after model execution.
   - Integrated checks in sequence: rate limit -> validation/sanitization -> ethical input filter -> model run -> ethical output filter.
   - Updated Streamlit UI to show explicit security feedback (violations and sanitization warnings).

8. **Demonstration script (`demo.py`)**
   - Added a standalone script to demonstrate:
     - sanitization behavior,
     - rate limit trigger and reset,
     - ethical guard blocking and flagged-log output.

9. **Test coverage (`test_security.py`)**
   - Wrote basic unit tests for each security component:
     - `InputValidator`: valid case + failure cases.
     - `RateLimiter`: block on threshold + reset after window.
     - `EthicalGuard`: harmful content blocked + event logged.

10. **Security documentation update (`README.md`)**
   - Expanded documentation with:
     - system overview,
     - threat model,
     - implementation details,
     - usage instructions,
     - limitations and improvement paths.

