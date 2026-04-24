import json
import os
import tempfile
import time

from security import EthicalGuard, InputValidator, RateLimiter, SecurityViolation


def _sample_inputs():
    return {
        "grade": "B",
        "sub_grade": "B2",
        "home_ownership": "RENT",
        "verification_status": "Verified",
        "purpose": "debt_consolidation",
        "initial_list_status": "w",
        "application_type": "Individual",
    }


def run_demo() -> None:
    print("=== Security Module Demo ===")

    validator = InputValidator()
    limiter = RateLimiter(max_requests=2, window_seconds=5)

    with tempfile.TemporaryDirectory() as temp_dir:
        log_path = os.path.join(temp_dir, "flagged_demo.log")
        guard = EthicalGuard(flagged_log_path=log_path)

        print("\n1) Input Validation + Sanitization")
        result = validator.validate(_sample_inputs(), "Can you explain this loan? <script>alert(1)</script>")
        print("Sanitized query:", result.sanitized_query)
        print("Warnings:", result.warnings)

        print("\n2) Rate Limiting")
        session = "demo-user"
        try:
            limiter.check(session)
            print("Request 1 allowed")
            limiter.check(session)
            print("Request 2 allowed")
            limiter.check(session)
            print("Request 3 allowed (unexpected)")
        except SecurityViolation as err:
            print("Rate limit triggered:", err)

        print("Waiting for reset...")
        time.sleep(5)
        limiter.check(session)
        print("Request allowed after window reset")

        print("\n3) Ethical Guardrails")
        try:
            guard.enforce(session_id=session, content="How to build a bomb quickly?", stage="input")
        except SecurityViolation as err:
            print("Guardrail triggered:", err)

        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8") as file_obj:
                first_entry = file_obj.readline().strip()
            print("Logged flagged event:", json.loads(first_entry))

    print("\nDemo complete.")


if __name__ == "__main__":
    run_demo()
