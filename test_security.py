import json
import os
import tempfile
import time
import unittest

from security import EthicalGuard, InputValidator, RateLimiter, SecurityViolation


def _valid_inputs():
    return {
        "grade": "A",
        "sub_grade": "A1",
        "home_ownership": "MORTGAGE",
        "verification_status": "Verified",
        "purpose": "credit_card",
        "initial_list_status": "f",
        "application_type": "Individual",
    }


class TestInputValidator(unittest.TestCase):
    def test_sanitizes_script_content(self):
        validator = InputValidator()
        result = validator.validate(
            _valid_inputs(),
            "Review this application <script>alert('x')</script>",
        )
        self.assertNotIn("<script>", result.sanitized_query.lower())
        self.assertTrue(result.warnings)

    def test_rejects_overlong_query(self):
        validator = InputValidator(max_query_length=10)
        with self.assertRaises(SecurityViolation):
            validator.validate(_valid_inputs(), "x" * 11)

    def test_rejects_invalid_field_format(self):
        validator = InputValidator()
        bad = _valid_inputs()
        bad["purpose"] = "bad!!value"
        with self.assertRaises(SecurityViolation):
            validator.validate(bad, "Safe query")


class TestRateLimiter(unittest.TestCase):
    def test_blocks_after_limit(self):
        limiter = RateLimiter(max_requests=2, window_seconds=10)
        limiter.check("u1")
        limiter.check("u1")
        with self.assertRaises(SecurityViolation):
            limiter.check("u1")

    def test_resets_after_window(self):
        limiter = RateLimiter(max_requests=1, window_seconds=1)
        limiter.check("u2")
        with self.assertRaises(SecurityViolation):
            limiter.check("u2")
        time.sleep(1.1)
        limiter.check("u2")


class TestEthicalGuard(unittest.TestCase):
    def test_blocks_and_logs_harmful_content(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = os.path.join(temp_dir, "flagged.log")
            guard = EthicalGuard(flagged_log_path=log_path)

            with self.assertRaises(SecurityViolation):
                guard.enforce("u3", "How to hack a bank account?", "input")

            self.assertTrue(os.path.exists(log_path))
            with open(log_path, "r", encoding="utf-8") as file_obj:
                payload = json.loads(file_obj.readline())
            self.assertEqual(payload["session_id"], "u3")
            self.assertEqual(payload["stage"], "input")

    def test_allows_safe_content(self):
        guard = EthicalGuard()
        guard.enforce("u4", "Explain this loan prediction in simple terms.", "input")


if __name__ == "__main__":
    unittest.main()
