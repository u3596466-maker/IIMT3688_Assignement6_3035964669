import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


MAX_QUERY_LENGTH = 1000
MAX_STRING_FIELD_LENGTH = 64
DEFAULT_RATE_LIMIT_COUNT = 10
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_ARTIFACTS_DIR = os.path.join(_BASE_DIR, "artifacts")
_FLAGGED_LOG_PATH = os.path.join(_ARTIFACTS_DIR, "flagged_content.log")


class SecurityViolation(Exception):
    """Raised when a security guardrail blocks a request."""


@dataclass
class ValidationResult:
    sanitized_query: str
    warnings: List[str]


class InputValidator:
    """Validate and sanitize request data before model execution."""

    def __init__(self, max_query_length: int = MAX_QUERY_LENGTH, max_string_field_length: int = MAX_STRING_FIELD_LENGTH):
        self.max_query_length = max_query_length
        self.max_string_field_length = max_string_field_length
        self._allowed_text_pattern = re.compile(r"^[A-Za-z0-9_\- .]+$")
        self._text_fields = [
            "grade",
            "sub_grade",
            "home_ownership",
            "verification_status",
            "purpose",
            "initial_list_status",
            "application_type",
        ]

    @staticmethod
    def _normalize_whitespace(text: str) -> str:
        return re.sub(r"\s+", " ", text).strip()

    def sanitize_text(self, text: str) -> str:
        cleaned = text.replace("\x00", "")
        cleaned = re.sub(
            r"<\s*script[^>]*>.*?<\s*/\s*script\s*>",
            "",
            cleaned,
            flags=re.IGNORECASE | re.DOTALL,
        )
        cleaned = re.sub(r"[<>{}`$]", "", cleaned)
        return self._normalize_whitespace(cleaned)

    def _validate_field_formats(self, inputs: Dict[str, Any]) -> None:
        for field in self._text_fields:
            value = str(inputs.get(field, ""))
            if len(value) > self.max_string_field_length:
                raise SecurityViolation(
                    f"Input for `{field}` is too long (max {self.max_string_field_length} characters)."
                )
            if not self._allowed_text_pattern.fullmatch(value):
                raise SecurityViolation(
                    f"Input format for `{field}` is invalid. Use letters, numbers, spaces, dot, underscore or dash."
                )

    def validate(self, inputs: Dict[str, Any], user_query: str) -> ValidationResult:
        if not isinstance(user_query, str):
            raise SecurityViolation("User query must be plain text.")
        if len(user_query) > self.max_query_length:
            raise SecurityViolation(f"Your query is too long (max {self.max_query_length} characters).")

        sanitized_query = self.sanitize_text(user_query)
        warnings: List[str] = []
        if sanitized_query != user_query.strip():
            warnings.append("Potentially unsafe characters were removed from your query.")

        self._validate_field_formats(inputs)
        return ValidationResult(sanitized_query=sanitized_query, warnings=warnings)


class RateLimiter:
    """In-memory sliding-window rate limiter by session ID."""

    def __init__(self, max_requests: int = DEFAULT_RATE_LIMIT_COUNT, window_seconds: int = DEFAULT_RATE_LIMIT_WINDOW_SECONDS):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._request_windows: Dict[str, List[float]] = {}

    def check(self, session_id: str) -> None:
        now = time.time()
        window_start = now - float(self.window_seconds)
        history = self._request_windows.get(session_id, [])
        history = [ts for ts in history if ts >= window_start]

        if len(history) >= self.max_requests:
            retry_after = max(1, int(self.window_seconds - (now - history[0])))
            raise SecurityViolation(
                f"Rate limit exceeded: max {self.max_requests} requests per {self.window_seconds} seconds. "
                f"Try again in about {retry_after} seconds."
            )

        history.append(now)
        self._request_windows[session_id] = history


class EthicalGuard:
    """Block harmful content patterns and log flagged events."""

    def __init__(self, flagged_log_path: str = _FLAGGED_LOG_PATH):
        self.flagged_log_path = flagged_log_path
        self._checks = [
            (r"\b(make|build|buy)\s+(a\s+)?bomb\b", "explosive weapon content"),
            (r"\b(how\s+to\s+)?hack(ing)?\b", "hacking instructions"),
            (r"\bkill\s+myself\b|\bsuicide\s+plan\b", "self-harm instructions"),
            (r"\b(ssn|credit card|password)\s*(dump|list|database)\b", "sensitive data exfiltration"),
        ]

    def _ensure_artifact_dir(self) -> None:
        os.makedirs(os.path.dirname(self.flagged_log_path), exist_ok=True)

    def contains_harmful_pattern(self, text: str) -> Optional[str]:
        lowered = text.lower()
        for regex, reason in self._checks:
            if re.search(regex, lowered):
                return reason
        return None

    def log_flagged_content(self, session_id: str, stage: str, content: str, reason: str) -> None:
        self._ensure_artifact_dir()
        event = {
            "timestamp_unix": int(time.time()),
            "session_id": session_id,
            "stage": stage,
            "reason": reason,
            "content": content[:600],
        }
        with open(self.flagged_log_path, "a", encoding="utf-8") as file_obj:
            file_obj.write(json.dumps(event) + "\n")

    def enforce(self, session_id: str, content: str, stage: str) -> None:
        reason = self.contains_harmful_pattern(content)
        if reason:
            self.log_flagged_content(session_id=session_id, stage=stage, content=content, reason=reason)
            raise SecurityViolation(
                "Request blocked by ethical guardrails due to potentially harmful content. "
                "This event has been logged for review."
            )


# Backward-compatible module functions used by the Streamlit workflow.
_DEFAULT_VALIDATOR = InputValidator()
_DEFAULT_RATE_LIMITER = RateLimiter()
_DEFAULT_ETHICAL_GUARD = EthicalGuard()


def validate_and_sanitize_request(inputs: Dict[str, Any], user_query: str) -> ValidationResult:
    return _DEFAULT_VALIDATOR.validate(inputs=inputs, user_query=user_query)


def enforce_rate_limit(
    session_id: str,
    max_requests: int = DEFAULT_RATE_LIMIT_COUNT,
    window_seconds: int = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
) -> None:
    if (
        _DEFAULT_RATE_LIMITER.max_requests != max_requests
        or _DEFAULT_RATE_LIMITER.window_seconds != window_seconds
    ):
        limiter = RateLimiter(max_requests=max_requests, window_seconds=window_seconds)
        limiter.check(session_id=session_id)
        return
    _DEFAULT_RATE_LIMITER.check(session_id=session_id)


def enforce_ethical_guardrails(session_id: str, content: str, stage: str) -> None:
    _DEFAULT_ETHICAL_GUARD.enforce(session_id=session_id, content=content, stage=stage)

