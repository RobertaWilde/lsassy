"""Retry policy and error classification helpers.

The remote dump path has two very different kinds of failures:

* transient network / service failures (timeouts, resets, a dump file that is
  not available yet, ...), which are worth retrying with backoff;
* terminal failures (bad credentials, missing admin share access, unsupported
  dump/exec modules, invalid options, ...), which must be reported immediately
  and must never be retried.

This module keeps that decision in one place so callers can consistently
surface the reason of the failure.
"""

from __future__ import annotations

import errno
import random
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional


class ErrorType(str, Enum):
    """Whether an error is safe to retry."""

    RETRYABLE = "retryable"
    NON_RETRYABLE = "non_retryable"
    UNKNOWN = "unknown"


# Kept as aliases because a few integrations prefer the shorter spelling.
RETRYABLE = ErrorType.RETRYABLE
NON_RETRYABLE = ErrorType.NON_RETRYABLE
UNKNOWN = ErrorType.UNKNOWN


NON_RETRYABLE_PATTERNS = (
    # SMB / NTSTATUS authentication and authorization failures
    "status_logon_failure",
    "status_account_disabled",
    "status_account_locked_out",
    "status_password_expired",
    "status_password_must_change",
    "status_no_such_user",
    "status_access_denied",
    "status_network_access_denied",
    "status_bad_network_name",
    "status_privilege_not_held",
    "status_invalid_parameter",
    "status_invalid_handle",
    "status_object_name_invalid",
    # Kerberos
    "kdc_err_",
    "krb_ap_err_",
    "krb_err_",
    # Generic wording of the same failures
    "logon failure",
    "login failed",
    "authentication failed",
    "authentication failure",
    "authentication error",
    "auth failure",
    "invalid credentials",
    "invalid password",
    "access is denied",
    "access denied",
    "permission denied",
    "not authorized",
    "unauthorized",
    "insufficient access",
    "insufficient privileges",
    "can not access admin shares",
    "cannot access admin shares",
    "can't access admin shares",
    # Configuration / module errors
    "dump module",
    "module not found",
    "not implemented",
    "not supported",
    "incompatible options",
    "current dump constraints cannot be fulfilled",
    "prerequisites could not be processed",
    "missing ",
    "doesn't exist",
    "does not exist",
)


RETRYABLE_PATTERNS = (
    # Generic networking failures
    "timed out",
    "timeout",
    "time out",
    "temporarily unavailable",
    "try again",
    "connection reset",
    "connection aborted",
    "connection refused",
    "connection closed",
    "connection lost",
    "broken pipe",
    "network is unreachable",
    "network unreachable",
    "no route to host",
    "host is down",
    "host unreachable",
    "reset by peer",
    "eof occurred",
    "unexpected disconnection",
    "server busy",
    # SMB / NTSTATUS transient failures
    "status_io_timeout",
    "status_network_name_deleted",
    "status_user_session_deleted",
    "status_connection_reset",
    "status_connection_aborted",
    "status_connection_disconnected",
    "status_pipe_disconnected",
    "status_pipe_not_available",
    "status_sharing_violation",
    "status_file_lock_conflict",
    "status_insufficient_resources",
    "status_server_busy",
    "status_retry",
    "status_pending",
    "status_delete_pending",
    # Dump readiness failures: the command may still be running remotely
    "unable to open remote file",
    "unable to open lsass dump",
    "unable to dump lsass",
    "failed to dump lsass",
    "dump file not found",
    "lsass dump wasn't removed",
)


_NON_RETRYABLE_RE = re.compile(
    "|".join(re.escape(pattern) for pattern in NON_RETRYABLE_PATTERNS)
)
_RETRYABLE_RE = re.compile(
    "|".join(re.escape(pattern) for pattern in RETRYABLE_PATTERNS)
)


def _error_text(error: Any) -> str:
    if isinstance(error, Failure):
        parts = [error.reason, error.stage]
        if error.exception is not None:
            parts.append(str(error.exception))
        return " ".join(part for part in parts if part).lower()
    return str(error).lower()


def classify_error(
    error: Any, default: ErrorType = ErrorType.RETRYABLE
) -> ErrorType:
    """Classify an exception/message as retryable or terminal.

    ``default`` is used when the exception carries no recognizable signal.  It
    defaults to retryable because most unrecognized failures on this path are
    transport related, but callers can pass ``NON_RETRYABLE`` for stages where
    ambiguity means "user/config problem" (for example option validation).
    """
    if isinstance(error, ErrorType):
        return error
    if isinstance(error, Failure):
        return error.error_type

    if isinstance(error, (KeyboardInterrupt, SystemExit, GeneratorExit, MemoryError)):
        return ErrorType.NON_RETRYABLE

    text = _error_text(error)

    # Terminal signals win over transient ones.  For example an access-denied
    # error wrapped in a "connection error" message must not be retried.
    if _NON_RETRYABLE_RE.search(text):
        return ErrorType.NON_RETRYABLE
    if _RETRYABLE_RE.search(text):
        return ErrorType.RETRYABLE

    if isinstance(error, PermissionError):
        return ErrorType.NON_RETRYABLE
    if isinstance(error, FileNotFoundError):
        return ErrorType.NON_RETRYABLE
    if isinstance(error, (TimeoutError, ConnectionError, BrokenPipeError)):
        return ErrorType.RETRYABLE
    if isinstance(error, OSError):
        if error.errno in {
            errno.ETIMEDOUT,
            errno.ECONNRESET,
            errno.ECONNREFUSED,
            errno.ECONNABORTED,
            errno.EHOSTUNREACH,
            errno.ENETUNREACH,
            errno.EPIPE,
        }:
            return ErrorType.RETRYABLE
        return default

    return default


def is_retryable(error: Any, default: ErrorType = ErrorType.RETRYABLE) -> bool:
    """Shortcut for ``classify_error(...) == ErrorType.RETRYABLE``."""
    return classify_error(error, default) == ErrorType.RETRYABLE


should_retry = is_retryable


@dataclass
class Failure:
    """Structured description of a failed target operation."""

    stage: str
    reason: str
    error_type: ErrorType = ErrorType.UNKNOWN
    exception: Optional[BaseException] = None
    status_code: Optional[str] = None
    metadata: dict = field(default_factory=dict)

    def __post_init__(self):
        if isinstance(self.error_type, str):
            try:
                self.error_type = ErrorType(self.error_type)
            except ValueError:
                self.error_type = ErrorType.UNKNOWN

    @property
    def retryable(self) -> bool:
        return self.error_type == ErrorType.RETRYABLE

    @classmethod
    def from_exception(
        cls,
        stage: str,
        exception: BaseException,
        reason: Optional[str] = None,
        default: ErrorType = ErrorType.RETRYABLE,
    ) -> "Failure":
        status_code = None
        # impacket exposes a status code on some exceptions; keeping it makes
        # summaries easier to correlate with server-side logs.
        for attr in ("status", "status_code", "error_code"):
            value = getattr(exception, attr, None)
            if value:
                status_code = str(value)
                break
        return cls(
            stage=stage,
            reason=reason or str(exception) or type(exception).__name__,
            error_type=classify_error(exception, default),
            exception=exception,
            status_code=status_code,
        )

    def to_dict(self) -> dict:
        return {
            "stage": self.stage,
            "reason": self.reason,
            "error_type": self.error_type.value,
            "retryable": self.retryable,
            "status_code": self.status_code,
        }


@dataclass
class RetryPolicy:
    """Exponential backoff policy.

    ``max_attempts`` includes the initial try.  A value of 1 disables retries.
    """

    max_attempts: int = 3
    initial_delay: float = 1.0
    backoff: float = 2.0
    max_delay: float = 30.0
    jitter: float = 0.2

    def __post_init__(self):
        self.max_attempts = max(1, int(self.max_attempts))
        self.initial_delay = max(0.0, float(self.initial_delay))
        self.backoff = max(1.0, float(self.backoff))
        self.max_delay = max(self.initial_delay, float(self.max_delay))
        self.jitter = min(1.0, max(0.0, float(self.jitter)))

    @property
    def max_retries(self) -> int:
        return self.max_attempts - 1

    @classmethod
    def from_args(cls, args: Any) -> "RetryPolicy":
        """Build a policy from argparse arguments with backward-compatible defaults."""
        retries = getattr(args, "retries", None)
        if retries is None:
            retries = getattr(args, "max_retries", 2)
        retries = int(retries or 0)
        if getattr(args, "no_retry", False):
            retries = 0
        initial_delay = getattr(args, "retry_delay", 1.0)
        backoff = getattr(args, "retry_backoff", 2.0)
        max_delay = getattr(args, "retry_max_delay", 30.0)
        jitter = getattr(args, "retry_jitter", 0.2)
        return cls(
            max_attempts=retries + 1,
            initial_delay=float(initial_delay if initial_delay is not None else 1.0),
            backoff=float(backoff if backoff is not None else 2.0),
            max_delay=float(max_delay if max_delay is not None else 30.0),
            jitter=float(jitter if jitter is not None else 0.2),
        )

    def delay_for(self, retry_number: int) -> float:
        """Delay before retry number ``retry_number`` (1-based)."""
        if retry_number < 1:
            return 0.0
        delay = min(
            self.initial_delay * (self.backoff ** (retry_number - 1)),
            self.max_delay,
        )
        if self.jitter and delay:
            delay *= random.uniform(1.0 - self.jitter, 1.0 + self.jitter)
        return max(0.0, min(delay, self.max_delay))


# The name ``RetryConfig`` is a common alternative used by integrations.
RetryConfig = RetryPolicy


@dataclass
class RetryOutcome:
    """Result of a retried operation."""

    success: bool
    attempts: int = 1
    value: Any = None
    failure: Optional[Failure] = None
    retries: int = 0
    delays: list = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.success


def run_with_retry(
    attempt: Callable[[int], Any],
    policy: RetryPolicy,
    *,
    sleeper: Optional[Callable[[float], None]] = None,
    on_retry: Optional[Callable[[int, Failure, float], None]] = None,
    default_error_type: ErrorType = ErrorType.RETRYABLE,
) -> RetryOutcome:
    """Run ``attempt`` until it succeeds or a terminal/temporary error ends it.

    ``attempt`` must return a :class:`RetryOutcome`, a :class:`Failure`, or a
    truthy value.  Exceptions are classified with :func:`classify_error`.
    ``sleeper`` is injectable so tests can assert the backoff schedule without
    actually waiting.
    """
    sleep = sleeper or time.sleep
    last_failure: Optional[Failure] = None
    delays: list[float] = []

    for attempt_number in range(1, policy.max_attempts + 1):
        try:
            result = attempt(attempt_number)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:  # noqa: BLE001 - classified centrally
            result = Failure.from_exception(
                "attempt", exc, default=default_error_type
            )

        if isinstance(result, Failure):
            outcome = RetryOutcome(
                success=False,
                attempts=attempt_number,
                failure=result,
                retries=attempt_number - 1,
                delays=delays,
            )
        elif isinstance(result, RetryOutcome):
            outcome = result
            outcome.attempts = attempt_number
            outcome.retries = attempt_number - 1
            outcome.delays = delays
        elif hasattr(result, "success") and hasattr(result, "failure"):
            # Supports AttemptOutcome-like objects from higher layers without
            # introducing an import cycle.
            outcome = RetryOutcome(
                success=bool(result.success),
                attempts=attempt_number,
                value=result,
                failure=result.failure,
                retries=attempt_number - 1,
                delays=delays,
            )
        else:
            outcome = RetryOutcome(
                success=bool(result),
                attempts=attempt_number,
                value=result,
                retries=attempt_number - 1,
                delays=delays,
            )
            if not outcome.success:
                outcome.failure = Failure(
                    stage="attempt",
                    reason="operation returned a falsy result",
                    error_type=default_error_type,
                )

        if outcome.success:
            return outcome

        last_failure = outcome.failure
        # This is the critical behavior: terminal errors return immediately,
        # with their reason intact and no sleeping/retrying.
        if outcome.failure is not None and not outcome.failure.retryable:
            return outcome
        if attempt_number >= policy.max_attempts:
            return outcome

        delay = policy.delay_for(attempt_number)
        delays.append(delay)
        outcome.delays = delays
        if on_retry is not None:
            on_retry(attempt_number, outcome.failure, delay)
        sleep(delay)

    return RetryOutcome(
        success=False,
        attempts=policy.max_attempts,
        failure=last_failure,
        retries=max(0, policy.max_attempts - 1),
        delays=delays,
    )


# Friendly aliases for library users.
execute_with_retry = run_with_retry
retry_call = run_with_retry
run_with_retries = run_with_retry
