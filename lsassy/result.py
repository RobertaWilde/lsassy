"""Structured results and partial-success summary helpers."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Optional

from lsassy.retry import ErrorType, Failure


@dataclass
class AttemptOutcome:
    """Outcome of a single (possibly retried) target attempt."""

    success: bool
    failure: Optional[Failure] = None
    credentials: list = field(default_factory=list, repr=False)
    tickets: list = field(default_factory=list, repr=False)
    masterkeys: list = field(default_factory=list, repr=False)
    partial: bool = False

    @property
    def credentials_count(self) -> int:
        return len(self.credentials)

    @property
    def tickets_count(self) -> int:
        return len(self.tickets)

    @property
    def masterkeys_count(self) -> int:
        return len(self.masterkeys)


@dataclass
class TargetResult:
    """Final result for one target."""

    target: str
    success: bool = False
    attempts: int = 0
    retries: int = 0
    duration: float = 0.0
    failure: Optional[Failure] = None
    credentials_count: int = 0
    tickets_count: int = 0
    masterkeys_count: int = 0
    # True when the host yielded credentials but a later, non-fatal stage
    # reported a problem (currently used for output/cleanup warnings).
    partial: bool = False
    credentials: list = field(default_factory=list, repr=False)
    tickets: list = field(default_factory=list, repr=False)
    masterkeys: list = field(default_factory=list, repr=False)
    delays: list = field(default_factory=list)

    def __bool__(self) -> bool:
        # Preserve the old ``Lsassy.run()`` truthiness contract.
        return self.success

    @property
    def stage(self) -> str:
        return self.failure.stage if self.failure else ""

    @property
    def reason(self) -> str:
        return self.failure.reason if self.failure else ""

    @property
    def retryable(self) -> bool:
        return bool(self.failure and self.failure.retryable)

    @property
    def error_type(self) -> str:
        return self.failure.error_type.value if self.failure else ""

    @classmethod
    def from_outcome(
        cls,
        target: str,
        outcome: AttemptOutcome,
        attempts: int,
        retries: int,
        duration: float,
        delays: Optional[list] = None,
        partial: bool = False,
    ) -> "TargetResult":
        return cls(
            target=target,
            success=outcome.success,
            attempts=attempts,
            retries=retries,
            duration=duration,
            failure=outcome.failure,
            credentials_count=outcome.credentials_count,
            tickets_count=outcome.tickets_count,
            masterkeys_count=outcome.masterkeys_count,
            partial=partial,
            credentials=outcome.credentials,
            tickets=outcome.tickets,
            masterkeys=outcome.masterkeys,
            delays=list(delays or []),
        )

    def to_dict(self) -> dict:
        result = {
            "target": self.target,
            "success": self.success,
            "attempts": self.attempts,
            "retries": self.retries,
            "duration": round(self.duration, 3),
            "partial": self.partial,
            "stage": self.stage,
            "reason": self.reason,
            "error_type": self.error_type,
            "retryable": self.retryable,
            "credentials": self.credentials_count,
            "tickets": self.tickets_count,
            "masterkeys": self.masterkeys_count,
        }
        if self.delays:
            result["retry_delays"] = [round(delay, 3) for delay in self.delays]
        if self.failure and self.failure.status_code:
            result["status_code"] = self.failure.status_code
        return result

    def summary_line(self) -> str:
        if self.success:
            line = "[+] {}: success ({} attempt(s), {} credential(s))".format(
                self.target, self.attempts, self.credentials_count
            )
            if self.partial and self.failure:
                line += " [partial: {}]".format(self.failure.reason)
            return line
        error_type = self.failure.error_type.value if self.failure else "unknown"
        stage = self.failure.stage if self.failure else "unknown"
        reason = self.failure.reason if self.failure else "unknown error"
        return "[-] {}: failed [{}] stage={} attempts={} reason={}".format(
            self.target,
            error_type,
            stage,
            self.attempts,
            reason,
        )


@dataclass
class ResultSummary:
    """Aggregate of all target results, including partial success."""

    results: list = field(default_factory=list)

    def add(self, result: TargetResult) -> None:
        self.results.append(result)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def succeeded(self) -> int:
        return sum(1 for result in self.results if result.success)

    @property
    def failed(self) -> int:
        return sum(1 for result in self.results if not result.success)

    @property
    def partial_success(self) -> bool:
        """True when the overall run has both successful and failed hosts."""
        return self.succeeded > 0 and self.failed > 0

    @property
    def partial_targets(self) -> int:
        return sum(1 for result in self.results if result.partial)

    @property
    def attempts(self) -> int:
        return sum(result.attempts for result in self.results)

    @property
    def retries(self) -> int:
        return sum(result.retries for result in self.results)

    @property
    def credentials_total(self) -> int:
        return sum(result.credentials_count for result in self.results)

    @property
    def tickets_total(self) -> int:
        return sum(result.tickets_count for result in self.results)

    @property
    def masterkeys_total(self) -> int:
        return sum(result.masterkeys_count for result in self.results)

    @property
    def retryable_failures(self) -> int:
        return sum(
            1 for result in self.results if not result.success and result.retryable
        )

    @property
    def non_retryable_failures(self) -> int:
        return sum(
            1
            for result in self.results
            if not result.success
            and result.failure is not None
            and result.failure.error_type == ErrorType.NON_RETRYABLE
        )

    @property
    def success_rate(self) -> float:
        if self.total == 0:
            return 0.0
        return self.succeeded / self.total

    def failure_reasons(self) -> list:
        counts = Counter()
        details = defaultdict(list)
        for result in self.results:
            if result.success or result.failure is None:
                continue
            key = (
                result.failure.error_type.value,
                result.failure.stage,
                result.failure.reason,
            )
            counts[key] += 1
            details[key].append(result.target)
        reasons = []
        for (error_type, stage, reason), count in sorted(
            counts.items(), key=lambda item: (-item[1], item[0][1], item[0][2])
        ):
            reasons.append(
                {
                    "error_type": error_type,
                    "stage": stage,
                    "reason": reason,
                    "count": count,
                    "targets": details[(error_type, stage, reason)],
                }
            )
        return reasons

    def to_dict(self, include_results: bool = True) -> dict:
        result = {
            "total": self.total,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "partial_success": self.partial_success,
            "partial_targets": self.partial_targets,
            "success_rate": round(self.success_rate, 4),
            "attempts": self.attempts,
            "retries": self.retries,
            "credentials_total": self.credentials_total,
            "tickets_total": self.tickets_total,
            "masterkeys_total": self.masterkeys_total,
            "retryable_failures": self.retryable_failures,
            "non_retryable_failures": self.non_retryable_failures,
            "failure_reasons": self.failure_reasons(),
        }
        if include_results:
            result["results"] = [entry.to_dict() for entry in self.results]
        return result

    def to_json(self, include_results: bool = True) -> str:
        return json.dumps(
            self.to_dict(include_results=include_results),
            ensure_ascii=False,
            sort_keys=False,
        )

    def format_text(self) -> str:
        """Human readable multi-line summary."""
        lines = [
            "Summary: {}/{} targets succeeded ({:.1f}%), {} failed, "
            "{} retried, {} partial".format(
                self.succeeded,
                self.total,
                self.success_rate * 100,
                self.failed,
                self.retries,
                self.partial_targets,
            )
        ]
        if self.credentials_total:
            lines.append(
                "Credentials: {} from {} successful target(s)".format(
                    self.credentials_total, self.succeeded
                )
            )
        if self.partial_success:
            lines.append(
                "Partial success: credentials from {} target(s) were preserved "
                "even though {} target(s) failed.".format(self.succeeded, self.failed)
            )
        if self.failed:
            lines.append("Failure reasons:")
            for reason in self.failure_reasons():
                max_attempts = max(
                    (
                        result.attempts
                        for result in self.results
                        if result.failure is not None
                        and result.failure.reason == reason["reason"]
                    ),
                    default=1,
                )
                lines.append(
                    "  {} x {} stage={} (max {} attempt(s)): {}".format(
                        reason["count"],
                        reason["error_type"],
                        reason["stage"],
                        max_attempts,
                        reason["reason"],
                    )
                )
        return "\n".join(lines)
