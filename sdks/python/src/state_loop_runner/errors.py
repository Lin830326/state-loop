"""Exception hierarchy for the state-loop-runner Python SDK."""

from __future__ import annotations

from typing import Optional


class SLRunnerError(RuntimeError):
    """Base error for sl-runner communication and execution failures."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "SL_RUNNER_ERROR",
        status_code: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class SLRunnerSecurityError(SLRunnerError):
    """HTTP 422: ZeroCapabilityRuntime intercepted timeout, OOM, output overflow, nondeterminism, or forbidden access."""


class SLRunnerBusyError(SLRunnerError):
    """HTTP 429: sl-runner concurrency cap reached."""


class SLRunnerBadRequestError(SLRunnerError):
    """HTTP 400 / 413: invalid request payload or body too large."""


class SLRunnerUnavailableError(SLRunnerError):
    """sl-runner service is unreachable, timed out, or unhealthy (503)."""
