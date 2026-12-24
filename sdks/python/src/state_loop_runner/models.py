"""Data models, digest helpers, and shared request/response codec for state-loop-runner."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence

import httpx

from .errors import (
    SLRunnerBadRequestError,
    SLRunnerBusyError,
    SLRunnerError,
    SLRunnerSecurityError,
    SLRunnerUnavailableError,
)

log = logging.getLogger("state_loop_runner")

_UNSET: Any = object()


def compute_code_digest(source_code: str) -> str:
    """Compute SHA-256 hex digest matching Node `computeCodeDigest(sourceCode)`."""
    if not isinstance(source_code, str) or not source_code.strip():
        raise ValueError("source_code must be a non-empty string")
    return hashlib.sha256(source_code.encode("utf-8")).hexdigest()


def verify_code_digest(source_code: str, expected_digest: str) -> bool:
    """Constant-time verification of `source_code` against an expected SHA-256 hex digest."""
    if not isinstance(expected_digest, str) or not expected_digest:
        return False
    actual = compute_code_digest(source_code)
    return hmac.compare_digest(actual.lower(), expected_digest.strip().lower())


@dataclass(frozen=True)
class SLRunnerConfig:
    """Connection and execution ceiling configuration for sl-runner."""

    base_url: str = "http://127.0.0.1:8787"
    socket_path: Optional[str] = None
    connect_timeout_s: float = 2.0
    request_timeout_s: float = 15.0
    default_timeout_ms: int = 5000
    default_max_memory_mb: int = 128
    default_max_output_bytes: int = 10 * 1024 * 1024
    # Bearer token; repr=False keeps it out of logs and tracebacks.
    auth_token: Optional[str] = field(
        default_factory=lambda: os.environ.get("SL_RUNNER_AUTH_TOKEN"),
        repr=False,
    )


@dataclass(frozen=True)
class RunnerHealth:
    """Parsed `/health` response payload."""

    ok: bool
    service: str
    permission_model_enforced: bool
    max_concurrency: int
    active_executions: int
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ExecuteResult:
    """Parsed `/v1/execute` response payload."""

    next_state: Any
    duration_ms: float
    output_bytes: int
    code_digest: str
    normalized_hash: str
    diff_paths: tuple[str, ...]
    diff_signature: str


@dataclass(frozen=True)
class RegressionCase:
    """Single regression case sent to `/v1/regress`."""

    case_id: str
    before_state: Any
    params: dict[str, Any] = field(default_factory=dict)
    expected_after_state: Any = _UNSET


@dataclass(frozen=True)
class RegressionCaseResult:
    """Single case outcome returned from `/v1/regress`."""

    case_id: str
    matched: bool
    duration_ms: float = 0.0
    output_bytes: int = 0
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    actual_after_state: Any = _UNSET


@dataclass(frozen=True)
class RegressResult:
    """Parsed `/v1/regress` batch outcome."""

    ok: bool
    code_digest: str
    normalized_hash: str
    passed_count: int
    total_count: int
    results: tuple[RegressionCaseResult, ...]
    failure_case_id: Optional[str] = None
    failure_code: Optional[str] = None
    failure_reason: Optional[str] = None


def resolve_client_kwargs(
    cfg: SLRunnerConfig,
    *,
    transport: Optional[Any],
    is_async: bool,
) -> dict[str, Any]:
    """Build keyword arguments shared by `httpx.Client` and `httpx.AsyncClient`."""
    timeout = httpx.Timeout(
        timeout=cfg.request_timeout_s,
        connect=cfg.connect_timeout_s,
    )
    token = (cfg.auth_token or "").strip()
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if transport is not None:
        return {
            "base_url": cfg.base_url.rstrip("/"),
            "transport": transport,
            "timeout": timeout,
            "headers": headers,
        }
    if cfg.socket_path:
        uds_transport = (
            httpx.AsyncHTTPTransport(uds=cfg.socket_path)
            if is_async
            else httpx.HTTPTransport(uds=cfg.socket_path)
        )
        return {
            "base_url": "http://sl-runner.local",
            "transport": uds_transport,
            "timeout": timeout,
            "headers": headers,
        }
    return {
        "base_url": cfg.base_url.rstrip("/"),
        "timeout": timeout,
        "headers": headers,
    }


def merge_limits(cfg: SLRunnerConfig, limits: Optional[Mapping[str, Any]]) -> dict[str, int]:
    """Merge per-call resource caps with config defaults."""
    merged = {
        "timeoutMs": int(cfg.default_timeout_ms),
        "maxMemoryMb": int(cfg.default_max_memory_mb),
        "maxOutputBytes": int(cfg.default_max_output_bytes),
    }
    if limits:
        for key in ("timeoutMs", "maxMemoryMb", "maxOutputBytes"):
            if key in limits and limits[key] is not None:
                merged[key] = int(limits[key])
    return merged


def build_execute_body(
    cfg: SLRunnerConfig,
    *,
    source_code: str,
    state: Any,
    params: Optional[Mapping[str, Any]],
    available_actions: Optional[Mapping[str, str]],
    limits: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    """Validate and serialize `/v1/execute` request payload."""
    if not isinstance(source_code, str) or not source_code.strip():
        raise ValueError("source_code must be a non-empty string")
    return {
        "sourceCode": source_code,
        "state": state,
        "params": dict(params or {}),
        "availableActions": dict(available_actions or {}),
        "limits": merge_limits(cfg, limits),
    }


def build_regress_body(
    cfg: SLRunnerConfig,
    *,
    source_code: str,
    cases: Sequence[RegressionCase],
    available_actions: Optional[Mapping[str, str]],
    limits: Optional[Mapping[str, Any]],
    include_actual_states: bool,
) -> dict[str, Any]:
    """Validate and serialize `/v1/regress` request payload."""
    if not isinstance(source_code, str) or not source_code.strip():
        raise ValueError("source_code must be a non-empty string")
    if not cases:
        raise ValueError("cases must be a non-empty sequence")
    cases_payload: list[dict[str, Any]] = []
    for case in cases:
        item: dict[str, Any] = {
            "caseId": case.case_id,
            "beforeState": case.before_state,
            "params": dict(case.params),
        }
        if case.expected_after_state is not _UNSET:
            item["expectedAfterState"] = case.expected_after_state
        cases_payload.append(item)
    return {
        "sourceCode": source_code,
        "availableActions": dict(available_actions or {}),
        "limits": merge_limits(cfg, limits),
        "includeActualStates": bool(include_actual_states),
        "cases": cases_payload,
    }


def decode_json_body(resp: httpx.Response) -> dict[str, Any]:
    """Safely parse JSON object responses from sl-runner."""
    try:
        data = resp.json()
    except ValueError as exc:
        raise SLRunnerError(
            f"sl-runner returned non-JSON response (HTTP {resp.status_code})",
            code="SL_RUNNER_INVALID_JSON",
            status_code=resp.status_code,
        ) from exc
    if not isinstance(data, dict):
        raise SLRunnerError(
            f"sl-runner response must be a JSON object (HTTP {resp.status_code})",
            code="SL_RUNNER_INVALID_RESPONSE",
            status_code=resp.status_code,
        )
    return data


def raise_for_error_response(resp: httpx.Response, *, endpoint: str) -> None:
    """Translate HTTP 4xx/5xx sl-runner responses into typed SDK exceptions without logging payloads."""
    data = decode_json_body(resp)
    err = data.get("error") if isinstance(data.get("error"), dict) else {}
    code = str(err.get("code") or f"HTTP_{resp.status_code}")
    message = str(err.get("message") or f"sl-runner error on {endpoint} (HTTP {resp.status_code})")

    if resp.status_code == 422:
        log.warning(
            "sl-runner security interception on %s: code=%s message=%s",
            endpoint,
            code,
            message,
        )
        raise SLRunnerSecurityError(message, code=code, status_code=422)
    if resp.status_code == 429:
        log.warning("sl-runner concurrency limit hit on %s: code=%s", endpoint, code)
        raise SLRunnerBusyError(message, code=code, status_code=429)
    if resp.status_code in (400, 413):
        raise SLRunnerBadRequestError(message, code=code, status_code=resp.status_code)
    if resp.status_code >= 500:
        raise SLRunnerUnavailableError(message, code=code, status_code=resp.status_code)
    raise SLRunnerError(message, code=code, status_code=resp.status_code)


def parse_health_response(resp: httpx.Response) -> RunnerHealth:
    """Validate and convert `/health` HTTP response into `RunnerHealth`."""
    data = decode_json_body(resp)
    perm = data.get("permissionModel") if isinstance(data.get("permissionModel"), dict) else {}
    enforced = bool(perm.get("enforced", False))
    limits = data.get("limits") if isinstance(data.get("limits"), dict) else {}

    if resp.status_code != 200 or not bool(data.get("ok")) or not enforced:
        err = data.get("error") if isinstance(data.get("error"), dict) else {}
        code = str(err.get("code") or "SL_RUNNER_UNHEALTHY")
        msg = str(err.get("message") or "sl-runner permission model is not enforced or unhealthy")
        raise SLRunnerUnavailableError(msg, code=code, status_code=resp.status_code)

    return RunnerHealth(
        ok=True,
        service=str(data.get("service") or "sl-runner"),
        permission_model_enforced=enforced,
        max_concurrency=int(limits.get("maxConcurrency") or 1),
        active_executions=int(limits.get("activeExecutions") or 0),
        raw=data,
    )


def parse_execute_response(resp: httpx.Response) -> ExecuteResult:
    """Validate and convert `/v1/execute` HTTP response into `ExecuteResult`."""
    if resp.status_code != 200:
        raise_for_error_response(resp, endpoint="/v1/execute")

    data = decode_json_body(resp)
    if not bool(data.get("ok")):
        raise SLRunnerSecurityError(
            "sl-runner execution reported ok=false",
            code="SL_RUNNER_EXECUTION_FAILED",
            status_code=200,
        )

    return ExecuteResult(
        next_state=data.get("nextState"),
        duration_ms=float(data.get("durationMs") or 0.0),
        output_bytes=int(data.get("outputBytes") or 0),
        code_digest=str(data.get("codeDigest") or ""),
        normalized_hash=str(data.get("normalizedHash") or ""),
        diff_paths=tuple(str(p) for p in (data.get("diffPaths") or ())),
        diff_signature=str(data.get("diffSignature") or ""),
    )


def parse_regress_response(resp: httpx.Response) -> RegressResult:
    """Validate and convert `/v1/regress` HTTP response into `RegressResult`."""
    if resp.status_code != 200:
        raise_for_error_response(resp, endpoint="/v1/regress")

    data = decode_json_body(resp)
    raw_results = data.get("results") or ()
    parsed_results = tuple(
        RegressionCaseResult(
            case_id=str(item.get("caseId") or ""),
            matched=bool(item.get("matched")),
            duration_ms=float(item.get("durationMs") or 0.0),
            output_bytes=int(item.get("outputBytes") or 0),
            error_code=item.get("errorCode"),
            error_message=item.get("errorMessage"),
            actual_after_state=item.get("actualAfterState", _UNSET),
        )
        for item in raw_results
        if isinstance(item, dict)
    )
    return RegressResult(
        ok=bool(data.get("ok")),
        code_digest=str(data.get("codeDigest") or ""),
        normalized_hash=str(data.get("normalizedHash") or ""),
        passed_count=int(data.get("passedCount") or 0),
        total_count=int(data.get("totalCount") or 0),
        results=parsed_results,
        failure_case_id=data.get("failureCaseId"),
        failure_code=data.get("failureCode"),
        failure_reason=data.get("failureReason"),
    )
