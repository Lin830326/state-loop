"""Asynchronous HTTP / UDS client for state-loop ZeroCapabilityRuntime Runner."""

from __future__ import annotations

from typing import Any, Mapping, Optional, Sequence

import httpx

from .errors import SLRunnerUnavailableError
from .models import (
    ExecuteResult,
    RegressionCase,
    RegressResult,
    RunnerHealth,
    SLRunnerConfig,
    build_execute_body,
    build_regress_body,
    parse_execute_response,
    parse_health_response,
    parse_regress_response,
    resolve_client_kwargs,
)


class AsyncSLRunnerClient:
    """Asynchronous client communicating with `sl-runner` over HTTP or Unix Domain Socket."""

    def __init__(
        self,
        config: Optional[SLRunnerConfig] = None,
        *,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._cfg = config or SLRunnerConfig()
        self._transport = transport
        self._client: Optional[httpx.AsyncClient] = None

    def _build_client(self) -> httpx.AsyncClient:
        kwargs = resolve_client_kwargs(self._cfg, transport=self._transport, is_async=True)
        return httpx.AsyncClient(**kwargs)

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json: Optional[dict[str, Any]] = None,
    ) -> httpx.Response:
        if self._client is not None:
            return await self._client.request(method, path, json=json)
        async with self._build_client() as client:
            return await client.request(method, path, json=json)

    async def __aenter__(self) -> "AsyncSLRunnerClient":
        if self._client is None:
            self._client = self._build_client()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying async connection pool if entered as a context manager."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def health(self) -> RunnerHealth:
        """Verify sl-runner reachability and active Node Permission Model."""
        try:
            resp = await self._request("GET", "/health")
        except httpx.HTTPError as exc:
            raise SLRunnerUnavailableError(
                f"sl-runner health check failed: {exc}",
                code="SL_RUNNER_UNAVAILABLE",
            ) from exc
        return parse_health_response(resp)

    async def execute(
        self,
        source_code: str,
        state: Any,
        params: Optional[Mapping[str, Any]] = None,
        *,
        available_actions: Optional[Mapping[str, str]] = None,
        limits: Optional[Mapping[str, Any]] = None,
    ) -> ExecuteResult:
        """Execute a deterministic pure JS transform inside the isolated runner."""
        body = build_execute_body(
            self._cfg,
            source_code=source_code,
            state=state,
            params=params,
            available_actions=available_actions,
            limits=limits,
        )
        try:
            resp = await self._request("POST", "/v1/execute", json=body)
        except httpx.HTTPError as exc:
            raise SLRunnerUnavailableError(
                f"sl-runner execute failed: {exc}",
                code="SL_RUNNER_UNAVAILABLE",
            ) from exc
        return parse_execute_response(resp)

    async def regress(
        self,
        source_code: str,
        cases: Sequence[RegressionCase],
        *,
        available_actions: Optional[Mapping[str, str]] = None,
        limits: Optional[Mapping[str, Any]] = None,
        include_actual_states: bool = False,
    ) -> RegressResult:
        """Run isolated regression verification against multiple before/expected_after samples."""
        body = build_regress_body(
            self._cfg,
            source_code=source_code,
            cases=cases,
            available_actions=available_actions,
            limits=limits,
            include_actual_states=include_actual_states,
        )
        try:
            resp = await self._request("POST", "/v1/regress", json=body)
        except httpx.HTTPError as exc:
            raise SLRunnerUnavailableError(
                f"sl-runner regress failed: {exc}",
                code="SL_RUNNER_UNAVAILABLE",
            ) from exc
        return parse_regress_response(resp)
