"""Unit and optional live Docker smoke tests for state-loop-runner Python SDK."""

from __future__ import annotations

import logging
import os
import subprocess
import time
from typing import Any
from urllib.request import urlopen

import httpx
import pytest

from state_loop_runner import (
    AsyncSLRunnerClient,
    RegressionCase,
    SLRunnerBadRequestError,
    SLRunnerBusyError,
    SLRunnerClient,
    SLRunnerConfig,
    SLRunnerSecurityError,
    SLRunnerUnavailableError,
    compute_code_digest,
    verify_code_digest,
)


def _mock_transport(handler: Any) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


def test_digest_helpers() -> None:
    code = "(state, params) => ({ count: state.count + params.delta })"
    digest = compute_code_digest(code)
    assert len(digest) == 64
    assert verify_code_digest(code, digest) is True
    assert verify_code_digest(code, digest.upper()) is True
    assert verify_code_digest(code + " ", digest) is False
    assert verify_code_digest(code, "") is False
    with pytest.raises(ValueError):
        compute_code_digest("   ")


def test_sync_client_context_manager_health_execute_regress() -> None:
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/health":
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "service": "sl-runner",
                    "permissionModel": {"enforced": True},
                    "maxConcurrency": 4,
                    "activeExecutions": 1,
                    "limits": {"maxBodyBytes": 12582912},
                },
            )
        if request.url.path == "/v1/execute":
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "nextState": {"count": 12},
                    "durationMs": 4.5,
                    "outputBytes": 12,
                    "codeDigest": "abc123",
                    "normalizedHash": "norm123",
                    "diffPaths": ["count"],
                    "diffSignature": "count",
                },
            )
        return httpx.Response(
            200,
            json={
                "ok": True,
                "codeDigest": "abc123",
                "normalizedHash": "norm123",
                "passedCount": 1,
                "totalCount": 1,
                "results": [
                    {
                        "caseId": "c1",
                        "matched": True,
                        "durationMs": 2.0,
                        "outputBytes": 12,
                        "actualAfterState": {"count": 12},
                    }
                ],
            },
        )

    with SLRunnerClient(
        SLRunnerConfig(base_url="http://mock.local"),
        transport=_mock_transport(handler),
    ) as client:
        h = client.health()
        assert h.permission_model_enforced is True
        assert h.max_concurrency == 4
        assert h.active_executions == 1
        ex = client.execute("(s) => s", {"count": 10}, {"delta": 2})
        assert ex.next_state == {"count": 12}
        assert ex.diff_paths == ("count",)
        reg = client.regress(
            "(s) => s",
            [RegressionCase("c1", {"count": 10}, {"delta": 2}, {"count": 12})],
            include_actual_states=True,
        )
        assert reg.ok is True
        assert reg.passed_count == 1
        assert reg.results[0].actual_after_state == {"count": 12}

    assert calls == [("GET", "/health"), ("POST", "/v1/execute"), ("POST", "/v1/regress")]


def test_sync_client_error_mapping_and_safe_logging(caplog: pytest.LogCaptureFixture) -> None:
    private_marker = "CONFIDENTIAL_MARKER_XYZ_999"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/execute":
            return httpx.Response(
                422,
                json={
                    "ok": False,
                    "error": {
                        "code": "RUNTIME_NONDETERMINISTIC_API",
                        "message": "blocked Math.random()",
                    },
                },
            )
        if request.url.path == "/v1/regress":
            return httpx.Response(
                429,
                json={"ok": False, "error": {"code": "RUNNER_BUSY", "message": "busy"}},
            )
        return httpx.Response(
            400,
            json={"ok": False, "error": {"code": "RUNNER_INVALID_REQUEST", "message": "bad"}},
        )

    client = SLRunnerClient(
        SLRunnerConfig(base_url="http://mock.local"),
        transport=_mock_transport(handler),
    )
    with caplog.at_level(logging.WARNING, logger="state_loop_runner"):
        with pytest.raises(SLRunnerSecurityError) as exc_info:
            client.execute(
                "(state) => ({ r: Math.random() })",
                {"confidential_note": private_marker},
            )
    assert exc_info.value.code == "RUNTIME_NONDETERMINISTIC_API"
    assert private_marker not in caplog.text

    with pytest.raises(SLRunnerBusyError):
        client.regress("(s) => s", [RegressionCase("c1", {}, {}, {})])

    def bad_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={"ok": False, "error": {"code": "RUNNER_INVALID_REQUEST", "message": "bad"}},
        )

    bad_client = SLRunnerClient(
        SLRunnerConfig(base_url="http://mock.local"),
        transport=_mock_transport(bad_handler),
    )
    with pytest.raises(SLRunnerBadRequestError):
        bad_client.execute("(s) => s", {})

    def unhealthy_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            503,
            json={"ok": False, "permissionModel": {"enforced": False}},
        )

    unhealthy_client = SLRunnerClient(
        SLRunnerConfig(base_url="http://mock.local"),
        transport=_mock_transport(unhealthy_handler),
    )
    with pytest.raises(SLRunnerUnavailableError):
        unhealthy_client.health()


def test_auth_token_is_sent_as_bearer_and_never_printed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    seen: list[str | None] = []
    secret = "unit-test-token-value"

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization"))
        return httpx.Response(
            401,
            json={"ok": False, "error": {"code": "RUNNER_UNAUTHORIZED", "message": "no"}},
        )

    def call(config: SLRunnerConfig) -> Exception:
        client = SLRunnerClient(config, transport=_mock_transport(handler))
        with pytest.raises(Exception) as exc_info:
            client.execute("(s) => s", {})
        return exc_info.value

    monkeypatch.delenv("SL_RUNNER_AUTH_TOKEN", raising=False)
    call(SLRunnerConfig(base_url="http://mock.local"))
    explicit = SLRunnerConfig(base_url="http://mock.local", auth_token=secret)
    with caplog.at_level(logging.DEBUG):
        error = call(explicit)
    monkeypatch.setenv("SL_RUNNER_AUTH_TOKEN", secret + "-env")
    from_env = SLRunnerConfig(base_url="http://mock.local")
    call(from_env)

    assert seen == [None, f"Bearer {secret}", f"Bearer {secret}-env"]
    for text in (repr(explicit), repr(from_env), str(error), caplog.text):
        assert secret not in text


@pytest.mark.anyio
async def test_async_client_context_manager() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "service": "sl-runner",
                    "permissionModel": {"enforced": True},
                    "limits": {"maxConcurrency": 2, "activeExecutions": 0},
                },
            )
        if request.url.path == "/v1/execute":
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "nextState": {"v": 42},
                    "durationMs": 3.1,
                    "outputBytes": 8,
                    "codeDigest": "d1",
                    "normalizedHash": "h1",
                    "diffPaths": ["v"],
                    "diffSignature": "v",
                },
            )
        return httpx.Response(
            200,
            json={
                "ok": True,
                "codeDigest": "d1",
                "normalizedHash": "h1",
                "passedCount": 1,
                "totalCount": 1,
                "results": [{"caseId": "c1", "matched": True}],
            },
        )

    async with AsyncSLRunnerClient(
        SLRunnerConfig(base_url="http://mock.local"),
        transport=_mock_transport(handler),
    ) as client:
        h = await client.health()
        assert h.max_concurrency == 2
        res = await client.execute("(s) => s", {"v": 41})
        assert res.next_state == {"v": 42}
        reg = await client.regress("(s) => s", [RegressionCase("c1", {"v": 41}, {}, {"v": 42})])
        assert reg.passed_count == 1


@pytest.mark.skipif(
    os.environ.get("SL_RUNNER_DOCKER_TEST") != "1",
    reason="Set SL_RUNNER_DOCKER_TEST=1 to run live Docker runner smoke test",
)
@pytest.mark.anyio
async def test_live_docker_v030_runner_smoke() -> None:
    image = os.environ.get("SL_RUNNER_DOCKER_IMAGE", "state-loop-runner:v0.3.0-runner")
    name = f"sl_sdk_test_{os.getpid()}_{int(time.time())}"
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "-p",
            "127.0.0.1::8787",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            "64",
            image,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    try:
        port_info = subprocess.run(
            ["docker", "port", name, "8787/tcp"],
            check=True,
            capture_output=True,
            text=True,
        )
        host_port = port_info.stdout.strip().splitlines()[0].split(":")[-1]
        base_url = f"http://127.0.0.1:{host_port}"
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with urlopen(f"{base_url}/health", timeout=1.0) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.2)

        code = "(state, params) => { const n = structuredClone(state); n.count += params.delta; return n; }"
        with SLRunnerClient(SLRunnerConfig(base_url=base_url)) as client:
            h = client.health()
            assert h.permission_model_enforced is True
            ex = client.execute(code, {"count": 5}, {"delta": 7})
            assert ex.next_state == {"count": 12}
            assert verify_code_digest(code, ex.code_digest) is True
            with pytest.raises(SLRunnerSecurityError) as exc_info:
                client.execute("(s) => ({ r: Math.random() })", {})
            assert exc_info.value.code == "RUNTIME_NONDETERMINISTIC_API"

        async with AsyncSLRunnerClient(SLRunnerConfig(base_url=base_url)) as aclient:
            aex = await aclient.execute(code, {"count": 100}, {"delta": 23})
            assert aex.next_state == {"count": 123}
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True)
