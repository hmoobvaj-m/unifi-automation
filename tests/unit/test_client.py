import os
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from unifi_firewall.client import UniFiClient
from unifi_firewall.config import Settings, load_settings
from unifi_firewall.exceptions import (
    AuthenticationError,
    ControllerConnectionError,
    ControllerError,
    ControllerResponseError,
)


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.chdir(tmp_path)
    for key in list(os.environ):
        if key.upper().startswith("UNIFI_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("UNIFI_BASE_URL", "https://controller.example.com:8443")
    monkeypatch.setenv("UNIFI_API_KEY", "synthetic-only")
    return load_settings()


def test_sites(settings: Settings) -> None:
    calls: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.host == "controller.example.com"
        assert request.url.port == 8443
        assert request.url.path == "/proxy/network/integration/v1/sites"
        assert request.headers["X-API-Key"] == "synthetic-only"
        offset = len(calls)
        calls.append(request.url.params["offset"])
        site = {"id": str(UUID(int=offset + 1)), "name": f"Site {offset}"}
        return httpx.Response(
            200, json={"offset": offset, "totalCount": 2, "data": [site]}
        )

    with UniFiClient(settings, transport=httpx.MockTransport(handle)) as client:
        assert [site.name for site in client.list_sites()] == ["Site 0", "Site 1"]
    assert calls == ["0", "1"]


def test_empty(settings: Settings) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"offset": 0, "totalCount": 0, "data": []})

    with UniFiClient(settings, transport=httpx.MockTransport(handle)) as client:
        assert client.list_sites() == []


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (401, AuthenticationError),
        (403, ControllerResponseError),
        (302, ControllerResponseError),
        (500, ControllerResponseError),
        (200, ControllerResponseError),
        (0, ControllerConnectionError),
        (-1, ControllerConnectionError),
    ],
)
def test_failure(
    settings: Settings, status: int, expected: type[ControllerError]
) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if status == 0:
            raise httpx.ReadTimeout("synthetic-only")
        if status == -1:
            raise httpx.ConnectError("synthetic-only")
        headers = {"Location": "https://other.example.com"}
        return httpx.Response(status, headers=headers, text="synthetic-only")

    with (
        UniFiClient(settings, transport=httpx.MockTransport(handle)) as client,
        pytest.raises(expected) as caught,
    ):
        client.list_sites()
    assert "synthetic-only" not in str(caught.value)
    assert caught.value.__context__ is None


@pytest.mark.parametrize("case", ["offset", "empty", "duplicate", "overflow"])
def test_bad_page(settings: Settings, case: str) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        site = {"id": str(UUID(int=1)), "name": "Demo"}
        page = {
            "data": [] if case == "empty" else [site, site],
            "offset": 1 if case == "offset" else 0,
            "totalCount": 1 if case == "overflow" else 2,
        }
        return httpx.Response(200, json=page)

    with (
        UniFiClient(settings, transport=httpx.MockTransport(handle)) as client,
        pytest.raises(ControllerResponseError),
    ):
        client.list_sites()
