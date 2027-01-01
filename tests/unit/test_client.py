import os
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from pydantic import ValidationError

from unifi_firewall.client import UniFiClient
from unifi_firewall.config import Settings, load_settings
from unifi_firewall.exceptions import (
    AuthenticationError,
    ControllerConnectionError,
    ControllerError,
    ControllerResponseError,
)
from unifi_firewall.models.matching import AddressList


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


def network_row(index: int) -> dict[str, object]:
    return {
        "id": str(UUID(int=index + 1)),
        "name": f"Demo {index}",
        "enabled": True,
        "default": index == 0,
        "management": "DEMO",
        "metadata": {"origin": "TEST"},
        "vlanId": index + 1,
    }


def test_network_pages(settings: Settings) -> None:
    site = UUID(int=9999)
    offsets: list[int] = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert (
            request.url.path == f"/proxy/network/integration/v1/sites/{site}/networks"
        )
        offset = int(request.url.params["offset"])
        assert offset == 25 * len(offsets)
        offsets.append(offset)

        rows = [network_row(i) for i in range(offset, min(843, offset + 25))]

        rows[0]["zoneId"] = str(UUID(int=9000))

        payload = {
            "offset": offset,
            "count": len(rows),
            "totalCount": 843,
            "data": rows,
        }

        return httpx.Response(200, json=payload)

    with UniFiClient(settings, transport=httpx.MockTransport(handle)) as client:
        rows = client.list_networks(str(site))

    assert len(rows) == 843 and len(offsets) == 34
    assert rows[0].zone_id == UUID(int=9000) and rows[0].default
    assert rows[1].zone_id is None and rows[-1].vlan_id == 843
    assert "Demo" not in repr(rows[0])


@pytest.mark.parametrize("case", ["count", "total", "duplicate", "vlan", "zone"])
def test_invalid_networks(settings: Settings, case: str) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        offset = int(request.url.params["offset"])
        row = network_row(0 if case == "duplicate" else offset)

        if case == "vlan":
            row["vlanId"] = "invalid"

        if case == "zone":
            row["zoneId"] = "invalid"

        payload = {
            "offset": offset,
            "count": 2 if case == "count" else 1,
            "totalCount": 3 if case == "total" and offset else 2,
            "data": [row],
        }

        return httpx.Response(200, json=payload)

    with (
        UniFiClient(settings, transport=httpx.MockTransport(handle)) as client,
        pytest.raises(ControllerResponseError),
    ):
        client.list_networks(UUID(int=1))


def test_zone_pages(settings: Settings) -> None:
    site = UUID(int=10)
    member = UUID(int=20)
    offsets: list[int] = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == (
            f"/proxy/network/integration/v1/sites/{site}/firewall/zones"
        )

        offset = int(request.url.params["offset"])
        offsets.append(offset)

        rows: list[dict[str, object]] = [
            {
                "id": str(UUID(int=i + 1)),
                "name": "Synthetic",
            }
            for i in range(offset, min(offset + 25, 26))
        ]

        if offset == 0:
            rows[0]["networkIds"] = [str(member)]
            rows[1]["networkIds"] = []
            rows[2]["networkIds"] = None

        return httpx.Response(
            200,
            json={
                "data": rows,
                "offset": offset,
                "count": len(rows),
                "totalCount": 26,
            },
        )

    with UniFiClient(settings, transport=httpx.MockTransport(handle)) as client:
        zones = client.list_firewall_zones(str(site))

    assert offsets == [0, 25]
    assert len(zones) == 26
    assert zones[0].network_ids == (member,)
    assert zones[1].network_ids == ()
    assert zones[2].network_ids is None
    assert zones[-1].network_ids is None
    assert "Synthetic" not in repr(zones[0])
    assert str(member) not in repr(zones[0])


@pytest.mark.parametrize("members", [["bad"], [str(UUID(int=1))] * 2])
def test_invalid_zone_members(settings: Settings, members: list[str]) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        row = {
            "id": str(UUID(int=2)),
            "name": "Synthetic",
            "networkIds": members,
        }

        return httpx.Response(
            200,
            json={"data": [row], "offset": 0, "totalCount": 1},
        )

    with (
        UniFiClient(settings, transport=httpx.MockTransport(handle)) as client,
        pytest.raises(ControllerResponseError),
    ):
        client.list_firewall_zones(UUID(int=10))


def test_zone_resources(settings: Settings) -> None:
    site = UUID(int=123)

    base = f"/proxy/network/integration/v1/sites/{site}/"

    data = {
        "wans": [1, 2],
        "vpn/servers": [3],
        "vpn/site-to-site-tunnels": [],
    }

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path.startswith(base)

        ids = data[request.url.path.removeprefix(base)]
        offset = int(request.url.params["offset"])

        rows = [{"id": str(UUID(int=i))} for i in ids[offset : offset + 1]]

        return httpx.Response(
            200,
            json={
                "offset": offset,
                "totalCount": len(ids),
                "data": rows,
            },
        )

    with UniFiClient(settings, transport=httpx.MockTransport(handle)) as client:
        assert client.zone_resource_ids(str(site)) == {
            "wan": {UUID(int=1), UUID(int=2)},
            "vpn_server": {UUID(int=3)},
            "tunnel": set(),
        }


@pytest.mark.parametrize("case", ["valid", "zone", "enabled", "scope", "states"])
def test_policy_inventory(settings: Settings, case: str) -> None:
    site = UUID(int=100)

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"

        assert request.url.path == (
            f"/proxy/network/integration/v1/sites/{site}/firewall/policies"
        )

        i = int(request.url.params["offset"])

        row: dict[str, object] = {
            "id": str(UUID(int=i + 1)),
            "name": "Private demo",
            "index": i,
            "enabled": True,
            "metadata": {
                "origin": "FUTURE_ORIGIN",
            },
            "action": {
                "type": "ALLOW",
                "allowReturnTraffic": False,
            },
            "source": {
                "zoneId": str(UUID(int=10)),
                "trafficFilter": {
                    "type": "DEMO",
                },
            },
            "destination": {
                "zoneId": str(UUID(int=11)),
            },
            "ipProtocolScope": {
                "ipVersion": "IPV4",
            },
            "loggingEnabled": False,
            "reportFlowEnabled": True,
        }

        if i == 0:
            row["connectionStateFilter"] = ["NEW"]

        if case == "zone":
            row["destination"] = {"zoneId": "bad"}

        if case == "enabled":
            row["enabled"] = 1

        if case == "scope":
            row["ipProtocolScope"] = {}

        if case == "states":
            row["connectionStateFilter"] = "NEW"

        return httpx.Response(
            200,
            json={
                "offset": i,
                "count": 1,
                "totalCount": 2,
                "data": [row],
            },
        )

    with UniFiClient(settings, transport=httpx.MockTransport(handle)) as client:
        if case != "valid":
            with pytest.raises(ControllerResponseError):
                client.list_firewall_policies(site)

            return

        a, b = client.list_firewall_policies(str(site))

        assert a.states == ("NEW",) and b.states is None
        assert a.metadata.origin == "FUTURE_ORIGIN"
        assert a.source.traffic_filter == {"type": "DEMO"}
        assert a.destination.zone_id == UUID(int=11)
        assert a.scope.ip_version == "IPV4"
        assert a.action.allow_return_traffic is False
        assert "Private demo" not in repr(a)


def test_matching_lists(settings: Settings) -> None:
    site = UUID(int=1)

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"

        assert request.url.path == (
            f"/proxy/network/integration/v1/sites/{site}/traffic-matching-lists"
        )

        i = int(request.url.params["offset"])

        entries = [
            [],
            [
                {"type": "IP_ADDRESS", "value": "192.0.2.1"},
                {"type": "SUBNET", "value": "192.0.2.0/24"},
            ],
            [
                {"type": "PORT_NUMBER", "value": 443},
            ],
        ]

        row = {
            "id": str(UUID(int=i + 1)),
            "name": "Private demo",
            "type": "PORTS" if i == 2 else "IPV4_ADDRESSES",
            "items": entries[i],
        }

        return httpx.Response(
            200,
            json={
                "offset": i,
                "totalCount": 3,
                "data": [row],
            },
        )

    with UniFiClient(settings, transport=httpx.MockTransport(handle)) as client:
        a, b, c = client.list_traffic_matching_lists(str(site))

    assert a.items == ()
    assert [str(x.value) for x in b.items] == [
        "192.0.2.1",
        "192.0.2.0/24",
    ]
    assert c.items[0].value == 443

    assert "Private demo" not in repr(b)
    assert "192.0.2" not in repr(b.items)


@pytest.mark.parametrize("value", [True, "443", 0, 65536, -1])
def test_invalid_matching_port(settings: Settings, value: object) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        row = {
            "id": str(UUID(int=2)),
            "name": "Demo",
            "type": "PORTS",
            "items": [
                {"type": "PORT_NUMBER", "value": value},
            ],
        }

        return httpx.Response(
            200,
            json={
                "offset": 0,
                "totalCount": 1,
                "data": [row],
            },
        )

    with (
        UniFiClient(settings, transport=httpx.MockTransport(handle)) as client,
        pytest.raises(ControllerResponseError),
    ):
        client.list_traffic_matching_lists(UUID(int=1))


@pytest.mark.parametrize(
    "kind,value",
    [
        ("IP_ADDRESS", "2001:db8::1"),
        ("IP_ADDRESS", 123),
        ("SUBNET", "192.0.2.0/33"),
        ("UNKNOWN", "192.0.2.1"),
    ],
)
def test_invalid_matching_address(kind: str, value: object) -> None:
    with pytest.raises(ValidationError):
        AddressList.model_validate_json(
            httpx.Response(
                200,
                json={
                    "id": str(UUID(int=1)),
                    "name": "Demo",
                    "type": "IPV4_ADDRESSES",
                    "items": [
                        {"type": kind, "value": value},
                    ],
                },
            ).content
        )


@pytest.mark.parametrize(
    "case",
    [
        "empty",
        "before",
        "after",
        "split",
        "missing",
        "invalid",
    ],
)
def test_policy_order(settings: Settings, case: str) -> None:
    site, src, dst, a, b = [UUID(int=i) for i in range(1, 6)]

    before = [str(a)] if case in ("before", "split") else []
    after = [str(b)] if case in ("after", "split") else []

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"

        assert request.url.path == (
            f"/proxy/network/integration/v1/sites/{site}/firewall/policies/ordering"
        )

        assert dict(request.url.params) == {
            "sourceFirewallZoneId": str(src),
            "destinationFirewallZoneId": str(dst),
        }

        data = {
            "beforeSystemDefined": before,
            "afterSystemDefined": after,
        }

        if case == "missing":
            del data["afterSystemDefined"]

        if case == "invalid":
            data["beforeSystemDefined"] = ["invalid"]

        return httpx.Response(
            200,
            json={
                "orderedFirewallPolicyIds": data,
            },
        )

    with UniFiClient(settings, transport=httpx.MockTransport(handle)) as client:
        if case in ("missing", "invalid"):
            with pytest.raises(ControllerResponseError):
                client.get_policy_order(site, src, dst)

            return

        order = client.get_policy_order(str(site), src, dst)

        assert order.before == tuple(map(UUID, before))
        assert order.after == tuple(map(UUID, after))
        assert str(a) not in repr(order)
