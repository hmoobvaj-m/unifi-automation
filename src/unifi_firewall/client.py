from types import TracebackType
from typing import Self
from uuid import UUID

import httpx
from pydantic import BaseModel, Field, ValidationError

from .config import Settings
from .exceptions import (
    AuthenticationError,
    ControllerConnectionError,
    ControllerError,
    ControllerResponseError,
)
from .models.matching import MatchingList
from .models.network import Network
from .models.policy import FirewallPolicy
from .models.zone import FirewallZone
from .ordering import PolicyOrder
from .tls import tls_context


class ResourceRef(BaseModel, frozen=True):
    id: UUID = Field(repr=False)


class Site(BaseModel, frozen=True):
    id: UUID = Field(repr=False)
    name: str = Field(repr=False)


class Page[
    T: Site | Network | FirewallZone | ResourceRef | FirewallPolicy | MatchingList
](BaseModel):
    data: list[T]
    count: int | None = Field(None, ge=0, strict=True)
    offset: int = Field(ge=0, strict=True)
    total_count: int = Field(alias="totalCount", ge=0, strict=True)


SitePage = Page[Site]


class UniFiClient:
    def __init__(
        self, settings: Settings, *, transport: httpx.BaseTransport | None = None
    ) -> None:
        origin = httpx.URL(str(settings.base_url))
        target = origin
        self._extensions: dict[str, str] = {}
        if settings.connect_ip is not None:
            target = origin.copy_with(host=str(settings.connect_ip))
            self._extensions["sni_hostname"] = origin.raw_host.decode("ascii")
        self._http = httpx.Client(
            base_url=f"{str(target).rstrip('/')}/proxy/network/integration/v1/",
            headers={
                "Accept": "application/json",
                "Host": origin.netloc.decode("ascii"),
                "X-API-Key": settings.api_key.get_secret_value(),
            },
            timeout=settings.timeout,
            verify=tls_context(settings.ca_bundle),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def _page[
        T: Site | Network | FirewallZone | ResourceRef | FirewallPolicy | MatchingList
    ](self, path: str, offset: int, schema: type[Page[T]]) -> Page[T]:
        return self._get(path, {"offset": offset, "limit": 25}, schema)

    def _get[R: BaseModel](
        self, path: str, params: dict[str, str | int], schema: type[R]
    ) -> R:
        error: ControllerError
        try:
            response = self._http.get(
                path,
                params=params,
                extensions=self._extensions,
            )
        except httpx.TimeoutException:
            error = ControllerConnectionError("Controller timed out")
        except httpx.RequestError:
            error = ControllerConnectionError("Controller request failed")
        else:
            status = response.status_code
            if status == 401:
                raise AuthenticationError("Controller rejected credentials")
            if status != 200:
                raise ControllerResponseError(f"Controller returned HTTP {status}")
            try:
                return schema.model_validate_json(response.content)
            except ValidationError:
                error = ControllerResponseError("Invalid inventory response")
        raise error

    def _collect[
        T: Site | Network | FirewallZone | ResourceRef | FirewallPolicy | MatchingList
    ](self, path: str, schema: type[Page[T]]) -> list[T]:
        rows: list[T] = []
        seen: set[UUID] = set()
        total: int | None = None
        while True:
            page = self._page(path, len(rows), schema)
            if (
                (total is not None and total != page.total_count)
                or page.offset != len(rows)
                or (page.count is not None and page.count != len(page.data))
                or len(rows) + len(page.data) > page.total_count
            ):
                raise ControllerResponseError("Inconsistent inventory page")
            total = page.total_count
            for row in page.data:
                if row.id in seen:
                    raise ControllerResponseError("Duplicate inventory ID")
                seen.add(row.id)
                rows.append(row)
            if len(rows) == total:
                return rows
            if not page.data:
                raise ControllerResponseError("Incomplete inventory")

    def list_sites(self) -> list[Site]:
        return self._collect("sites", SitePage)

    def list_networks(self, site_id: UUID | str) -> list[Network]:
        site_id = UUID(str(site_id))
        return self._collect(f"sites/{site_id}/networks", Page[Network])

    def list_firewall_zones(self, site_id: UUID | str) -> list[FirewallZone]:
        site_id = UUID(str(site_id))
        return self._collect(f"sites/{site_id}/firewall/zones", Page[FirewallZone])

    def zone_resource_ids(self, site_id: UUID | str) -> dict[str, set[UUID]]:
        site = UUID(str(site_id))

        paths = {
            "wan": "wans",
            "vpn_server": "vpn/servers",
            "tunnel": "vpn/site-to-site-tunnels",
        }

        return {
            kind: {
                row.id
                for row in self._collect(
                    f"sites/{site}/{path}",
                    Page[ResourceRef],
                )
            }
            for kind, path in paths.items()
        }

    def list_firewall_policies(self, site_id: UUID | str) -> list[FirewallPolicy]:
        site = UUID(str(site_id))
        return self._collect(f"sites/{site}/firewall/policies", Page[FirewallPolicy])

    def list_traffic_matching_lists(self, site_id: UUID | str) -> list[MatchingList]:
        site = UUID(str(site_id))
        return self._collect(f"sites/{site}/traffic-matching-lists", Page[MatchingList])

    def get_policy_order(
        self, site_id: UUID | str, source: UUID, destination: UUID
    ) -> PolicyOrder:
        site = UUID(str(site_id))

        return self._get(
            f"sites/{site}/firewall/policies/ordering",
            {
                "sourceFirewallZoneId": str(source),
                "destinationFirewallZoneId": str(destination),
            },
            PolicyOrder,
        )
