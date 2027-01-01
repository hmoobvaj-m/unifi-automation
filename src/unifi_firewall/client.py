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
from .tls import tls_context


class Site(BaseModel, frozen=True):
    id: UUID = Field(repr=False)
    name: str = Field(repr=False)


class SitePage(BaseModel):
    data: list[Site]
    offset: int = Field(ge=0, strict=True)
    total_count: int = Field(alias="totalCount", ge=0, strict=True)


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

    def _page(self, offset: int) -> SitePage:
        error: ControllerError
        try:
            response = self._http.get(
                "sites",
                params={"offset": offset, "limit": 25},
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
                return SitePage.model_validate_json(response.content)
            except ValidationError:
                error = ControllerResponseError("Invalid site response")
        raise error

    def list_sites(self) -> list[Site]:
        sites: list[Site] = []
        seen: set[UUID] = set()
        total: int | None = None
        while True:
            page = self._page(len(sites))
            if (
                (total is not None and total != page.total_count)
                or page.offset != len(sites)
                or len(sites) + len(page.data) > page.total_count
            ):
                raise ControllerResponseError("Inconsistent site page")
            total = page.total_count
            for site in page.data:
                if site.id in seen:
                    raise ControllerResponseError("Duplicate site")
                seen.add(site.id)
                sites.append(site)
            if len(sites) == page.total_count:
                return sites
            if not page.data:
                raise ControllerResponseError("Incomplete site list")
