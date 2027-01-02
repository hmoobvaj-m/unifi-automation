"""Lossless offline filter decoding. No controller write payloads."""

import json
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
)

from .matching import InlineAddresses, InlinePorts, ListReference


class Base(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
    )


class Network(Base):
    networkIds: tuple[UUID, ...] = Field(min_length=1)
    matchOpposite: StrictBool


class Mac(Base):
    macAddresses: tuple[StrictStr, ...] = Field(min_length=1)


class Domain(Base):
    type: Literal["DOMAINS"]
    domains: tuple[StrictStr, ...] = Field(min_length=1)


class App(Base):
    applicationIds: tuple[StrictInt | StrictStr, ...] = Field(min_length=1)


class Address(Base):
    type: Literal["IP_ADDRESS"]
    ipAddressFilter: InlineAddresses | ListReference
    portFilter: InlinePorts | ListReference | None = None


class Port(Base):
    type: Literal["PORT"]
    portFilter: InlinePorts | ListReference


class Net(Base):
    type: Literal["NETWORK"]
    networkFilter: Network


class Device(Base):
    type: Literal["MAC_ADDRESS"]
    macAddressFilter: Mac


class Domains(Base):
    type: Literal["DOMAIN"]
    domainFilter: Domain


class Apps(Base):
    type: Literal["APPLICATION"]
    applicationFilter: App


type Filter = Annotated[
    Address | Port | Net | Device | Domains | Apps,
    Field(discriminator="type"),
]

codec = TypeAdapter(Filter)


def rebuild(
    raw: dict[str, object],
) -> dict[str, object]:
    parsed = codec.validate_json(json.dumps(raw))

    result = parsed.model_dump(
        mode="json",
        by_alias=True,
        exclude_none=True,
    )

    if result != raw:
        raise ValueError("Lossy filter")

    return result


def endpoint(
    address: str | None,
    port: str | None,
    lists: dict[str, str],
) -> dict[str, object] | None:
    if address is None and port is None:
        return None

    out: dict[str, object] = {"type": "IP_ADDRESS" if address else "PORT"}

    for key, name in (
        ("ipAddressFilter", address),
        ("portFilter", port),
    ):
        if name is not None:
            out[key] = {
                "type": "TRAFFIC_MATCHING_LIST",
                "matchOpposite": False,
                "trafficMatchingListId": lists[name],
            }

    return rebuild(out)
