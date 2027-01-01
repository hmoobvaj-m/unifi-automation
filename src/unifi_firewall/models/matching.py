from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, Field, Strict, StrictBool, StrictInt


class AddressItem(BaseModel, frozen=True):
    type: Literal["IP_ADDRESS"]
    value: IPv4Address = Field(
        strict=True,
        repr=False,
    )


class SubnetItem(BaseModel, frozen=True):
    type: Literal["SUBNET"]
    value: IPv4Network = Field(
        strict=True,
        repr=False,
    )


class PortItem(BaseModel, frozen=True):
    type: Literal["PORT_NUMBER"]
    value: StrictInt = Field(
        ge=1,
        le=65535,
        repr=False,
    )


class ListBase(BaseModel, frozen=True):
    id: UUID = Field(repr=False)
    name: str = Field(repr=False)


class AddressList(ListBase, frozen=True):
    type: Literal["IPV4_ADDRESSES"]

    items: tuple[
        Annotated[
            AddressItem | SubnetItem,
            Field(discriminator="type"),
        ],
        ...,
    ] = Field(repr=False)


class PortList(ListBase, frozen=True):
    type: Literal["PORTS"]

    items: tuple[PortItem, ...] = Field(repr=False)


type MatchingList = Annotated[
    AddressList | PortList,
    Field(discriminator="type"),
]


class ListReference(BaseModel, frozen=True, extra="forbid"):
    type: Literal["TRAFFIC_MATCHING_LIST"]

    opposite: StrictBool = Field(
        alias="matchOpposite",
    )

    list_id: UUID = Field(
        alias="trafficMatchingListId",
        repr=False,
    )


class InlineIP(BaseModel, frozen=True):
    type: Literal["IP_ADDRESS"]

    value: Annotated[IPv4Address, Strict()] | Annotated[IPv6Address, Strict()] = Field(
        repr=False
    )


class InlineSubnet(BaseModel, frozen=True):
    type: Literal["SUBNET"]

    value: Annotated[IPv4Network, Strict()] | Annotated[IPv6Network, Strict()] = Field(
        repr=False
    )


class InlineAddresses(BaseModel, frozen=True, extra="forbid"):
    type: Literal["IP_ADDRESSES"]

    opposite: StrictBool = Field(
        alias="matchOpposite",
    )

    items: tuple[
        Annotated[
            InlineIP | InlineSubnet,
            Field(discriminator="type"),
        ],
        ...,
    ] = Field(repr=False)


class InlinePorts(BaseModel, frozen=True, extra="forbid"):
    type: Literal["PORTS"]

    opposite: StrictBool = Field(
        alias="matchOpposite",
    )

    items: tuple[PortItem, ...] = Field(repr=False)


class MatchingFilters(BaseModel, frozen=True):
    addresses: InlineAddresses | ListReference | None = Field(
        None,
        alias="ipAddressFilter",
        discriminator="type",
        repr=False,
    )

    ports: InlinePorts | ListReference | None = Field(
        None,
        alias="portFilter",
        discriminator="type",
        repr=False,
    )
