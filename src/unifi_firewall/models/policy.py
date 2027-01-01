from uuid import UUID

from pydantic import BaseModel, Field, StrictBool, StrictInt

from .matching import MatchingFilters


class PolicyMetadata(BaseModel, frozen=True):
    origin: str = Field(min_length=1)


class PolicyAction(BaseModel, frozen=True):
    type: str = Field(min_length=1)
    allow_return_traffic: StrictBool | None = Field(
        None,
        alias="allowReturnTraffic",
    )


class PolicyEndpoint(BaseModel, frozen=True):
    zone_id: UUID = Field(
        alias="zoneId",
        repr=False,
    )
    filters: MatchingFilters | None = Field(
        None,
        validation_alias="trafficFilter",
        exclude=True,
        repr=False,
    )
    traffic_filter: dict[str, object] | None = Field(
        None,
        alias="trafficFilter",
        repr=False,
    )


class ProtocolScope(BaseModel, frozen=True):
    ip_version: str = Field(
        alias="ipVersion",
        min_length=1,
    )
    protocol_filter: dict[str, object] | None = Field(
        None,
        alias="protocolFilter",
        repr=False,
    )


class FirewallPolicy(BaseModel, frozen=True):
    """Read-only inventory projection. Never use as a deployment payload."""

    id: UUID = Field(repr=False)

    name: str = Field(repr=False)

    description: str | None = Field(
        None,
        repr=False,
    )

    index: StrictInt

    enabled: StrictBool

    metadata: PolicyMetadata

    action: PolicyAction

    source: PolicyEndpoint = Field(repr=False)

    destination: PolicyEndpoint = Field(repr=False)

    scope: ProtocolScope = Field(
        alias="ipProtocolScope",
        repr=False,
    )

    states: tuple[str, ...] | None = Field(
        None,
        alias="connectionStateFilter",
        repr=False,
    )

    logging_enabled: StrictBool = Field(
        alias="loggingEnabled",
    )

    report_flow_enabled: StrictBool = Field(
        alias="reportFlowEnabled",
    )
