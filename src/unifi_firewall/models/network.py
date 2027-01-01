from uuid import UUID

from pydantic import BaseModel, Field, StrictBool


class Network(BaseModel, frozen=True):
    id: UUID = Field(repr=False)
    name: str = Field(repr=False)
    enabled: StrictBool
    default: StrictBool
    management: str
    vlan_id: int | None = Field(None, alias="vlanId", strict=True, repr=False)
    zone_id: UUID | None = Field(None, alias="zoneId", repr=False)
    metadata: dict[str, object] = Field(default_factory=dict, repr=False)
