from uuid import UUID

from pydantic import BaseModel, Field, field_validator


class FirewallZone(BaseModel, frozen=True):
    id: UUID = Field(repr=False)
    name: str = Field(repr=False)
    network_ids: tuple[UUID, ...] | None = Field(
        None,
        alias="networkIds",
        repr=False,
    )
    metadata: dict[str, object] = Field(
        default_factory=dict,
        repr=False,
    )

    @field_validator("network_ids")
    @classmethod
    def unique_members(
        cls,
        ids: tuple[UUID, ...] | None,
    ) -> tuple[UUID, ...] | None:
        if ids is not None and len(ids) != len(set(ids)):
            raise ValueError("Duplicate network membership")
        return ids
