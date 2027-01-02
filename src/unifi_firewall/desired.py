"""Compile local declarations without controller access."""

import json
from collections.abc import Hashable
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from .models.traffic import Address, Apps, Device, Domains, Filter, Port, codec, rebuild
from .snapshot import Snapshot

type Name = Annotated[
    str,
    Field(min_length=1, pattern=r"^\S(.*\S)?$"),
]


class Loader(yaml.SafeLoader):
    def construct_mapping(
        self,
        node: yaml.MappingNode,
        deep: bool = False,
    ) -> dict[Hashable, object]:
        result = super().construct_mapping(node, deep)

        if len(result) != len(node.value):
            raise ValueError("Duplicate YAML key")

        return result


class Model(
    BaseModel,
    frozen=True,
    strict=True,
    extra="forbid",
    hide_input_in_errors=True,
):
    pass


def observed_pair(
    raw: dict[str, object] | None,
) -> bool:
    if (
        not raw
        or len(raw) != 2
        or not isinstance(raw.get("type"), str)
        or not raw["type"]
    ):
        return False

    return any(k != "type" and v == {"name": "TCP_UDP"} for k, v in raw.items())


class Template(Model, frozen=True):
    name: Name
    action: Literal["ALLOW", "BLOCK"]

    protocol: Literal[
        "ANY",
        "TCP",
        "UDP",
        "OBSERVED_TCP_UDP",
    ] = "ANY"

    observed_filter: dict[str, object] | None = Field(
        default=None,
        repr=False,
    )

    @model_validator(mode="after")
    def check_observed(self) -> "Template":
        if self.protocol == "OBSERVED_TCP_UDP":
            if not observed_pair(self.observed_filter):
                raise ValueError("Invalid observed protocol")

        elif self.observed_filter is not None:
            raise ValueError("Unexpected observed protocol")

        return self

    source_filter: Filter | None = Field(
        default=None,
        repr=False,
    )

    destination_filter: Filter | None = Field(
        default=None,
        repr=False,
    )

    @field_validator(
        "source_filter",
        "destination_filter",
        mode="before",
    )
    @classmethod
    def parse_filter(cls, value: object) -> Filter:
        raw: dict[str, object] = json.loads(json.dumps(value))

        return codec.validate_json(json.dumps(rebuild(raw)))

    source_list: Name | None = None
    destination_list: Name | None = None
    source_ports: Name | None = None
    ports: Name | None = None
    logging: bool = False
    report_flow: bool = True
    ip_version: Literal["IPV4", "IPV4_AND_IPV6"] = "IPV4"
    return_traffic: bool = False
    states: list[Literal["NEW", "ESTABLISHED", "RELATED", "INVALID"]] | None = None


type Label = Annotated[
    str,
    Field(pattern=r"^[^\r\n]*\S[^\r\n]*$"),
]


class Policy(Model, frozen=True):
    name: Label
    source: Label
    destination: Label
    template: Name
    position: Literal["before", "after"]
    order: int = Field(ge=1)
    enabled: bool = True
    adopt_id: (
        Annotated[
            str,
            Field(pattern=r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"),
        ]
        | None
    ) = None

    @model_validator(mode="after")
    def check_name(self) -> "Policy":
        if self.adopt_id is None and self.name != self.name.strip():
            raise ValueError("New policy names must be trimmed")

        return self


class Reference(Model, frozen=True):
    name: Name
    kind: Literal["PORTS", "IPV4_ADDRESSES"]

    items: list[str | int] | None = Field(
        default=None,
        repr=False,
    )


class NetworkSpec(Model, frozen=True):
    name: Label
    zone: Label
    vlan_id: int = Field(ge=1, le=4094)
    enabled: bool


class Networks(Model, frozen=True):
    networks: list[NetworkSpec]


class Zones(Model, frozen=True):
    zones: list[Label]


class Lists(Model, frozen=True):
    network_lists: list[Reference]


class Templates(Model, frozen=True):
    templates: list[Template]


class Policies(Model, frozen=True):
    policies: list[Policy]


class Rule(Model, frozen=True):
    policy: Policy
    settings: Template


class Desired(Model, frozen=True):
    zones: tuple[str, ...]
    lists: tuple[Reference, ...]
    templates: tuple[Template, ...]
    rules: tuple[Rule, ...]
    networks: tuple[NetworkSpec, ...] = ()


def read[T: Model](path: Path, schema: type[T]) -> T:
    raw = path.read_text(encoding="utf-8")

    if any(
        isinstance(
            token,
            (yaml.tokens.AliasToken, yaml.tokens.AnchorToken),
        )
        for token in yaml.scan(raw)
    ):
        raise ValueError("YAML aliases and anchors unsupported")

    return schema.model_validate(yaml.load(raw, Loader=Loader))


def resource_rows(
    s: Snapshot,
) -> tuple[list[NetworkSpec], list[Reference]]:
    zones = {str(z.id): z.name for z in s.zones}

    nets = [
        NetworkSpec.model_validate(
            dict(
                name=n.name,
                zone=zones.get(str(n.zone_id)),
                vlan_id=n.vlan_id,
                enabled=n.enabled,
            )
        )
        for n in sorted(
            s.networks,
            key=lambda n: n.name,
        )
    ]

    refs = [
        Reference.model_validate(
            dict(
                name=x.name,
                kind=x.type,
                items=[i.model_dump(mode="json")["value"] for i in x.items],
            )
        )
        for x in sorted(
            s.lists,
            key=lambda x: x.name,
        )
    ]

    return nets, refs


def verify_resources(
    nets: list[NetworkSpec],
    refs: list[Reference],
    zones: list[str],
    observed: Snapshot | None,
) -> None:
    if observed is None:
        raise ValueError("Resource verification requires a snapshot")

    actual, groups = resource_rows(observed)

    if (
        len({n.name for n in nets}) != len(nets)
        or not {n.zone for n in nets}.issubset(zones)
        or sorted(nets, key=lambda n: n.name) != actual
    ):
        raise ValueError("Network declarations differ")

    def signature(
        r: Reference,
    ) -> tuple[str, str, tuple[str, ...]]:
        if r.items is None:
            raise ValueError("Missing membership")

        return (
            r.name,
            r.kind,
            tuple(sorted(json.dumps(v) for v in r.items)),
        )

    if sorted(map(signature, refs)) != sorted(map(signature, groups)):
        raise ValueError("Matching list declarations differ")


def compile_config(
    root: Path,
    *,
    observed: Snapshot | None = None,
) -> Desired:
    # Only preserve exact observed selectors on an existing user policy.
    existing = {
        str(p.id): (
            p.source.traffic_filter,
            p.destination.traffic_filter,
        )
        for p in (() if observed is None else observed.policies)
        if p.metadata.origin == "USER_DEFINED" and p.scope.protocol_filter is None
    }

    zones = read(root / "zones.yaml", Zones).zones

    lists = read(
        root / "network-lists.yaml",
        Lists,
    ).network_lists

    path_networks = root / "networks.yaml"

    nets: list[NetworkSpec] = []

    if path_networks.exists():
        nets = read(
            path_networks,
            Networks,
        ).networks

        verify_resources(
            nets,
            lists,
            zones,
            observed,
        )

    elif any(r.items is not None for r in lists):
        raise ValueError("Membership requires networks.yaml")

    templates = read(
        root / "templates.yaml",
        Templates,
    ).templates

    paths = sorted((root / "policies").glob("*.yaml"))

    if not paths:
        raise ValueError("Missing policy files")

    rows = [p for path in paths for p in read(path, Policies).policies]

    refs = {x.name: x.kind for x in lists}
    lookup = {t.name: t for t in templates}

    unbound = {p.name for p in rows if p.adopt_id is None}

    for names in (
        zones,
        [x.name for x in lists],
        [t.name for t in templates],
        [p.name.strip() for p in rows if p.name.strip() in unbound],
        [p.adopt_id for p in rows if p.adopt_id is not None],
    ):
        if len(set(names)) != len(names):
            raise ValueError("Duplicate name")

    for t in templates:
        if isinstance(
            t.source_filter,
            (Apps, Domains),
        ) or isinstance(t.destination_filter, Device):
            raise ValueError("Unsupported filter direction")

        for selector, address, port in (
            (
                t.source_filter,
                t.source_list,
                t.source_ports,
            ),
            (
                t.destination_filter,
                t.destination_list,
                t.ports,
            ),
        ):
            if selector is not None and (address or port):
                raise ValueError("Conflicting filter declarations")

            if (
                isinstance(selector, (Address, Port))
                and selector.portFilter is not None
                and t.protocol == "ANY"
            ):
                ids = [p.adopt_id for p in rows if p.template == t.name]

                raw = t.model_dump(
                    mode="json",
                    by_alias=True,
                    exclude_none=True,
                )

                pair = (
                    raw.get("source_filter"),
                    raw.get("destination_filter"),
                )

                if not ids or any(
                    uid is None or existing.get(uid) != pair for uid in ids
                ):
                    raise ValueError("Explicit port requires TCP or UDP")

        if (t.return_traffic and t.action != "ALLOW") or (
            t.states is not None
            and (not t.states or len(set(t.states)) != len(t.states))
        ):
            raise ValueError("Invalid state or return traffic settings")
        for ref in (
            t.source_list,
            t.destination_list,
        ):
            if ref is not None and refs.get(ref) != "IPV4_ADDRESSES":
                raise ValueError("Invalid address reference")

        if t.source_ports is not None and (
            refs.get(t.source_ports) != "PORTS" or t.protocol == "ANY"
        ):
            raise ValueError("Invalid source ports")

        if t.ports is not None and (
            refs.get(t.ports) != "PORTS" or t.protocol == "ANY"
        ):
            raise ValueError("Invalid port reference or protocol")

    ordered: dict[
        tuple[str, str, bool, int],
        Rule,
    ] = {}

    seen: set[tuple[object, ...]] = set()

    protocols = {
        str(x.id): x.scope.protocol_filter
        for x in (() if observed is None else observed.policies)
        if x.metadata.origin == "USER_DEFINED"
    }

    for p in rows:
        if not {p.source, p.destination} <= set(zones) or p.template not in lookup:
            raise ValueError("Unknown zone or template")

        key = (
            p.source,
            p.destination,
            p.position == "after",
            p.order,
        )

        t = lookup[p.template]

        if t.observed_filter is not None and (
            p.adopt_id is None or protocols.get(p.adopt_id) != t.observed_filter
        ):
            raise ValueError("Observed protocol requires exact binding")

        signature = (
            *key[:3],
            p.enabled,
            t.source_filter,
            t.destination_filter,
            t.action,
            t.protocol,
            json.dumps(
                t.observed_filter,
                sort_keys=True,
            ),
            t.source_list,
            t.destination_list,
            t.source_ports,
            t.ports,
            t.logging,
            t.report_flow,
            t.ip_version,
            t.return_traffic,
            tuple(sorted(t.states or [])),
        )

        if key in ordered or signature in seen:
            raise ValueError("Order collision or duplicate rule")

        seen.add(signature)

        ordered[key] = Rule(
            policy=p,
            settings=t,
        )

    return Desired(
        networks=tuple(nets),
        zones=tuple(zones),
        lists=tuple(lists),
        templates=tuple(templates),
        rules=tuple(ordered[k] for k in sorted(ordered)),
    )
