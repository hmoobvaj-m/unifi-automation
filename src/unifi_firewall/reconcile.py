"""Read-only comparison of declared fields against a validated inventory."""

from collections import Counter
from uuid import UUID

from .desired import Desired
from .models.matching import ListReference
from .models.traffic import Address, Filter, Net, Port, endpoint
from .snapshot import Snapshot
from .snapshot_audit import audit_snapshot


def reconcile(
    cfg: Desired,
    s: Snapshot,
    *,
    preview: bool = False,
) -> dict[str, dict[str, int]]:
    if audit_snapshot(s):
        raise ValueError("Inconsistent snapshot")

    counts: Counter[str] = Counter(
        dict.fromkeys(
            (
                "missing",
                "collision",
                "unresolved",
                "invalid_binding",
                "unsupported",
                "matching",
                "changed",
            ),
            0,
        )
    )

    users = {x.id: x for x in s.policies if x.metadata.origin == "USER_DEFINED"}

    names = {x.name.strip() for x in s.policies}

    zones = {name: [z.id for z in s.zones if z.name == name] for name in cfg.zones}

    refs = {r.name: [x for x in s.lists if x.name == r.name] for r in cfg.lists}

    lists = {
        r.name: str(refs[r.name][0].id)
        for r in cfg.lists
        if len(refs[r.name]) == 1 and refs[r.name][0].type == r.kind
    }

    positions = {
        uid: (side, i)
        for _, o in s.orders
        for side, ids in (
            ("before", o.before),
            ("after", o.after),
        )
        for i, uid in enumerate(ids)
    }

    bound: set[UUID] = set()

    last: dict[tuple[str, str, str], int] = {}

    entries: dict[str, dict[str, int]] = {}

    def record(
        number: int,
        status: str,
        fields: tuple[str, ...] = (),
    ) -> None:
        counts[status] += 1

        action = {
            "missing": "create_candidate",
            "changed": "update_candidate",
            "matching": "unchanged",
        }.get(status, "blocked")

        entries[f"rule_{number:04d}"] = {
            action: 1,
            status: 1,
            **dict.fromkeys(fields, 1),
        }

    for number, rule in enumerate(cfg.rules, 1):
        p, t = rule.policy, rule.settings

        src, dst = zones[p.source], zones[p.destination]

        required = {
            t.source_list,
            t.destination_list,
            t.source_ports,
            t.ports,
        } - {None}

        if not all(
            resolved(v, s)
            for v in (
                t.source_filter,
                t.destination_filter,
            )
        ):
            record(number, "unresolved")
            continue

        if len(src) != 1 or len(dst) != 1 or not required.issubset(lists):
            record(number, "unresolved")
            continue

        source = render(
            t.source_filter,
            t.source_list,
            t.source_ports,
            lists,
        )

        destination = render(
            t.destination_filter,
            t.destination_list,
            t.ports,
            lists,
        )

        if t.observed_filter is not None and (
            p.adopt_id is None
            or UUID(p.adopt_id) not in users
            or users[UUID(p.adopt_id)].scope.protocol_filter != t.observed_filter
        ):
            record(number, "unsupported")
            continue

        if p.adopt_id is None:
            record(number, "collision" if p.name in names else "missing")
            continue

        uid = UUID(p.adopt_id)

        if uid not in users:
            record(number, "invalid_binding")
            continue

        x = users[uid]

        bound.add(uid)

        if p.name != x.name and (p.name != p.name.strip() or p.name in names):
            record(number, "collision")
            continue

        side, index = positions[uid]

        group = (
            p.source,
            p.destination,
            p.position,
        )

        pair = (
            x.source.zone_id,
            x.destination.zone_id,
        )

        misplaced = pair != (src[0], dst[0]) or side != p.position

        inversion = index <= last.get(group, -1)

        if not misplaced:
            last[group] = max(
                index,
                last.get(group, -1),
            )

        proto = x.scope.protocol_filter

        expected = (
            None
            if t.protocol == "ANY"
            else t.observed_filter
            if t.observed_filter is not None
            else {
                "type": "NAMED_PROTOCOL",
                "protocol": {"name": t.protocol},
                "matchOpposite": False,
            }
        )

        if (
            x.scope.ip_version not in ("IPV4", "IPV4_AND_IPV6")
            or x.action.type not in ("ALLOW", "BLOCK")
            or (
                x.source.traffic_filter is not None
                and x.source.traffic_filter != source
            )
            or (
                x.destination.traffic_filter is not None
                and x.destination.traffic_filter != destination
            )
            or not set(x.states or ()).issubset(
                {"NEW", "ESTABLISHED", "RELATED", "INVALID"}
            )
            or x.states == ()
            or (
                t.observed_filter is None
                and proto is not None
                and proto
                not in [
                    {
                        "type": "NAMED_PROTOCOL",
                        "protocol": {"name": name},
                        "matchOpposite": False,
                    }
                    for name in ("TCP", "UDP")
                ]
            )
        ):
            record(number, "unsupported")
            continue

        actual = (
            x.name,
            x.enabled,
            x.action.type,
            x.logging_enabled,
            x.report_flow_enabled,
            x.scope.ip_version,
            bool(x.action.allow_return_traffic),
            sorted(x.states or ()),
            x.source.traffic_filter,
            x.destination.traffic_filter,
            proto,
        )

        target = (
            p.name,
            p.enabled,
            t.action,
            t.logging,
            t.report_flow,
            t.ip_version,
            t.return_traffic,
            sorted(t.states or []),
            source,
            destination,
            expected,
        )

        labels = (
            "name",
            "enabled",
            "action",
            "logging",
            "report_flow",
            "ip_version",
            "return_traffic",
            "states",
            "source_filter",
            "destination_filter",
            "protocol",
        )

        fields = tuple(
            k
            for k, a, b in zip(
                labels,
                actual,
                target,
                strict=True,
            )
            if a != b
        )

        if misplaced:
            fields += ("placement",)

        if inversion:
            fields += ("relative_order",)

        record(
            number,
            "changed" if fields else "matching",
            fields,
        )

    review = sum(counts.values()) - counts["matching"]

    result = {
        "summary": {
            "desired": len(cfg.rules),
            "review": review,
            "bound": len(bound),
            "unmanaged": len(users) - len(bound),
            "excluded": len(s.policies) - len(users),
        },
        "comparison": dict(counts),
    }

    if preview:
        blocked = review - counts["changed"] - counts["missing"]

        result["plan"] = {
            "creates": counts["missing"],
            "updates": counts["changed"],
            "blocked": blocked,
            "deletes": 0,
            "writes": 0,
        }

        result.update(entries)

    return result


def render(
    v: Filter | None,
    address: str | None,
    port: str | None,
    lists: dict[str, str],
) -> dict[str, object] | None:
    if v is None:
        return endpoint(
            address,
            port,
            lists,
        )

    return v.model_dump(
        mode="json",
        by_alias=True,
        exclude_none=True,
    )


def resolved(
    v: Filter | None,
    s: Snapshot,
) -> bool:
    if isinstance(v, Net):
        return set(v.networkFilter.networkIds) <= {n.id for n in s.networks}

    kinds = {x.id: x.type for x in s.lists}

    for item, kind in (
        (
            v.ipAddressFilter if isinstance(v, Address) else None,
            "IPV4_ADDRESSES",
        ),
        (
            v.portFilter if isinstance(v, (Address, Port)) else None,
            "PORTS",
        ),
    ):
        if isinstance(item, ListReference) and kinds.get(item.list_id) != kind:
            return False

    return True
