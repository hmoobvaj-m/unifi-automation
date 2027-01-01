"""Offline candidate findings. No finding authorizes a controller change."""

from collections import defaultdict
from dataclasses import dataclass, field
from itertools import combinations, product
from uuid import UUID

from .models.matching import ListReference
from .models.policy import FirewallPolicy as Rule
from .policies import PolicyKey, policy_key
from .snapshot import Snapshot
from .snapshot_audit import audit_snapshot


@dataclass(frozen=True, slots=True)
class Finding:
    severity: str
    kind: str
    ids: tuple[UUID, ...] = field(repr=False)


def covers(a: Rule, b: Rule) -> bool:
    """Within one ordered zone pair, compare modeled selectors conservatively."""
    return (
        a.scope.ip_version == b.scope.ip_version
        and (a.scope.protocol_filter is None or a.scope == b.scope)
        and (a.source.traffic_filter is None or a.source == b.source)
        and (a.destination.traffic_filter is None or a.destination == b.destination)
        and (
            a.states is None
            or (b.states is not None and set(a.states) >= set(b.states))
        )
    )


def analyze(s: Snapshot) -> tuple[Finding, ...]:
    if audit_snapshot(s):
        raise ValueError("Inconsistent inventory")

    out: list[Finding] = []
    groups: dict[PolicyKey, list[Rule]] = defaultdict(list)
    by_id = {p.id: p for p in s.policies}
    used: set[UUID] = set()

    active = set(
        (p.source.zone_id, p.destination.zone_id) for p in s.policies if p.enabled
    )

    for p in s.policies:
        groups[policy_key(p)].append(p)

        for end in (p.source, p.destination):
            if (f := end.filters) is not None:
                used.update(
                    x.list_id
                    for x in (f.addresses, f.ports)
                    if isinstance(x, ListReference)
                )

    for rows in groups.values():
        if len(rows) > 1:
            origins = {p.metadata.origin for p in rows}

            kind = {
                frozenset({"SYSTEM_DEFINED"}): "system",
                frozenset({"USER_DEFINED"}): "user",
            }.get(frozenset(origins), "mixed_or_other")

            severity = "info" if kind == "system" else "review"

            out.append(
                Finding(
                    severity,
                    "duplicate_" + kind,
                    tuple(p.id for p in rows),
                )
            )

    for _, order in s.orders:
        for segment in (order.before, order.after):
            enabled = [
                by_id[i] for i in segment if by_id[i].enabled and by_id[i].states != ()
            ]

            for a, b in combinations(enabled, 2):
                ids = (a.id, b.id)

                forward = covers(a, b)

                if {a.action.type, b.action.type} == {"ALLOW", "BLOCK"} and (
                    forward or covers(b, a)
                ):
                    out.append(Finding("review", "conflict", ids))

                if forward:
                    out.append(Finding("review", "shadow", ids))

                    if (
                        a.action,
                        a.logging_enabled,
                        a.report_flow_enabled,
                    ) == (
                        b.action,
                        b.logging_enabled,
                        b.report_flow_enabled,
                    ):
                        out.append(Finding("review", "redundancy", ids))

    out.extend(
        Finding("info", "unreferenced_list", (x.id,))
        for x in s.lists
        if x.id not in used
    )

    for pair in product((z.id for z in s.zones), repeat=2):
        if pair not in active:
            out.append(Finding("info", "no_enabled_policy", pair))

    return tuple(out)
