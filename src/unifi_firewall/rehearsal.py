"""In-memory rehearsal only. No HTTP transport or controller credentials."""

from copy import deepcopy
from dataclasses import dataclass, replace
from uuid import UUID

from .desired import Desired
from .reconcile import reconcile
from .snapshot import Snapshot


@dataclass(frozen=True, slots=True, repr=False)
class Operation:
    name: str
    uid: UUID | None
    logging: bool


@dataclass(frozen=True, slots=True, repr=False)
class Rehearsal:
    baseline: Snapshot
    steps: tuple[Operation, ...]


def prepare(
    cfg: Desired,
    s: Snapshot,
    allowed: frozenset[str],
) -> Rehearsal:
    result = reconcile(cfg, s, preview=True)

    steps: list[Operation] = []

    for i, r in enumerate(cfg.rules, 1):
        entry = result[f"rule_{i:04d}"]

        p, t = r.policy, r.settings

        if "unchanged" in entry:
            continue

        pair = {p.source, p.destination}

        if not pair <= allowed or {name.strip().casefold() for name in pair} & {
            "management",
            "administration",
            "gateway",
            "system",
        }:
            raise ValueError("Protected zone")

        if any(
            (
                t.source_filter,
                t.destination_filter,
                t.source_list,
                t.destination_list,
                t.source_ports,
                t.ports,
            )
        ):
            raise ValueError("Filtered operation unavailable in rehearsal")

        if "create_candidate" in entry and not p.enabled:
            steps.append(
                Operation(
                    p.name,
                    None,
                    t.logging,
                )
            )

        elif set(entry) == {"update_candidate", "changed", "logging"} and p.adopt_id:
            steps.append(
                Operation(
                    p.name,
                    UUID(p.adopt_id),
                    t.logging,
                )
            )

        else:
            raise ValueError("Unsupported operation")

    return Rehearsal(
        deepcopy(s),
        tuple(steps),
    )


def simulate(
    plan: Rehearsal,
    current: Snapshot,
    *,
    fail_at: int = 0,
) -> dict[str, int]:
    if (
        replace(
            plan.baseline,
            started=current.started,
            finished=current.finished,
            seconds=current.seconds,
        )
        != current
    ):
        raise ValueError("Stale rehearsal")

    store = {
        str(p.id): (
            p.enabled,
            p.logging_enabled,
        )
        for p in current.policies
    }

    backup = store.copy()

    done = 0

    try:
        for step in plan.steps:
            key = str(step.uid) if step.uid else "new:" + step.name

            enabled = store[key][0] if step.uid else False

            store[key] = (
                enabled,
                step.logging,
            )

            done += 1

            if done == fail_at:
                store[key] = (
                    enabled,
                    not step.logging,
                )

            if store[key] != (enabled, step.logging):
                raise RuntimeError("Verification failed")

    except RuntimeError:
        store = backup.copy()

        return {
            "attempted": done,
            "restored": int(store == backup),
            "writes": 0,
        }

    return {
        "verified": done,
        "restored": 0,
        "writes": 0,
    }
