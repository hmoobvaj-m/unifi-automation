"""Offline YAML rehearsal for existing user policies."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from .desired import compile_config, observed_pair
from .reconcile import reconcile
from .snapshot import Snapshot
from .snapshot_audit import audit_snapshot


def rehearse_import(
    s: Snapshot,
    parent: Path,
) -> dict[str, int]:
    if audit_snapshot(s):
        raise ValueError("Inconsistent snapshot")

    zones = {z.id: z.name for z in s.zones}

    positions = {
        uid: (side, i)
        for _, order in s.orders
        for side, ids in (
            ("before", order.before),
            ("after", order.after),
        )
        for i, uid in enumerate(ids, 1)
    }

    templates: list[dict[str, object]] = []
    rows: list[dict[str, object]] = []

    unknown = ports = 0

    for p in s.policies:
        if p.metadata.origin != "USER_DEFINED":
            continue

        proto = p.scope.protocol_filter
        protocol = "ANY"

        if observed_pair(proto):
            protocol = "OBSERVED_TCP_UDP"

        elif proto is not None:
            for protocol in ("TCP", "UDP"):
                if (
                    proto
                    == dict(
                        type="NAMED_PROTOCOL",
                        protocol={"name": protocol},
                        matchOpposite=False,
                    )
                    and proto["matchOpposite"] is False
                ):
                    break
            else:
                unknown += 1
                continue

        src = p.source.traffic_filter
        dst = p.destination.traffic_filter

        if protocol == "ANY" and any("portFilter" in (v or {}) for v in (src, dst)):
            ports += 1

        name = f"Imported-{len(rows) + 1:04d}"

        fields: dict[str, object] = dict(
            name=name,
            protocol=protocol,
            action=p.action.type,
            ip_version=p.scope.ip_version,
            logging=p.logging_enabled,
            report_flow=p.report_flow_enabled,
            return_traffic=bool(p.action.allow_return_traffic),
        )

        if protocol == "OBSERVED_TCP_UDP":
            fields["observed_filter"] = proto

        if p.states is not None:
            fields["states"] = list(p.states)

        if src is not None:
            fields["source_filter"] = src

        if dst is not None:
            fields["destination_filter"] = dst

        templates.append(fields)

        side, index = positions[p.id]

        rows.append(
            dict(
                name=p.name,
                source=zones[p.source.zone_id],
                destination=zones[p.destination.zone_id],
                enabled=p.enabled,
                adopt_id=str(p.id),
                template=name,
                position=side,
                order=index,
            )
        )

    with TemporaryDirectory(dir=parent) as folder:
        root = Path(folder)

        (root / "policies").mkdir(mode=0o700)

        for path, key, data in (
            ("zones.yaml", "zones", list(zones.values())),
            ("network-lists.yaml", "network_lists", []),
            ("templates.yaml", "templates", templates),
            ("policies/imported.yaml", "policies", rows),
        ):
            with (root / path).open(
                "x",
                encoding="utf-8",
            ) as stream:
                yaml.safe_dump(
                    json.loads(json.dumps({key: data})),
                    stream,
                    sort_keys=False,
                )

        cfg = compile_config(root, observed=s)

        report = reconcile(
            cfg,
            s,
            preview=True,
        )

        if (
            report["comparison"]["matching"] != len(rows)
            or report["summary"]["review"]
            or any(report["plan"].values())
        ):
            raise ValueError("Import mismatch")

        return dict(
            report["summary"],
            unknown_protocol=unknown,
            ports_without_protocol=ports,
            matching=len(rows),
        )
