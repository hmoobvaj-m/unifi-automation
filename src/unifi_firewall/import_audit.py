"""Offline YAML rehearsal for existing user policies."""

import json
import os
import stat
from hashlib import sha256
from pathlib import Path
from shutil import rmtree
from tempfile import TemporaryDirectory, mkdtemp

import yaml

from .desired import compile_config, observed_pair
from .reconcile import reconcile
from .snapshot import Snapshot
from .snapshot_audit import audit_snapshot


def rehearse_import(
    s: Snapshot,
    parent: Path,
) -> dict[str, int]:
    with TemporaryDirectory(dir=parent) as folder:
        return _write_import(s, Path(folder))


def save_candidate(
    s: Snapshot,
    parent: Path,
) -> Path:
    """Keep a separate, complete, checkpoint-bound review copy."""

    info = parent.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("Unsafe candidate directory")

    root = Path(
        mkdtemp(
            prefix="candidate-",
            dir=parent,
        )
    )

    try:
        report = _write_import(s, root)

        if not report["matching"] or report["unmanaged"]:
            raise ValueError("Incomplete import")

        return parent / root.name

    except BaseException:
        rmtree(root)
        raise


def _write_import(
    s: Snapshot,
    root: Path,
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

    templates: dict[str, dict[str, object]] = {}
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

        fields: dict[str, object] = dict(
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

        key = json.dumps(
            fields,
            sort_keys=True,
            separators=(",", ":"),
        )

        name = "Imported-" + sha256(key.encode()).hexdigest()[:16]

        templates.setdefault(
            key,
            dict(name=name, **fields),
        )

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

    (root / "policies").mkdir(mode=0o700)

    for path, key, data in (
        ("zones.yaml", "zones", list(zones.values())),
        ("network-lists.yaml", "network_lists", []),
        ("templates.yaml", "templates", list(templates.values())),
        ("policies/imported.yaml", "policies", rows),
    ):
        with (root / path).open(
            "x",
            encoding="utf-8",
        ) as stream:
            os.fchmod(stream.fileno(), 0o600)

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
