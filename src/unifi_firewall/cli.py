"""Read-only aggregate reporting. Exit 3 means review requested."""

import argparse
import json
import os
import stat
import sys
from collections import Counter
from pathlib import Path
from uuid import UUID

from .analysis import analyze
from .checkpoint import restore
from .client import UniFiClient
from .config import load_settings
from .desired import Desired, compile_config
from .reconcile import reconcile
from .snapshot import Snapshot, collect_snapshot
from .snapshot_audit import audit_snapshot


def report(s: Snapshot, audit: bool) -> dict[str, dict[str, int]]:
    inventory = {
        "networks": len(s.networks),
        "zones": len(s.zones),
        "policies": len(s.policies),
        "enabled": sum(p.enabled for p in s.policies),
        "user_defined": sum(p.metadata.origin == "USER_DEFINED" for p in s.policies),
        "matching_lists": len(s.lists),
        "ordered_pairs": len(s.orders),
        "wan": len(s.wan),
        "vpn_servers": len(s.vpn_server),
        "vpn_tunnels": len(s.tunnel),
    }

    if not audit:
        if audit_snapshot(s):
            raise ValueError("Inconsistent inventory")

        return {"inventory": inventory}

    rows = analyze(s)

    counts = Counter(f.severity for f in rows)

    return {
        "inventory": inventory,
        "summary": {
            "total": len(rows),
            "info": counts["info"],
            "review": counts["review"],
        },
        "candidates": dict(sorted(Counter(f.kind for f in rows).items())),
    }


def offline(path: Path) -> Snapshot:
    settings = load_settings()

    if not (settings.site_id and settings.verify_ssl and settings.dry_run):
        raise ValueError("Unsafe settings")

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

    with os.fdopen(
        os.open(path, flags),
        "rb",
    ) as stream:
        info = os.fstat(stream.fileno())

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise PermissionError("Private checkpoint required")

        return restore(
            stream.read(),
            UUID(settings.site_id),
        )


def draft_changes(
    base: Desired,
    draft: Desired,
    s: Snapshot,
) -> dict[str, int]:
    summary = reconcile(
        base,
        s,
    )["summary"]

    if summary["review"] or summary["unmanaged"]:
        raise ValueError("Baseline is not fully reconciled")

    if (
        base.zones,
        base.networks,
        base.lists,
        base.templates,
    ) != (
        draft.zones,
        draft.networks,
        draft.lists,
        draft.templates,
    ):
        raise ValueError("Only policy edits are allowed")

    original = {r.policy.adopt_id: r.policy for r in base.rules}

    current = {
        r.policy.adopt_id: r.policy
        for r in draft.rules
        if r.policy.adopt_id is not None
    }

    if original.keys() != current.keys():
        raise ValueError("Existing bindings must be preserved")

    pairs = [(original[k], p) for k, p in current.items()]

    return {
        "created": len(draft.rules) - len(current),
        "edited": sum(a != b for a, b in pairs),
        "enabled": sum(not a.enabled and b.enabled for a, b in pairs),
        "disabled": sum(a.enabled and not b.enabled for a, b in pairs),
        "renamed": sum(a.name != b.name for a, b in pairs),
        "retargeted": sum(
            (a.source, a.destination) != (b.source, b.destination) for a, b in pairs
        ),
        "template_changed": sum(a.template != b.template for a, b in pairs),
        "position_changed": sum(a.position != b.position for a, b in pairs),
        "order_changed": sum(a.order != b.order for a, b in pairs),
    }


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else argv

    if raw[:1] in (["policy"], ["draft"]):
        from .manage import run

        return run(raw)

    parser = argparse.ArgumentParser(
        prog="unifi-firewall",
        description="UniFi reports. See also policy --help and draft --help.",
    )

    parser.add_argument(
        "command",
        choices=["inventory", "audit", "validate", "reconcile", "plan"],
    )

    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
    )

    parser.add_argument(
        "--fail-on-review",
        action="store_true",
        help="Exit 3 for review findings",
    )

    parser.add_argument(
        "--config",
        type=Path,
        help="Directory for offline validation",
    )

    parser.add_argument(
        "--checkpoint",
        type=Path,
        help="Use a private checkpoint without controller access",
    )

    parser.add_argument(
        "--baseline",
        type=Path,
        help="Compare a policy draft to a fully matched config",
    )

    args = parser.parse_args(argv)

    if args.baseline is not None and (
        args.command != "plan" or args.checkpoint is None or args.config is None
    ):
        parser.error("--baseline requires plan, --config and --checkpoint")

    if args.checkpoint is not None and args.command not in (
        "validate",
        "reconcile",
        "plan",
    ):
        parser.error("--checkpoint requires validate, reconcile or plan")

    if args.config is not None and args.command not in (
        "validate",
        "reconcile",
        "plan",
    ):
        parser.error("--config requires validate or reconcile or plan")

    if args.fail_on_review and args.command not in ("audit", "reconcile", "plan"):
        parser.error("--fail-on-review requires audit or reconcile or plan")

    try:
        observed = offline(args.checkpoint) if args.checkpoint is not None else None

        if args.command == "validate":
            cfg = compile_config(
                args.config or Path("config"),
                observed=observed,
            )

            data = {
                "validated": {
                    "zones": len(cfg.zones),
                    "networks": len(cfg.networks),
                    "members": sum(len(ref.items or []) for ref in cfg.lists),
                    "lists": len(cfg.lists),
                    "templates": len(cfg.templates),
                    "policies": len(cfg.rules),
                }
            }

        elif observed is not None:
            cfg = compile_config(
                args.config or Path("config"),
                observed=observed,
            )

            data = reconcile(
                cfg,
                observed,
                preview=args.command == "plan",
            )

            if args.baseline is not None:
                base = compile_config(
                    args.baseline,
                    observed=observed,
                )

                data["draft"] = draft_changes(
                    base,
                    cfg,
                    observed,
                )

        else:
            desired = (
                compile_config(args.config or Path("config"))
                if args.command in ("reconcile", "plan")
                else None
            )
            settings = load_settings()

            if not (settings.site_id and settings.verify_ssl and settings.dry_run):
                raise ValueError("Unsafe settings")

            with UniFiClient(settings) as client:
                snapshot = collect_snapshot(
                    client,
                    settings.site_id,
                )

            data = (
                reconcile(desired, snapshot, preview=args.command == "plan")
                if desired is not None
                else report(
                    snapshot,
                    args.command == "audit",
                )
            )

    except Exception as exc:
        print(
            f"Report failed ({type(exc).__name__})",
            file=sys.stderr,
        )
        return 1

    if args.format == "json":
        print(json.dumps(data, sort_keys=True))

    else:
        for section, values in data.items():
            print(section.upper())

            for label, count in values.items():
                print(f"  {label.replace('_', ' '):<28} {count:>6}")

    return (
        3
        if args.fail_on_review
        and (data["summary"]["review"] or any(data.get("draft", {}).values()))
        else 0
    )
