"""Read-only aggregate reporting. Exit 3 means review requested."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .analysis import analyze
from .client import UniFiClient
from .config import load_settings
from .desired import compile_config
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="unifi-firewall",
        description="Read-only UniFi reports",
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

    args = parser.parse_args(argv)

    if args.config is not None and args.command not in (
        "validate",
        "reconcile",
        "plan",
    ):
        parser.error("--config requires validate or reconcile or plan")

    if args.fail_on_review and args.command not in ("audit", "reconcile", "plan"):
        parser.error("--fail-on-review requires audit or reconcile or plan")

    try:
        if args.command == "validate":
            cfg = compile_config(args.config or Path("config"))

            data = {
                "validated": {
                    "zones": len(cfg.zones),
                    "lists": len(cfg.lists),
                    "templates": len(cfg.templates),
                    "policies": len(cfg.rules),
                }
            }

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

    return 3 if args.fail_on_review and data["summary"]["review"] else 0
