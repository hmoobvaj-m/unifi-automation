"""Offline policy edits in the private Phase 13 workspace."""

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

import yaml

from .desired import Policies, Policy, compile_config, read
from .reconcile import reconcile

home = Path("backups/phase13")
draft = home / "draft"
base = home / "baseline"


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("Draft check failed")


def fingerprint(cp: Path) -> str:
    h = hashlib.sha256()

    for p in [
        home.parent,
        home,
        cp.parent,
        cp,
        base,
        draft,
        *sorted(base.rglob("*")),
        *sorted(draft.rglob("*")),
    ]:
        i = p.lstat()

        mask = 0o022 if p == home.parent else 0o077

        require(i.st_uid == os.getuid() and not i.st_mode & mask)

        if stat.S_ISDIR(i.st_mode):
            continue

        require(stat.S_ISREG(i.st_mode) and i.st_nlink == 1)

        h.update(json.dumps([str(p), i.st_size]).encode())

        h.update(p.read_bytes())

    return h.hexdigest()


def key(p: Policy) -> str:
    return hashlib.sha256((p.adopt_id or "new:" + p.name).encode()).hexdigest()[:12]


def run(argv: list[str]) -> int:
    from .cli import draft_changes, offline

    parser = argparse.ArgumentParser(prog="unifi-firewall " + argv[0])

    actions = (
        (
            "list",
            "create",
            "edit",
            "enable",
            "disable",
            "move",
        )
        if argv[0] == "policy"
        else (
            "review",
            "approve",
        )
    )

    parser.add_argument(
        "action",
        choices=actions,
    )

    parser.add_argument(
        "args",
        nargs="*",
    )

    parser.add_argument(
        "--details",
        action="store_true",
        help="Show private labels locally",
    )

    a = parser.parse_args(argv[1:])

    args: list[str] = a.args

    try:
        cp = max(
            Path("backups/checkpoints").glob("*.uf"),
            key=lambda p: p.lstat().st_mtime_ns,
        )

        token = fingerprint(cp)

        s = offline(cp)

        original = compile_config(
            base,
            observed=s,
        )

        cfg = compile_config(
            draft,
            observed=s,
        )

        changes = draft_changes(
            original,
            cfg,
            s,
        )

        plan = reconcile(
            cfg,
            s,
            preview=True,
        )["plan"]

        rows = {key(r.policy): r.policy for r in cfg.rules}

        require(len(rows) == len(cfg.rules))

        if a.action in (
            "list",
            "review",
            "approve",
        ):
            require(len(args) == int(a.action == "approve"))

            previous = {key(r.policy): r.policy for r in original.rules}

            for k, p in rows.items():
                if a.action == "list" or previous.get(k) != p:
                    print(
                        k,
                        p.position,
                        p.order,
                        p.enabled,
                    )

                    if a.details:
                        print(
                            json.dumps(
                                [
                                    x.model_dump(exclude={"adopt_id"})
                                    for x in (
                                        previous.get(k),
                                        p,
                                    )
                                    if x is not None
                                ]
                            )
                        )

            print(
                json.dumps(
                    dict(
                        draft=changes,
                        plan=plan,
                    )
                )
            )

            if a.action == "review":
                print("Review token", token)

            if a.action == "approve":
                require(
                    bool(any(changes.values()))
                    and not plan["blocked"]
                    and args[0] == token == fingerprint(cp)
                )

                with (home / ("approved-" + token)).open("x") as f:
                    f.write(token)

                print("Local approval recorded")

            return 0

        require(bool(args))

        if a.action == "create":
            (
                name,
                source,
                destination,
                template,
                position,
                order,
            ) = args

            target = Policy.model_validate(
                dict(
                    name=name,
                    source=source,
                    destination=destination,
                    template=template,
                    position=position,
                    order=int(order),
                    enabled=False,
                )
            )

            relative = Path("policies/draft-additions.yaml")

        else:
            current = rows[args[0]]

            fields = current.model_dump()

            if a.action == "edit":
                _, field, value = args

                require(field in ("name", "template"))

                fields[field] = value

            elif a.action == "move":
                _, position, order = args

                fields.update(
                    position=position,
                    order=int(order),
                )

            else:
                require(len(args) == 1)

                fields["enabled"] = a.action == "enable"

            target = Policy.model_validate(fields)

            relative = next(
                p.relative_to(draft)
                for p in (draft / "policies").glob("*.yaml")
                if current in read(p, Policies).policies
            )

        with tempfile.TemporaryDirectory(
            dir=home,
        ) as tmp:
            staged = shutil.copytree(
                draft,
                Path(tmp) / "next",
            )

            path = staged / relative

            items = read(path, Policies).policies if path.exists() else []

            if a.action == "create":
                items.append(target)

            else:
                items[items.index(rows[args[0]])] = target

            path.write_text(
                yaml.safe_dump(
                    {"policies": [p.model_dump(exclude_none=True) for p in items]},
                    sort_keys=False,
                    allow_unicode=True,
                )
            )

            path.chmod(0o600)

            proposed = compile_config(
                staged,
                observed=s,
            )

            delta = draft_changes(
                original,
                proposed,
                s,
            )

            preview = reconcile(
                proposed,
                s,
                preview=True,
            )["plan"]

            require(not preview["blocked"] and fingerprint(cp) == token)

            backup = Path(
                tempfile.mkdtemp(
                    prefix="undo-",
                    dir=home,
                )
            )

            shutil.copytree(
                draft,
                backup / "draft",
            )

            require(fingerprint(cp) == token)

            os.replace(
                path,
                draft / relative,
            )

        print(
            json.dumps(
                dict(
                    draft=delta,
                    plan=preview,
                    backup=backup.name,
                )
            )
        )

        return 0

    except Exception as exc:
        print(
            "Draft rejected",
            type(exc).__name__,
            file=sys.stderr,
        )

        return 1
