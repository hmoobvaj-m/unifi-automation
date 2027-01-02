import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import pytest

from unifi_firewall.analysis import analyze
from unifi_firewall.cli import main, report
from unifi_firewall.client import Site
from unifi_firewall.desired import Desired, Policy, Rule, Template
from unifi_firewall.models.matching import PortList
from unifi_firewall.models.network import Network
from unifi_firewall.models.policy import FirewallPolicy
from unifi_firewall.models.zone import FirewallZone
from unifi_firewall.ordering import PolicyOrder
from unifi_firewall.reconcile import reconcile
from unifi_firewall.snapshot import Snapshot
from unifi_firewall.snapshot_audit import audit_snapshot

a, b, n, p = [UUID(int=i) for i in range(1, 5)]


def sample() -> Snapshot:
    now = datetime.now(UTC)

    net = Network.model_validate(
        {
            "id": n,
            "name": "Demo",
            "enabled": True,
            "default": True,
            "management": "DEMO",
            "zoneId": a,
        }
    )

    zones = tuple(
        FirewallZone.model_validate(
            {
                "id": zone,
                "name": "Demo",
                "networkIds": ids,
            }
        )
        for zone, ids in [(a, [n]), (b, [])]
    )

    policy = FirewallPolicy.model_validate(
        {
            "id": p,
            "name": "Demo",
            "index": 1,
            "enabled": True,
            "metadata": {
                "origin": "USER_DEFINED",
            },
            "action": {
                "type": "ALLOW",
            },
            "source": {
                "zoneId": a,
                "trafficFilter": {
                    "networkFilter": {
                        "networkIds": [n],
                    }
                },
            },
            "destination": {
                "zoneId": b,
            },
            "ipProtocolScope": {
                "ipVersion": "IPV4",
            },
            "loggingEnabled": False,
            "reportFlowEnabled": True,
        }
    )

    order = PolicyOrder.model_validate(
        {
            "orderedFirewallPolicyIds": {
                "beforeSystemDefined": [p],
                "afterSystemDefined": [],
            }
        }
    )

    return Snapshot(
        now,
        now,
        0.1,
        Site(id=UUID(int=10), name="Demo"),
        (net,),
        zones,
        (policy,),
        (),
        frozenset(),
        frozenset(),
        frozenset(),
        (((a, b), order),),
    )


def test_consistent() -> None:
    s = sample()

    assert audit_snapshot(s) == {}

    assert audit_snapshot(replace(s, policies=(), orders=())) == {}


def test_orders() -> None:
    s = sample()

    assert audit_snapshot(replace(s, orders=())) == {"missing_pairs": 1}

    assert audit_snapshot(replace(s, orders=s.orders * 2)) == {"duplicate_pairs": 1}

    assert audit_snapshot(replace(s, policies=())) == {
        "extra_pairs": 1,
        "order_unexpected": 1,
    }


def test_members() -> None:
    s = sample()

    assert audit_snapshot(replace(s, networks=())) == {
        "unresolved": 1,
        "unknown_filter_network": 1,
    }

    assert audit_snapshot(replace(s, wan=frozenset({n}))) == {
        "ambiguous": 1,
    }

    assert audit_snapshot(replace(s, zones=s.zones[:1])) == {
        "unknown_policy_zone": 1,
    }


def test_invalid_filter() -> None:
    s = sample()

    policy = s.policies[0]

    endpoint = policy.source.model_copy(
        update={
            "traffic_filter": {
                "networkFilter": {},
            },
        }
    )

    bad = policy.model_copy(update={"source": endpoint})

    assert audit_snapshot(replace(s, policies=(bad,))) == {
        "invalid_network_filter": 1,
    }


def test_system_only() -> None:
    s = sample()

    policy = s.policies[0]

    metadata = policy.metadata.model_copy(update={"origin": "SYSTEM_DEFINED"})

    system = policy.model_copy(update={"metadata": metadata})

    assert (
        audit_snapshot(
            replace(
                s,
                policies=(system,),
                orders=(),
            )
        )
        == {}
    )


def test_analysis() -> None:
    s = sample()

    with pytest.raises(ValueError):
        analyze(replace(s, orders=()))

    x = s.policies[0]

    y = x.model_copy(update={"id": UUID(int=100), "index": 2})

    order = s.orders[0][1].model_copy(update={"before": (x.id, y.id)})

    pair = replace(
        s,
        policies=(x, y),
        orders=(((a, b), order),),
    )

    def kinds(t: Snapshot) -> list[str]:
        return [f.kind for f in analyze(t) if f.severity == "review"]

    assert kinds(pair) == [
        "duplicate_user",
        "shadow",
        "redundancy",
    ]

    block = y.model_copy(
        update={"action": y.action.model_copy(update={"type": "BLOCK"})}
    )

    assert kinds(replace(pair, policies=(x, block))) == ["conflict", "shadow"]

    assert (
        kinds(
            replace(
                pair,
                policies=(
                    x,
                    y.model_copy(update={"enabled": False}),
                ),
            )
        )
        == []
    )

    broad = block.model_copy(
        update={
            "source": x.source.model_copy(
                update={
                    "filters": None,
                    "traffic_filter": None,
                }
            )
        }
    )

    assert kinds(replace(pair, policies=(x, broad))) == ["conflict"]

    assert kinds(
        replace(
            pair,
            policies=(
                x,
                y.model_copy(update={"states": ("UNKNOWN",)}),
            ),
        )
    ) == ["shadow", "redundancy"]

    system = tuple(
        r.model_copy(
            update={
                "metadata": r.metadata.model_copy(update={"origin": "SYSTEM_DEFINED"})
            }
        )
        for r in (x, y)
    )

    findings = analyze(replace(s, policies=system, orders=()))

    assert findings[0].kind == "duplicate_system"
    assert findings[0].severity == "info"
    assert str(x.id) not in repr(findings)

    assert kinds(replace(s, policies=(x, system[1]))) == ["duplicate_mixed_or_other"]


def test_coverage_and_lists() -> None:
    s = sample()

    item = PortList(
        id=UUID(int=30),
        name="example",
        type="PORTS",
        items=(),
    )

    t = replace(s, lists=(item,))

    assert [f.kind for f in analyze(t)] == ["unreferenced_list"] + [
        "no_enabled_policy"
    ] * 3

    x = s.policies[0]

    end = type(x.source).model_validate(
        {
            "zoneId": a,
            "trafficFilter": {
                "portFilter": {
                    "type": "TRAFFIC_MATCHING_LIST",
                    "trafficMatchingListId": item.id,
                    "matchOpposite": False,
                }
            },
        }
    )

    y = x.model_copy(update={"source": end, "enabled": False})

    assert [f.kind for f in analyze(replace(t, policies=(y,)))] == [
        "no_enabled_policy"
    ] * 4


def test_reports() -> None:
    s = sample()

    assert report(s, False)["inventory"]["policies"] == 1

    assert report(s, True)["summary"] == {
        "total": 3,
        "info": 3,
        "review": 0,
    }

    with pytest.raises(ValueError):
        report(replace(s, orders=()), False)


def test_cli(capsys: pytest.CaptureFixture[str]) -> None:
    with (
        patch("unifi_firewall.cli.load_settings") as load,
        patch("unifi_firewall.cli.UniFiClient") as client,
        patch("unifi_firewall.cli.collect_snapshot") as collect,
    ):
        load.return_value.dry_run = False

        assert main(["audit"]) == 1

        client.assert_not_called()

        load.return_value.dry_run = True

        collect.side_effect = RuntimeError("PRIVATE")

        assert main(["audit"]) == 1

        captured = capsys.readouterr()

        assert not captured.out
        assert "PRIVATE" not in captured.err

        collect.side_effect = None
        collect.return_value = sample()

        assert main(["inventory"]) == 0

        assert "INVENTORY" in capsys.readouterr().out

        assert main(["audit", "--format", "json", "--fail-on-review"]) == 0

        raw = capsys.readouterr().out

        assert json.loads(raw) == report(sample(), True)

        assert "Demo" not in raw
        assert str(p) not in raw

        with patch(
            "unifi_firewall.cli.report",
            return_value={"summary": {"review": 1}},
        ):
            assert main(["audit", "--fail-on-review"]) == 3
            assert main(["audit"]) == 0

        with pytest.raises(SystemExit) as err:
            main(["inventory", "--fail-on-review"])

        assert err.value.code == 2


def test_reconcile() -> None:
    s = sample()

    x = s.policies[0]

    z = s.zones[1].model_copy(update={"name": "Target"})

    y = x.model_copy(
        update={
            "source": x.source.model_copy(
                update={
                    "traffic_filter": None,
                    "filters": None,
                }
            )
        }
    )

    good = replace(
        s,
        zones=(s.zones[0], z),
        policies=(y,),
    )

    cfg = Desired(
        zones=("Demo", "Target"),
        lists=(),
        templates=(),
        rules=(),
    )

    assert (
        reconcile(
            cfg,
            good,
        )["summary"]["unmanaged"]
        == 1
    )

    with pytest.raises(ValueError):
        reconcile(cfg, replace(s, orders=()))

    t = Template(
        name="Web",
        action="ALLOW",
    )

    row = Policy(
        name="Demo",
        source="Demo",
        destination="Target",
        position="before",
        order=1,
        template="Web",
        adopt_id=str(p),
    )

    def check(
        policy: Policy,
        snap: Snapshot,
        kind: str,
        settings: Template = t,
    ) -> None:
        rule = Rule(
            policy=policy,
            settings=settings,
        )

        data = cfg.model_copy(update={"rules": (rule,)})

        result = reconcile(
            data,
            snap,
            preview=True,
        )

        assert result["rule_0001"][kind] == 1

        assert result["plan"]["writes"] == result["plan"]["deletes"] == 0

        assert "Demo" not in json.dumps(result)

        assert (
            reconcile(
                data,
                snap,
            )["comparison"][kind]
            == 1
        )

    check(row, good, "matching")

    check(row, s, "unresolved")

    check(
        row.model_copy(update={"adopt_id": None}),
        good,
        "collision",
    )

    check(
        row.model_copy(
            update={
                "adopt_id": None,
                "name": "Other",
            }
        ),
        good,
        "missing",
    )

    check(
        row.model_copy(update={"adopt_id": str(n)}),
        good,
        "invalid_binding",
    )

    check(
        row.model_copy(update={"position": "after"}),
        good,
        "changed",
    )

    check(
        row,
        good,
        "changed",
        Template(
            name="Web",
            action="BLOCK",
            protocol="TCP",
        ),
    )

    check(
        row,
        replace(
            good,
            policies=(y.model_copy(update={"states": ("UNKNOWN",)}),),
        ),
        "unsupported",
    )

    taken = y.model_copy(
        update={
            "id": UUID(int=90),
            "index": 2,
            "name": "Taken",
        }
    )

    order = good.orders[0][1].model_copy(update={"before": (y.id, taken.id)})

    two = replace(
        good,
        policies=(y, taken),
        orders=(((a, b), order),),
    )

    check(
        row.model_copy(update={"name": "Taken"}),
        two,
        "collision",
    )

    first = row.model_copy(
        update={
            "adopt_id": str(taken.id),
            "name": "Taken",
        }
    )

    second = row.model_copy(update={"order": 2})

    data = cfg.model_copy(
        update={
            "rules": (
                Rule(
                    policy=first,
                    settings=t,
                ),
                Rule(
                    policy=second,
                    settings=Template(
                        name="Deny",
                        action="BLOCK",
                    ),
                ),
            )
        }
    )

    result = reconcile(
        data,
        two,
        preview=True,
    )

    assert result["rule_0002"]["relative_order"] == 1
    assert result["rule_0002"]["action"] == 1
    assert result["plan"]["updates"] == 1
    assert result["plan"]["blocked"] == 0

    with (
        patch("unifi_firewall.cli.load_settings"),
        patch("unifi_firewall.cli.UniFiClient"),
        patch(
            "unifi_firewall.cli.collect_snapshot",
            return_value=two,
        ),
        patch(
            "unifi_firewall.cli.compile_config",
            return_value=data,
        ),
    ):
        assert main(["plan", "--format", "json", "--fail-on-review"]) == 3

    from unifi_firewall.rehearsal import prepare, simulate

    allowed = frozenset(cfg.zones)

    changed = Rule(
        policy=row,
        settings=Template(
            name="Web",
            action="ALLOW",
            logging=True,
        ),
    )

    new = Rule(
        policy=row.model_copy(
            update={
                "name": "New",
                "enabled": False,
                "adopt_id": None,
                "order": 2,
            }
        ),
        settings=t,
    )

    batch = cfg.model_copy(update={"rules": (changed, new)})

    plan = prepare(batch, good, allowed)

    assert simulate(plan, good)["verified"] == 2

    assert (
        simulate(
            plan,
            good,
            fail_at=2,
        )["restored"]
        == 1
    )

    assert not y.logging_enabled

    assert not prepare(
        cfg.model_copy(
            update={
                "rules": (
                    Rule(
                        policy=row,
                        settings=t,
                    ),
                )
            }
        ),
        good,
        allowed,
    ).steps

    with pytest.raises(ValueError):
        simulate(plan, two)

    with pytest.raises(ValueError):
        prepare(batch, good, frozenset())

    with pytest.raises(ValueError):
        prepare(data, two, allowed)

    check(
        row,
        replace(
            good,
            policies=(y.model_copy(update={"states": ("NEW",)}),),
        ),
        "changed",
    )

    check(
        row,
        replace(
            good,
            policies=(y.model_copy(update={"report_flow_enabled": False}),),
        ),
        "changed",
    )

    assert (
        simulate(
            plan,
            replace(good, seconds=99),
        )["verified"]
        == 2
    )

    scope = y.scope.model_copy(
        update={
            "ip_version": "IPV4_AND_IPV6",
            "protocol_filter": {
                "type": "NAMED_PROTOCOL",
                "protocol": {"name": "TCP"},
                "matchOpposite": False,
            },
        }
    )

    dual = y.model_copy(update={"scope": scope})

    check(
        row,
        replace(good, policies=(dual,)),
        "matching",
        Template(
            name="Web",
            action="ALLOW",
            protocol="TCP",
            ip_version="IPV4_AND_IPV6",
        ),
    )


def test_checkpoint(tmp_path: Path) -> None:
    from unittest.mock import MagicMock

    from unifi_firewall.checkpoint import codec, restore, save

    s = sample()

    folder = tmp_path / "private"

    path = save(s, folder)

    data = path.read_bytes()

    copy = restore(
        data,
        s.site.id,
    )

    assert codec.dump_json(
        copy,
        by_alias=True,
    ) == codec.dump_json(
        s,
        by_alias=True,
    )

    assert not path.stat().st_mode & 0o077

    assert save(s, folder) != path

    for bad in (
        data + b"!",
        data.replace(b"UF-1", b"UF-2"),
        b"bad",
    ):
        with pytest.raises(ValueError):
            restore(bad, s.site.id)

    with pytest.raises(ValueError):
        restore(
            data,
            UUID(int=99),
        )

    with pytest.raises(ValueError):
        save(
            replace(s, orders=()),
            folder,
        )

    fake = MagicMock()

    fake.fileno.return_value = 0
    fake.read.return_value = b"bad"

    with (
        patch("unifi_firewall.checkpoint.NamedTemporaryFile") as temp,
        patch("unifi_firewall.checkpoint.os.fsync"),
    ):
        temp.return_value.__enter__.return_value = fake

        with pytest.raises(OSError):
            save(s, folder)

    folder.chmod(0o755)

    with pytest.raises(PermissionError):
        save(s, folder)


def test_filter_plan() -> None:
    from unifi_firewall.rehearsal import prepare

    s = sample()

    z = s.zones[1].model_copy(update={"name": "Target"})

    x = s.policies[0]

    raw = {
        "type": "NETWORK",
        "networkFilter": {
            "networkIds": [str(n)],
            "matchOpposite": False,
        },
    }

    y = x.model_copy(
        update={
            "source": type(x.source).model_validate(
                {
                    "zoneId": a,
                    "trafficFilter": raw,
                }
            )
        }
    )

    snap = replace(
        s,
        zones=(s.zones[0], z),
        policies=(y,),
    )

    row = Policy(
        name="Demo",
        source="Demo",
        destination="Target",
        position="before",
        order=1,
        template="Web",
        adopt_id=str(p),
    )

    def make(v: object) -> Desired:
        t = Template.model_validate(
            {
                "name": "Web",
                "action": "ALLOW",
                "source_filter": v,
                "logging": True,
            }
        )

        return Desired(
            zones=("Demo", "Target"),
            lists=(),
            templates=(t,),
            rules=(
                Rule(
                    policy=row,
                    settings=t,
                ),
            ),
        )

    cfg = make(raw)

    assert (
        reconcile(
            cfg,
            snap,
            preview=True,
        )["rule_0001"]["logging"]
        == 1
    )

    with pytest.raises(ValueError):
        prepare(
            cfg,
            snap,
            frozenset(cfg.zones),
        )

    missing = make(
        {
            "type": "PORT",
            "portFilter": {
                "type": "TRAFFIC_MATCHING_LIST",
                "trafficMatchingListId": str(n),
                "matchOpposite": False,
            },
        }
    )

    assert (
        reconcile(
            missing,
            snap,
        )["comparison"]["unresolved"]
        == 1
    )


def test_import_identity(tmp_path: Path) -> None:
    from unifi_firewall.desired import compile_config

    s = sample()

    z = s.zones[1].model_copy(update={"name": " Gateway"})

    x = s.policies[0]

    x = x.model_copy(
        update={
            "name": " Demo",
            "source": type(x.source).model_validate({"zoneId": a}),
        }
    )

    y = x.model_copy(
        update={
            "id": UUID(int=99),
            "index": 2,
            "enabled": False,
        }
    )

    order = s.orders[0][1].model_copy(update={"before": (x.id, y.id)})

    snap = replace(
        s,
        zones=(s.zones[0], z),
        policies=(x, y),
        orders=(((a, b), order),),
    )

    (tmp_path / "zones.yaml").write_text('zones: [Demo, " Gateway"]')

    (tmp_path / "templates.yaml").write_text("templates: [{name: Web, action: ALLOW}]")

    (tmp_path / "network-lists.yaml").write_text("network_lists: []")

    folder = tmp_path / "policies"
    folder.mkdir()

    path = folder / "rules.yaml"

    rows = [
        dict(
            name=r.name,
            source="Demo",
            destination=z.name,
            template="Web",
            enabled=r.enabled,
            order=r.index,
            position="before",
            adopt_id=str(r.id),
        )
        for r in (x, y)
    ]

    path.write_text(json.dumps({"policies": rows}))

    cfg = compile_config(tmp_path)

    assert (
        reconcile(
            cfg,
            snap,
        )["comparison"]["matching"]
        == 2
    )

    for bad in (
        dict(rows[1], adopt_id=None),
        dict(rows[1], adopt_id=None, name="Demo"),
        dict(rows[1], adopt_id=str(x.id)),
    ):
        path.write_text(json.dumps({"policies": [rows[0], bad]}))

        with pytest.raises(ValueError):
            compile_config(tmp_path)


def test_yaml_rehearsal(tmp_path: Path) -> None:
    from unifi_firewall.import_audit import rehearse_import

    s = sample()

    z = s.zones[1].model_copy(update={"name": " Gateway"})

    x = s.policies[0]

    endpoint = type(x.source)

    port = {
        "type": "PORT",
        "portFilter": {
            "type": "PORTS",
            "matchOpposite": False,
            "items": [
                {
                    "type": "PORT_NUMBER",
                    "value": 443,
                }
            ],
        },
    }

    x = x.model_copy(
        update={
            "name": " Demo",
            "states": ("NEW",),
            "source": endpoint.model_validate(
                {
                    "zoneId": a,
                    "trafficFilter": port,
                }
            ),
            "destination": endpoint.model_validate(
                {
                    "zoneId": b,
                    "trafficFilter": port,
                }
            ),
        }
    )

    def variant(
        i: int,
        proto: object,
    ) -> FirewallPolicy:
        return x.model_copy(
            update={
                "id": UUID(int=100 + i),
                "index": i,
                "scope": x.scope.model_copy(update={"protocol_filter": proto}),
            }
        )

    y = variant(
        2,
        dict(
            type="NAMED_PROTOCOL",
            protocol={"name": "UDP"},
            matchOpposite=False,
        ),
    )

    u = variant(3, {"type": "OTHER"})

    w = variant(4, None).model_copy(
        update={
            "source": endpoint.model_validate({"zoneId": a}),
            "destination": s.policies[0].destination,
            "states": None,
        }
    )

    system = w.model_copy(
        update={
            "id": UUID(int=120),
            "index": 5,
            "metadata": w.metadata.model_copy(update={"origin": "SYSTEM_DEFINED"}),
        }
    )

    order = s.orders[0][1].model_copy(
        update={
            "before": (
                x.id,
                y.id,
                u.id,
                w.id,
            )
        }
    )

    snap = replace(
        s,
        zones=(s.zones[0], z),
        policies=(x, y, u, w, system),
        orders=(((a, b), order),),
    )

    assert rehearse_import(snap, tmp_path) == dict(
        desired=3,
        matching=3,
        review=0,
        bound=3,
        unmanaged=1,
        excluded=1,
        unknown_protocol=1,
        ports_without_protocol=1,
    )

    with pytest.raises(
        ValueError,
        match="Inconsistent",
    ):
        rehearse_import(
            replace(snap, orders=()),
            tmp_path,
        )

    with (
        patch(
            "unifi_firewall.import_audit.reconcile",
            return_value={"comparison": {"matching": 0}},
        ),
        pytest.raises(
            ValueError,
            match="mismatch",
        ),
    ):
        rehearse_import(snap, tmp_path)

    assert not list(tmp_path.iterdir())


def test_observed_port_guard(tmp_path: Path) -> None:
    from unifi_firewall.desired import compile_config

    s = sample()
    x = s.policies[0]

    port = dict(
        type="PORT",
        portFilter=dict(
            type="PORTS",
            matchOpposite=False,
            items=[
                dict(
                    type="PORT_NUMBER",
                    value=443,
                )
            ],
        ),
    )

    src = type(x.source).model_validate(
        {
            "zoneId": a,
            "trafficFilter": port,
        }
    )

    x = x.model_copy(update={"source": src})

    snap = replace(
        s,
        policies=(x,),
        zones=(
            s.zones[0],
            s.zones[1].model_copy(update={"name": "Gateway"}),
        ),
    )

    (tmp_path / "zones.yaml").write_text("zones: [Demo, Gateway]")

    (tmp_path / "network-lists.yaml").write_text("network_lists: []")

    (tmp_path / "templates.yaml").write_text(
        json.dumps(
            {
                "templates": [
                    dict(
                        name="Web",
                        action="ALLOW",
                        source_filter=port,
                    )
                ]
            }
        )
    )

    folder = tmp_path / "policies"
    folder.mkdir()

    path = folder / "rules.yaml"

    row = dict(
        name="Demo",
        source="Demo",
        destination="Gateway",
        position="before",
        order=1,
        template="Web",
        adopt_id=str(x.id),
    )

    path.write_text(json.dumps({"policies": [row]}))

    with pytest.raises(
        ValueError,
        match="Explicit port",
    ):
        compile_config(tmp_path)

    with pytest.raises(
        ValueError,
        match="Explicit port",
    ):
        compile_config(tmp_path, observed=s)

    assert (
        len(
            compile_config(
                tmp_path,
                observed=snap,
            ).rules
        )
        == 1
    )

    for rows in (
        [],
        [
            row,
            dict(
                row,
                name="New",
                order=2,
                adopt_id=None,
            ),
        ],
    ):
        path.write_text(json.dumps({"policies": rows}))

        with pytest.raises(
            ValueError,
            match="Explicit port",
        ):
            compile_config(
                tmp_path,
                observed=snap,
            )


def test_observed_pair(tmp_path: Path) -> None:
    from unifi_firewall.desired import compile_config
    from unifi_firewall.import_audit import rehearse_import

    s = sample()
    x = s.policies[0]

    raw = {
        "type": "SYNTHETIC",
        "group": {
            "name": "TCP_UDP",
        },
    }

    x = x.model_copy(
        update={
            "source": type(x.source).model_validate({"zoneId": a}),
            "scope": x.scope.model_copy(update={"protocol_filter": raw}),
        }
    )

    snap = replace(
        s,
        policies=(x,),
        zones=(
            s.zones[0],
            s.zones[1].model_copy(update={"name": "Gateway"}),
        ),
    )

    assert (
        rehearse_import(
            snap,
            tmp_path,
        )["matching"]
        == 1
    )

    data = dict(
        name="Pair",
        action="ALLOW",
        protocol="OBSERVED_TCP_UDP",
        observed_filter=raw,
    )

    for bad in (
        dict(data, protocol="ANY"),
        dict(
            data,
            observed_filter=dict(
                raw,
                matchOpposite=True,
            ),
        ),
    ):
        with pytest.raises(ValueError):
            Template.model_validate(bad)

    (tmp_path / "zones.yaml").write_text("zones: [Demo, Gateway]")

    (tmp_path / "network-lists.yaml").write_text("network_lists: []")

    (tmp_path / "templates.yaml").write_text(json.dumps({"templates": [data]}))

    folder = tmp_path / "policies"
    folder.mkdir()

    row = dict(
        name="Demo",
        source="Demo",
        destination="Gateway",
        position="before",
        order=1,
        template="Pair",
        adopt_id=str(x.id),
    )

    path = folder / "rules.yaml"

    path.write_text(json.dumps({"policies": [row]}))

    with pytest.raises(
        ValueError,
        match="exact binding",
    ):
        compile_config(tmp_path)

    cfg = compile_config(
        tmp_path,
        observed=snap,
    )

    assert (
        reconcile(
            cfg,
            replace(
                snap,
                policies=s.policies,
            ),
            preview=True,
        )["plan"]["blocked"]
        == 1
    )

    del row["adopt_id"]

    path.write_text(json.dumps({"policies": [row]}))

    with pytest.raises(
        ValueError,
        match="exact binding",
    ):
        compile_config(
            tmp_path,
            observed=snap,
        )


def test_save_candidate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from unifi_firewall.desired import compile_config
    from unifi_firewall.import_audit import save_candidate

    s = sample()

    z = s.zones[1].model_copy(update={"name": " Gateway"})

    x = s.policies[0]

    x = x.model_copy(
        update={
            "name": " Demo",
            "source": type(x.source).model_validate({"zoneId": a}),
        }
    )

    y = x.model_copy(
        update={
            "id": UUID(int=99),
            "index": 2,
            "enabled": False,
        }
    )

    order = s.orders[0][1].model_copy(
        update={
            "before": (x.id, y.id),
        }
    )

    snap = replace(
        s,
        zones=(s.zones[0], z),
        policies=(x, y),
        orders=(((a, b), order),),
    )

    monkeypatch.chdir(tmp_path)
    parent = Path("imports")
    parent.mkdir(mode=0o700)

    before = set(parent.iterdir())

    one = save_candidate(snap, parent)

    assert set(parent.iterdir()) == before | {one}
    two = save_candidate(snap, parent)

    assert one != two

    cfg = compile_config(
        one,
        observed=snap,
    )

    assert len(cfg.templates) == 1

    assert [r.policy.enabled for r in cfg.rules] == [True, False]

    for path in one.rglob("*.yaml"):
        assert path.stat().st_mode & 0o777 == 0o600

        assert path.read_bytes() == (two / path.relative_to(one)).read_bytes()

    bad = y.model_copy(
        update={
            "scope": y.scope.model_copy(
                update={
                    "protocol_filter": {
                        "type": "OTHER",
                    }
                }
            )
        }
    )

    with pytest.raises(
        ValueError,
        match="Incomplete",
    ):
        save_candidate(
            replace(
                snap,
                policies=(x, bad),
            ),
            parent,
        )

    assert set(parent.iterdir()) == {one, two}

    parent.chmod(0o755)

    with pytest.raises(
        ValueError,
        match="Unsafe",
    ):
        save_candidate(snap, parent)


def test_checkpoint_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from unifi_firewall.checkpoint import save
    from unifi_firewall.import_audit import save_candidate

    s = sample()
    x = s.policies[0]

    x = x.model_copy(
        update={
            "source": type(x.source).model_validate({"zoneId": a}),
            "scope": x.scope.model_copy(
                update={
                    "protocol_filter": {
                        "type": "SYNTHETIC",
                        "group": {
                            "name": "TCP_UDP",
                        },
                    }
                }
            ),
        }
    )

    snap = replace(
        s,
        policies=(x,),
        zones=(
            s.zones[0],
            s.zones[1].model_copy(update={"name": "Gateway"}),
        ),
    )

    path = save(
        snap,
        tmp_path / "private",
    )

    folder = save_candidate(
        snap,
        path.parent,
    )

    args = [
        "--config",
        str(folder),
        "--checkpoint",
        str(path),
        "--format",
        "json",
    ]

    with (
        patch("unifi_firewall.cli.load_settings") as load,
        patch("unifi_firewall.cli.UniFiClient") as client,
    ):
        settings = load.return_value
        settings.site_id = str(s.site.id)

        for command in (
            "validate",
            "reconcile",
            "plan",
        ):
            assert main([command, *args]) == 0

            result = json.loads(capsys.readouterr().out)

            if command == "validate":
                assert result["validated"]["policies"] == 1

            else:
                assert result["comparison"]["matching"] == 1

        assert not any(result["plan"].values())

        changed = replace(
            snap,
            policies=(x.model_copy(update={"enabled": False}),),
        )

        drift = save(
            changed,
            path.parent,
        )

        assert (
            main(
                [
                    "plan",
                    *args,
                    "--checkpoint",
                    str(drift),
                    "--fail-on-review",
                ]
            )
            == 3
        )

        settings.dry_run = False

        assert main(["validate", *args]) == 1

        settings.dry_run = True
        settings.site_id = str(UUID(int=42))

        assert main(["plan", *args]) == 1

        settings.site_id = str(s.site.id)

        path.chmod(0o644)

        assert main(["reconcile", *args]) == 1

        path.chmod(0o600)

        path.write_bytes(b"invalid")

        assert main(["plan", *args]) == 1

        with pytest.raises(SystemExit):
            main(
                [
                    "inventory",
                    "--checkpoint",
                    str(path),
                ]
            )

        client.assert_not_called()


def test_resource_inventory(tmp_path: Path) -> None:
    from unifi_firewall.desired import compile_config

    s = sample()

    net = s.networks[0].model_copy(update={"vlan_id": 10})

    ports = PortList.model_validate(
        dict(
            id=UUID(int=70),
            name="Web",
            type="PORTS",
            items=[
                dict(
                    type="PORT_NUMBER",
                    value=v,
                )
                for v in (80, 443)
            ],
        )
    )

    s = replace(
        s,
        networks=(net,),
        lists=(ports,),
        zones=(
            s.zones[0],
            s.zones[1].model_copy(update={"name": "Other"}),
        ),
    )

    (tmp_path / "zones.yaml").write_text("zones: [Demo, Other]")

    (tmp_path / "templates.yaml").write_text("templates: []")

    folder = tmp_path / "policies"
    folder.mkdir()

    (folder / "a.yaml").write_text("policies: []")

    group = tmp_path / "network-lists.yaml"
    network = tmp_path / "networks.yaml"

    group.write_text("network_lists: [{name: Web, kind: PORTS, items: [443, 80]}]")

    with pytest.raises(
        ValueError,
        match="networks.yaml",
    ):
        compile_config(
            tmp_path,
            observed=s,
        )

    row = dict(
        name="Demo",
        zone="Demo",
        vlan_id=10,
        enabled=True,
    )

    network.write_text(json.dumps({"networks": [row]}))

    with pytest.raises(
        ValueError,
        match="snapshot",
    ):
        compile_config(tmp_path)

    assert (
        compile_config(
            tmp_path,
            observed=s,
        )
        .networks[0]
        .enabled
    )

    for items in (
        ", items: [80]",
        "",
        ", items: [80, 443, 443]",
    ):
        group.write_text("network_lists: [{name: Web, kind: PORTS" + items + "}]")

        with pytest.raises(ValueError):
            compile_config(
                tmp_path,
                observed=s,
            )

    network.write_text(json.dumps({"networks": [dict(row, vlan_id=11)]}))

    with pytest.raises(
        ValueError,
        match="Network declarations",
    ):
        compile_config(
            tmp_path,
            observed=s,
        )


def test_policy_draft(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import shutil

    from unifi_firewall.checkpoint import save
    from unifi_firewall.cli import draft_changes
    from unifi_firewall.desired import compile_config
    from unifi_firewall.import_audit import save_candidate

    s = sample()

    x = s.policies[0]

    x = x.model_copy(update={"source": type(x.source).model_validate({"zoneId": a})})

    s = replace(
        s,
        policies=(x,),
        zones=(
            s.zones[0],
            s.zones[1].model_copy(update={"name": "Gateway"}),
        ),
    )

    cp = save(
        s,
        tmp_path / "private",
    )

    base = save_candidate(
        s,
        cp.parent,
    )

    draft = shutil.copytree(
        base,
        tmp_path / "draft",
    )

    cfg = compile_config(
        base,
        observed=s,
    )

    with pytest.raises(
        ValueError,
        match="fully reconciled",
    ):
        draft_changes(
            cfg.model_copy(update={"rules": ()}),
            cfg,
            s,
        )

    for change in (
        {"rules": ()},
        {"templates": ()},
    ):
        with pytest.raises(ValueError):
            draft_changes(
                cfg,
                cfg.model_copy(update=change),
                s,
            )

    with pytest.raises(SystemExit):
        main(
            [
                "plan",
                "--baseline",
                str(base),
            ]
        )

    args = [
        "plan",
        "--baseline",
        str(base),
        "--config",
        str(draft),
        "--checkpoint",
        str(cp),
        "--format",
        "json",
        "--fail-on-review",
    ]

    with (
        patch("unifi_firewall.cli.load_settings") as load,
        patch("unifi_firewall.cli.UniFiClient") as client,
    ):
        load.return_value.site_id = str(s.site.id)

        assert main(args) == 0

        capsys.readouterr()

        path = draft / "policies" / "imported.yaml"

        row = cfg.rules[0].policy.model_dump()

        for change, key in [
            ({"order": 2}, "order_changed"),
            ({"enabled": False}, "disabled"),
            ({"name": "Updated"}, "renamed"),
            ({"position": "after"}, "position_changed"),
        ]:
            path.write_text(json.dumps({"policies": [{**row, **change}]}))

            assert main(args) == 3

            assert json.loads(capsys.readouterr().out)["draft"][key] == 1

        new = dict(
            row,
            name="New",
            adopt_id=None,
            enabled=False,
            order=2,
        )

        path.write_text(json.dumps({"policies": [row, new]}))

        assert main(args) == 3

        out = json.loads(capsys.readouterr().out)

        assert out["draft"]["created"] == out["plan"]["creates"] == 1

        path.write_text('{"policies":[]}')

        assert main(args) == 1

        client.assert_not_called()


def test_manage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import shutil

    from unifi_firewall.checkpoint import save
    from unifi_firewall.import_audit import save_candidate
    from unifi_firewall.manage import (
        base,
        draft,
        home,
        require,
    )

    monkeypatch.chdir(tmp_path)

    home.mkdir(
        parents=True,
        mode=0o700,
    )

    s = sample()

    x = s.policies[0]

    x = x.model_copy(update={"source": type(x.source).model_validate({"zoneId": a})})

    s = replace(
        s,
        policies=(x,),
        zones=(
            s.zones[0],
            s.zones[1].model_copy(update={"name": "Gateway"}),
        ),
    )

    save(
        s,
        Path("backups/checkpoints"),
    )

    save_candidate(
        s,
        home,
    ).rename(base)

    shutil.copytree(base, draft)

    with pytest.raises(ValueError):
        require(False)

    with (
        patch("unifi_firewall.cli.load_settings") as load,
        patch("unifi_firewall.cli.UniFiClient") as client,
    ):
        load.return_value.site_id = str(s.site.id)

        assert main(["policy", "list", "--details"]) == 0

        k = capsys.readouterr().out.split()[0]

        assert main(["policy", "disable", k]) == 0

        assert main(["draft", "review"]) == 0

        token = capsys.readouterr().out.split()[-1]

        assert main(["draft", "approve", token]) == 0

        assert main(["policy", "enable", k]) == 0

        assert main(["draft", "review"]) == 0

        assert main(["policy", "move", k, "after", "1"]) == 0

        assert main(["draft", "approve", token]) == 1

        assert main(["policy", "edit", k, "name", "Changed"]) == 0

        from unifi_firewall.desired import compile_config

        template = compile_config(draft).rules[0].policy.template

        assert (
            main(
                [
                    "policy",
                    "create",
                    "New",
                    "Demo",
                    "Gateway",
                    template,
                    "before",
                    "1",
                ]
            )
            == 0
        )

        assert (
            main(
                [
                    "policy",
                    "create",
                    "Next",
                    "Demo",
                    "Gateway",
                    template,
                    "before",
                    "1",
                ]
            )
            == 1
        )

        client.assert_not_called()
