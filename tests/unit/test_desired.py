from pathlib import Path
from unittest.mock import patch

import pytest

from unifi_firewall.cli import main
from unifi_firewall.desired import compile_config


def test_validate(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = tmp_path

    (root / "zones.yaml").write_text("zones: [Lab, Demo]")

    (root / "network-lists.yaml").write_text(
        "network_lists: [{name: Web, kind: PORTS}]"
    )

    templates = root / "templates.yaml"

    templates.write_text(
        "templates: [{name: HTTPS, action: ALLOW, protocol: TCP, ports: Web}]"
    )

    folder = root / "policies"
    folder.mkdir()

    with pytest.raises(ValueError):
        compile_config(root)

    path = folder / "one.yaml"

    row = (
        "{name: Test, source: Lab, destination: Demo,"
        " template: HTTPS, position: before, order: 1}"
    )

    path.write_text("policies: [" + row + "]")

    assert compile_config(root).rules[0].settings.ports == "Web"

    with patch("unifi_firewall.cli.load_settings") as load:
        assert (
            main(
                [
                    "validate",
                    "--config",
                    str(root),
                    "--format",
                    "json",
                ]
            )
            == 0
        )

        load.assert_not_called()

        assert "Lab" not in capsys.readouterr().out

    with pytest.raises(SystemExit):
        main(["audit", "--config", str(root)])

    for bad in [
        row.replace("Lab", "Missing"),
        row.replace("HTTPS", "Unknown"),
        row.replace("1", "true"),
        row.replace("name: Test", "name: Test, name: Test"),
        row.replace("Test", "&anchor Test"),
        row.replace("order", "typo"),
        row + "," + row,
        row + "," + row.replace("Test", "Other").replace("1", "2"),
    ]:
        path.write_text("policies: [" + bad + "]")

        with pytest.raises(ValueError):
            compile_config(root)

    path.write_text("policies: []")

    for option in (
        "ports: Web",
        "source_list: Web",
    ):
        templates.write_text(
            "templates: [{name: HTTPS, action: ALLOW, " + option + "}]"
        )

        with pytest.raises(ValueError):
            compile_config(root)

    for extra in (
        "states: []",
        "states: [NEW, NEW]",
        "return_traffic: true",
    ):
        templates.write_text("templates: [{name: Test, action: BLOCK, " + extra + "}]")

        with pytest.raises(ValueError):
            compile_config(root)
