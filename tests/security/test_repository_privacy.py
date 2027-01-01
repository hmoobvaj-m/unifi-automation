"""Check the Git index so partially staged files cannot hide unsafe changes."""

import os
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

import pytest

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = {
    "config",
    "certificates",
    "backups",
    "secrets",
    "local",
    "private",
    "exports",
    "inventory",
    "reports",
    "plans",
    "snapshots",
    "state",
    "logs",
    "artifacts",
    ".venv",
}
SENSITIVE = {
    ".envrc",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
}
EXTENSIONS = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".unf",
    ".unifi",
    ".backup",
    ".bak",
    ".dump",
    ".pcap",
    ".pcapng",
    ".har",
    ".kdbx",
    ".keystore",
    ".jks",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".log",
}


def forbidden(name: str) -> bool:
    path = PurePosixPath(name.lower())
    return (
        path.parts[0] in PRIVATE
        or path.name in SENSITIVE
        or path.suffix in EXTENSIONS
        or path.name == ".env"
        or (path.name.startswith(".env.") and name != ".env.example")
    )


@pytest.mark.parametrize(
    "name",
    [
        "config/zones.yaml",
        "BACKUPS/test.txt",
        "src/.env",
        "tmp/.env.example",
        ".env.production",
        "keys/controller.pem",
        "captures/device.har",
    ],
)
def test_private_paths(name: str) -> None:
    assert forbidden(name)


def test_index() -> None:
    entries = subprocess.check_output(
        ["git", "ls-files", "--stage", "-z"], cwd=ROOT
    ).split(b"\0")
    for entry in entries:
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        if forbidden(raw.decode("utf-8", "surrogateescape")):
            pytest.fail("Remove private paths from the Git index.", pytrace=False)
        if meta.split()[0] not in (b"100644", b"100755"):
            pytest.fail("Symlinks and submodules require review.", pytrace=False)


def test_ignore_rules() -> None:
    paths = {f"{name}/probe.txt" for name in PRIVATE}
    paths.update({".env", ".env.local", "nested/.env", "example.key", "backup.unf"})
    # Use only committed/staged ignore rules, independent of local Git excludes.
    clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["git", "init", "-q", folder], check=True, env=clean)
        Path(folder, ".gitignore").write_bytes(
            subprocess.check_output(["git", "show", ":.gitignore"], cwd=ROOT)
        )
        ignored = subprocess.check_output(
            ["git", "-c", "core.excludesFile=/dev/null", "check-ignore", "--stdin"],
            input="\n".join(sorted(paths)) + "\n",
            text=True,
            cwd=folder,
            env=clean,
        )
        assert set(ignored.splitlines()) == paths
