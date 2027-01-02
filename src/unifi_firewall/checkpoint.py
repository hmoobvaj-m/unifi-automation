"""Private inventory checkpoints for offline recovery tests."""

import os
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import UUID, uuid4

from pydantic import TypeAdapter

from .snapshot import Snapshot
from .snapshot_audit import audit_snapshot

codec = TypeAdapter(Snapshot)


def restore(data: bytes, site: UUID) -> Snapshot:
    header, digest, body = data.split(b"\n", 2)

    if header != b"UF-1" or sha256(body).hexdigest().encode() != digest:
        raise ValueError("Invalid checkpoint")

    state = codec.validate_json(
        body,
        by_alias=True,
        by_name=True,
    )

    if state.site.id != site or audit_snapshot(state):
        raise ValueError("Wrong site or invalid inventory")

    return state


def save(state: Snapshot, folder: Path) -> Path:
    body = codec.dump_json(
        state,
        by_alias=True,
    )

    data = b"UF-1\n" + sha256(body).hexdigest().encode() + b"\n" + body

    restore(data, state.site.id)

    folder.mkdir(
        mode=0o700,
        exist_ok=True,
    )

    info = folder.lstat()

    if folder.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("Private directory required")

    dest = folder / f"{uuid4().hex}.uf"

    with NamedTemporaryFile(
        dir=folder,
        delete_on_close=False,
    ) as tmp:
        tmp.write(data)
        tmp.flush()

        os.fsync(tmp.fileno())

        tmp.seek(0)

        if tmp.read() != data:
            raise OSError("Checkpoint readback failed")

        os.link(tmp.name, dest)

    fd = os.open(
        folder,
        os.O_DIRECTORY,
    )

    try:
        os.fsync(fd)

    finally:
        os.close(fd)

    return dest
