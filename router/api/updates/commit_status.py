import os
from pathlib import Path
from stat import S_ISREG
from typing import Literal, NamedTuple

UPDATE_COMMIT_REQUEST_PATH = "/run/gadnet/update-commit-request"
UPDATE_COMMIT_RESULT_PATH = "/run/gadnet/update-commit-result"

CommitState = Literal["pending", "ok", "failed"]


class CommitObservation(NamedTuple):
    state: CommitState
    timestamp: float


def _pending_request() -> CommitObservation | None:
    try:
        info = Path(UPDATE_COMMIT_REQUEST_PATH).lstat()
    except FileNotFoundError:
        return None
    if not S_ISREG(info.st_mode):
        raise ValueError("Invalid archive commit request")
    return CommitObservation("pending", info.st_mtime)


def read_commit_observation() -> CommitObservation | None:
    pending = _pending_request()
    if pending is not None:
        return pending
    try:
        with open(
            UPDATE_COMMIT_RESULT_PATH,
            "rb",
            opener=lambda path, flags: os.open(
                path,
                flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            ),
        ) as stream:
            info = os.fstat(stream.fileno())
            if not S_ISREG(info.st_mode):
                raise ValueError("Invalid archive commit result")
            value = stream.read(8)
    except FileNotFoundError:
        return _pending_request()
    pending = _pending_request()
    if pending is not None:
        return pending
    if value in {b"ok", b"ok\n"}:
        return CommitObservation("ok", info.st_mtime)
    if value in {b"failed", b"failed\n"}:
        return CommitObservation("failed", info.st_mtime)
    raise ValueError("Unrecognized archive commit result")
