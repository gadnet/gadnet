import ctypes
import fcntl
import os
import signal
import sys


def main() -> None:
    parent = int(sys.argv[1])
    library = ctypes.CDLL(None, use_errno=True)
    if library.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Cannot set parent death signal")
    if os.getppid() != parent:
        raise SystemExit(1)
    descriptor = os.open(sys.argv[2], os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.set_inheritable(descriptor, True)
    os.execv(  # noqa: S606
        sys.argv[3], sys.argv[3:]
    )


if __name__ == "__main__":
    main()
