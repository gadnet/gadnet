from pathlib import Path

__path__ = [str(Path(__file__).resolve().parents[1] / "router" / "api")]

from router.api import (
    __all__,
    __author__,
    __email__,
    __license__,
    __version__,
)  # noqa: E402
