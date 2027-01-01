import sys as _sys

from ..core import first_boot as _impl

_sys.modules[__name__] = _impl
