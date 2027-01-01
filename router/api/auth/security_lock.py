import sys as _sys

from ..core import security_lock as _impl

_sys.modules[__name__] = _impl
