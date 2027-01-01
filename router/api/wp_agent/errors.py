from __future__ import annotations


class WPAgentError(Exception):
    pass


class WPAgentConfigError(WPAgentError):
    pass


class WPAgentAuthError(WPAgentError):
    pass


class WPAgentForbiddenError(WPAgentError):
    pass


class WPAgentValidationError(WPAgentError):
    pass


class WPAgentConflictError(WPAgentError):
    pass


class WPAgentNotFoundError(WPAgentError):
    pass


class WPAgentStorageError(Exception):
    pass
