class ConfigurationError(ValueError):
    """Controller configuration is missing or invalid."""


class ControllerError(RuntimeError):
    """A controller request failed."""


class AuthenticationError(ControllerError):
    """The controller rejected authentication."""


class ControllerConnectionError(ControllerError):
    """The controller transport failed."""


class ControllerResponseError(ControllerError):
    """The controller returned an unexpected response."""
