"""Errors Centinela knows how to explain. Any other exception is a program bug."""

from centinela.messages import Message


class CentinelaError(Exception):
    """Base class of expected errors.

    ``public`` is the same error without internal names, for someone filling in a form who does not see the
    configuration. If the message is already understandable that way, it is left empty.
    """

    def __init__(self, message: str = "", *, public: str = ""):
        super().__init__(message)
        self.public = public


class ConfigError(CentinelaError):
    """The configuration is not valid."""


class NotFoundError(CentinelaError):
    """It does not exist, or whoever asks may not know that it exists."""


class ForbiddenError(CentinelaError):
    """May see it, but not do that."""


class SourceError(CentinelaError):
    """The SIEM did not return the whole window. Nothing is decided on partial data."""


class WindowError(SourceError):
    """The window was read but cannot be analyzed. ``cause`` is "volume" (too many records) or "unreadable"."""

    def __init__(self, message: str = "", *, public: str = "", cause: str = "unreadable"):
        super().__init__(message, public=public)
        self.cause = cause


class ExternalServiceError(CentinelaError):
    """An external API failed. ``status_code`` is the HTTP response, if there was one."""

    def __init__(self, message: str, status_code: int = 0, *, public: str = ""):
        super().__init__(message, public=public)
        self.status_code = status_code


def public_message(e: Exception) -> str:
    """The text of an error to show in the interface. A ``Message`` keeps its code."""
    if public := getattr(e, "public", ""):
        return public
    return e.args[0] if e.args and isinstance(e.args[0], Message) else str(e)
