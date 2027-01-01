"""Errors OAW knows how to explain. Any other exception is a program bug."""

import errno
import os
import sqlite3

from oaw.messages import Message


class OAWError(Exception):
    """Base class of expected errors.

    ``public`` is the same error without internal names, for someone filling in a form who does not see the
    configuration. If the message is already understandable that way, it is left empty.
    """

    def __init__(self, message: str = "", *, public: str = ""):
        super().__init__(message)
        self.public = public


class ConfigError(OAWError):
    """The configuration is not valid."""


class NotFoundError(OAWError):
    """It does not exist, or whoever asks may not know that it exists."""


class ForbiddenError(OAWError):
    """May see it, but not do that."""


class SourceError(OAWError):
    """The SIEM did not return the whole window. Nothing is decided on partial data."""


class WindowError(SourceError):
    """The window was read but cannot be analyzed. ``cause`` is "volume" (too many records) or "unreadable"."""

    def __init__(self, message: str = "", *, public: str = "", cause: str = "unreadable"):
        super().__init__(message, public=public)
        self.cause = cause


class ExternalServiceError(OAWError):
    """An external API failed. ``status_code`` is the HTTP response, if there was one."""

    def __init__(self, message: str, status_code: int = 0, *, public: str = ""):
        super().__init__(message, public=public)
        self.status_code = status_code


def public_message(e: Exception) -> str:
    """The text of an error to show in the interface. A ``Message`` keeps its code."""
    if public := getattr(e, "public", ""):
        return public
    return e.args[0] if e.args and isinstance(e.args[0], Message) else str(e)


def log_detail(e: BaseException) -> str:
    """What the log may say about an exception nobody expected: its type and, only where the text is written by
    SQLite or derived from the error number of the operating system, what happened. Those cannot carry a secret
    or an address with its token, and they are what tells a full disk or a locked database from a bug. The
    message of any other exception stays out."""
    name = type(e).__name__
    if isinstance(e, sqlite3.Error):
        return f"{name}: {' '.join(str(e).split())[:200]}"
    if isinstance(e, OSError) and isinstance(e.errno, int) and e.errno > 0:
        return f"{name}: {errno.errorcode.get(e.errno, e.errno)}, {os.strerror(e.errno)}"
    return name
