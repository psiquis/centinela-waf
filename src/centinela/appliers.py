"""The WAFs in which Centinela can create rules. Today only Cloudflare.

Adding another one means writing a class with these four methods and registering it in ``APPLIERS``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol

from centinela.cloudflare import API, READ_PERMISSIONS, WRITE_PERMISSION, ZONE_RE, Cloudflare, Zone


class Applier(Protocol):
    def zones(self) -> list[Zone]:
        """The destinations the credential can see."""
        ...

    def rules(self, destination: str) -> list[dict[str, str]]:
        """The existing rules, each with ``ref``, ``description`` and whatever is needed to withdraw it."""
        ...

    def apply_rule(self, destination: str, ref: str, expression: str, action: str, description: str) -> dict[str, str]:
        """Creates the rule and returns where it ended up, with the ``zone`` key."""
        ...

    def withdraw(self, where: Mapping[str, str]) -> None: ...


@dataclass(frozen=True)
class Provider:
    name: str
    destination: re.Pattern[str]  # shape of the destination identifier (the "zone" key of the service)
    connection: str  # connection type whose secret is used to write
    url: str
    permissions: tuple[str, ...]
    writing: str
    create: Callable[..., Applier]  # token, url and, from the web, the allowed destinations ("network")


APPLIERS: dict[str, Provider] = {
    "cloudflare": Provider(
        "Cloudflare", ZONE_RE, "cloudflare", API, READ_PERMISSIONS, WRITE_PERMISSION, Cloudflare
    ),
}  # fmt: skip
