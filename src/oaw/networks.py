"""What can be said about a network and a path without asking anyone.

The network table is small and indicative: public clouds and the operators of the main
crawlers. It comes from public knowledge and does not update itself. A request coming from a search
engine's network does not prove it is its crawler: it has to be verified.
"""

from __future__ import annotations

import re

# ASN -> (name, known crawlers operate from it)
NETWORKS: dict[int, tuple[str, bool]] = {
    15169: ("Google", True),
    8075: ("Microsoft (Azure and Bing)", True),
    32934: ("Meta", True),
    714: ("Apple", True),
    13238: ("Yandex", True),
    396982: ("Google Cloud", False),
    16509: ("Amazon (AWS)", False),
    14618: ("Amazon (AWS)", False),
    31898: ("Oracle Cloud", False),
    45102: ("Alibaba Cloud", False),
    132203: ("Tencent Cloud", False),
    13335: ("Cloudflare", False),
    20940: ("Akamai", False),
    16625: ("Akamai", False),
    54113: ("Fastly", False),
    36183: ("Akamai (iCloud Private Relay)", False),
    14061: ("DigitalOcean", False),
    16276: ("OVHcloud", False),
    24940: ("Hetzner", False),
    63949: ("Linode (Akamai)", False),
    20473: ("Vultr", False),
}
# Networks whose addresses are shared by unrelated people: a rule or a limit per address there reaches them all.
# Kept short on purpose, only what a public source states:
#   https://blog.cloudflare.com/icloud-private-relay  (WARP, Gateway and Private Relay leave through AS13335)
#   https://blog.apnic.net/2023/01/25/an-investigation-into-apples-new-relay-network/  (Private Relay egress:
#   AS36183 of Akamai, used only for it, AS13335 and AS54113 of Fastly)
SHARED_EGRESS = frozenset((13335, 36183, 54113))
# operators of verified crawlers: their traffic raises alerts but no rule unless the service says otherwise
CRAWLER_ASNS = frozenset(asn for asn, (_, crawler) in NETWORKS.items() if crawler)
# a piece of path that looks like a session identifier, a token or an e-mail address
_SECRET = re.compile(r"[^/]*@[^/]*|[0-9a-fA-F-]{16,}|(?=[^/]*\d)(?=[^/]*[A-Za-z])[A-Za-z0-9_=+.~-]{24,}")


def network_of(asn: int) -> tuple[str, bool]:
    """Name of the network, or "" if it is not in the table, and whether it belongs to a crawler."""
    return NETWORKS.get(asn, ("", False))


def mask_path(path: str) -> str:
    """A sample path to show: without anything that looks like a secret or personal data, and without controls."""
    printable = "".join(c for c in path if c.isprintable())
    return "/".join("…" if _SECRET.fullmatch(t) else t for t in printable.split("/"))[:128]
