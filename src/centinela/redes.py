"""Lo que se puede decir de una red y de una ruta sin consultar a nadie.

La tabla de redes es pequeña y orientativa: nubes públicas y los operadores de los principales
rastreadores. Sale del conocimiento público y no se actualiza sola. Que una petición venga de la red
de un buscador no demuestra que sea su rastreador: hay que verificarlo.
"""

from __future__ import annotations

import re

# ASN -> (nombre, desde ella operan rastreadores conocidos)
REDES: dict[int, tuple[str, bool]] = {
    15169: ("Google", True),
    8075: ("Microsoft (Azure y Bing)", True),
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
    14061: ("DigitalOcean", False),
    16276: ("OVHcloud", False),
    24940: ("Hetzner", False),
    63949: ("Linode (Akamai)", False),
    20473: ("Vultr", False),
}
# un trozo de ruta que parece un identificador de sesión, un token o un correo
_SECRETO = re.compile(r"[^/]*@[^/]*|[0-9a-fA-F-]{16,}|(?=[^/]*\d)(?=[^/]*[A-Za-z])[A-Za-z0-9_=+.~-]{24,}")


def red_de(asn: int) -> tuple[str, bool]:
    """Nombre de la red, o «» si no está en la tabla, y si es de un rastreador."""
    return REDES.get(asn, ("", False))


def enmascara(ruta: str) -> str:
    """Una ruta de muestra para enseñar: sin lo que parezca un secreto o un dato personal y sin controles."""
    limpia = "".join(c for c in ruta if c.isprintable())
    return "/".join("…" if _SECRETO.fullmatch(t) else t for t in limpia.split("/"))[:128]
