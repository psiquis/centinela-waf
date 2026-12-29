"""Errores que Centinela sabe explicar. Cualquier otra excepción es un fallo del programa."""


class CentinelaError(Exception):
    """Base de los errores esperables.

    ``claro`` es el mismo error sin nombres internos, para quien rellena un formulario y no ve la
    configuración. Si el mensaje ya se entiende así, se deja vacío.
    """

    def __init__(self, mensaje: str = "", *, claro: str = ""):
        super().__init__(mensaje)
        self.claro = claro


class ConfigError(CentinelaError):
    """La configuración no es válida."""


class NoExisteError(CentinelaError):
    """No existe, o quien pregunta no puede saber que existe."""


class PermisoError(CentinelaError):
    """Puede verlo, pero no hacer eso."""


class FuenteError(CentinelaError):
    """El SIEM no ha devuelto la ventana completa. Con datos a medias no se decide nada."""


class VentanaError(FuenteError):
    """La ventana se ha leído, pero no se puede analizar: demasiados registros o demasiados ilegibles."""


class ServicioExternoError(CentinelaError):
    """Ha fallado una API ajena. ``codigo`` es la respuesta HTTP, si la hubo."""

    def __init__(self, mensaje: str, codigo: int = 0, *, claro: str = ""):
        super().__init__(mensaje, claro=claro)
        self.codigo = codigo


def en_claro(e: Exception) -> str:
    """El texto de un error para enseñarlo en la interfaz."""
    return getattr(e, "claro", "") or str(e)
