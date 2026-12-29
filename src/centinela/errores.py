"""Errores que Centinela sabe explicar. Cualquier otra excepción es un fallo del programa."""


class CentinelaError(Exception):
    """Base de los errores esperables."""


class ConfigError(CentinelaError):
    """La configuración no es válida."""


class FuenteError(CentinelaError):
    """El SIEM no ha devuelto la ventana completa. Con datos a medias no se decide nada."""


class ServicioExternoError(CentinelaError):
    """Ha fallado una API ajena. ``codigo`` es la respuesta HTTP, si la hubo."""

    def __init__(self, mensaje: str, codigo: int = 0):
        super().__init__(mensaje)
        self.codigo = codigo
