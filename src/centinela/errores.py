"""Errores que Centinela sabe explicar. Cualquier otra excepción es un fallo del programa."""


class CentinelaError(Exception):
    """Base de los errores esperables."""


class ConfigError(CentinelaError):
    """La configuración no es válida."""


class FuenteError(CentinelaError):
    """El SIEM no ha devuelto la ventana completa. Con datos a medias no se decide nada."""


class ServicioExternoError(CentinelaError):
    """Ha fallado el LLM o el canal de avisos."""
