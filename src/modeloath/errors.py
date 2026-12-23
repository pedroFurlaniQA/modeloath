class ModelOathError(Exception):
    """Base class for errors reported to the user."""


class KeyLoadError(ModelOathError):
    """A key file is missing, malformed, encrypted with another passphrase or not Ed25519."""


class ManifestError(ModelOathError):
    """A manifest file is malformed or cannot be produced."""


class UnreadableError(ManifestError):
    """The system refused to list a folder or read a file, so nothing can be said about what is in it."""

    def __init__(self, path: object, exc: OSError, what: str = "file") -> None:
        super().__init__(f"cannot read the {what} {path} ({type(exc).__name__}), so what is in it is not known")


class DangerousContentError(ModelOathError):
    """Sealing was refused because a file can execute code when loaded."""


class ConversionRefused(ModelOathError):
    """A file could not be turned into safetensors without running or guessing anything."""
