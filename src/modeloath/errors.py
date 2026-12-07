class ModelOathError(Exception):
    """Base class for errors reported to the user."""


class KeyLoadError(ModelOathError):
    """A key file is missing, malformed, encrypted with another passphrase or not Ed25519."""


class ManifestError(ModelOathError):
    """A manifest file is malformed or cannot be produced."""


class DangerousContentError(ModelOathError):
    """Sealing was refused because a file can execute code when loaded."""


class ConversionRefused(ModelOathError):
    """A file could not be turned into safetensors without running or guessing anything."""
