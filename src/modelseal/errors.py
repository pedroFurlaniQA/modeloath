class ModelSealError(Exception):
    """Base class for errors reported to the user."""


class KeyLoadError(ModelSealError):
    """A key file is missing, malformed, encrypted with another passphrase or not Ed25519."""


class ManifestError(ModelSealError):
    """A manifest file is malformed or cannot be produced."""


class DangerousContentError(ModelSealError):
    """Sealing was refused because a file can execute code when loaded."""
