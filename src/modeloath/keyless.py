"""Sigstore keyless signing: sign manifests with an identity instead of a key.

With keyless signing there is no long-lived private key to steal or rotate:

1. The signer proves who they are to an OpenID Connect provider (a GitHub
   Actions workflow, or a person logging in with Google, GitHub or Microsoft).
2. Sigstore's certificate authority (Fulcio) issues a certificate valid for
   about ten minutes, binding a fresh key pair to that identity.
3. The signature is recorded in Sigstore's public transparency log (Rekor),
   which proves it was made while the certificate was valid.

The verifier then trusts an *identity* ("the release workflow of repo X",
"ml-lead@company.com") instead of a public key file. The manifest envelope
carries the full Sigstore bundle (certificate, signature, log proof).

Requires the optional dependency: pip install "modeloath[sigstore]".
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import datetime
from typing import Any

from .errors import ModelOathError
from .signing import canonical_json, describe_signer

SIGSTORE_ALGORITHM = "sigstore"
GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com"
# Same variable the sigstore CLI reads, so a token can be passed without argv.
IDENTITY_TOKEN_ENV = "SIGSTORE_IDENTITY_TOKEN"  # noqa: S105 (a variable name, not a secret)

# (payload bytes) -> (bundle JSON object, identity, issuer)
SignFunction = Callable[[bytes], "tuple[dict[str, Any], str, str]"]
# (payload bytes, bundle JSON object, identity, issuer) -> the verified signing
# time (from Rekor or a timestamp authority), or None; raises on failure
VerifyFunction = Callable[[bytes, dict[str, Any], str, str], "datetime | None"]


class KeylessError(ModelOathError):
    """Sigstore is missing, unreachable, or refused to sign."""


def _sigstore() -> Any:
    try:
        import sigstore  # noqa: F401
    except ImportError as exc:
        raise KeylessError('keyless signing needs the optional dependency: pip install "modeloath[sigstore]"') from exc
    return sigstore


def _trust_config(staging: bool, offline: bool = False) -> Any:
    _sigstore()
    from sigstore.models import ClientTrustConfig

    try:
        if staging:
            return ClientTrustConfig.staging(offline=offline)
        return ClientTrustConfig.production(offline=offline)
    except Exception as exc:  # TUF/network errors have many types
        raise KeylessError(f"cannot load the Sigstore trust root: {exc}") from exc


def obtain_identity_token(staging: bool = False, interactive: bool = True) -> Any:
    """An OIDC identity token, from the first source that has one.

    1. $SIGSTORE_IDENTITY_TOKEN;
    2. an ambient credential (GitHub Actions with `id-token: write`, GitLab,
       Google Cloud, ...);
    3. if interactive, a browser login with Sigstore's OAuth provider.
    """
    _sigstore()
    from sigstore.oidc import IdentityToken, Issuer, detect_credential

    try:
        raw = os.environ.get(IDENTITY_TOKEN_ENV) or detect_credential()
        if raw:
            return IdentityToken(raw)
        if not interactive:
            raise KeylessError(
                f"no identity token: set {IDENTITY_TOKEN_ENV}, run in CI with an OIDC token "
                "(GitHub Actions: `permissions: id-token: write`), or allow the browser login"
            )
        issuer = Issuer(_trust_config(staging).signing_config.get_oidc_url())
        return issuer.identity_token()
    except KeylessError:
        raise
    except Exception as exc:
        raise KeylessError(f"cannot get an identity token: {exc}") from exc


class SigstoreSigner:
    """Signs with a short-lived Sigstore certificate bound to an OIDC identity."""

    def __init__(self, identity_token: Any = None, staging: bool = False, sign_function: SignFunction | None = None) -> None:
        if sign_function is None:
            if identity_token is None:
                raise KeylessError("an identity token is needed to sign with Sigstore")
            sign_function = _real_signer(identity_token, staging)
            self._identity = identity_token.identity
        else:
            self._identity = "<injected>"
        self._sign = sign_function

    @property
    def identity(self) -> str:
        return self._identity

    def sign_block(self, payload: Any) -> dict[str, Any]:
        bundle, identity, issuer = self._sign(canonical_json(payload))
        self._identity = identity
        return {
            "algorithm": SIGSTORE_ALGORITHM,
            # Informational: the verifier reads the real identity from the
            # certificate inside the bundle and checks it against its policy.
            "identity": identity,
            "issuer": issuer,
            "bundle": bundle,
        }


def _real_signer(identity_token: Any, staging: bool) -> SignFunction:
    from sigstore.sign import SigningContext

    context = SigningContext.from_trust_config(_trust_config(staging))

    def sign(payload: bytes) -> tuple[dict[str, Any], str, str]:
        try:
            with context.signer(identity_token, cache=True) as signer:
                bundle = signer.sign_artifact(payload)
        except Exception as exc:
            raise KeylessError(f"Sigstore signing failed: {exc}") from exc
        identity = certificate_identity(bundle.signing_certificate) or identity_token.identity
        return json.loads(bundle.to_json()), identity, identity_token.federated_issuer

    return sign


def certificate_identity(certificate: Any) -> str | None:
    """The identity a verifier matches with --cert-identity: the certificate's SAN.

    For GitHub Actions this is the workflow URL
    (https://github.com/OWNER/REPO/.github/workflows/FILE@REF), not the token's
    `sub` claim; for people it is their email.
    """
    from cryptography import x509

    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    values = san.get_values_for_type(x509.UniformResourceIdentifier) + san.get_values_for_type(x509.RFC822Name)
    return values[0] if values else None


class SigstoreTrust:
    """Trusts a manifest only if Sigstore proves it was signed by `identity` via `issuer`.

    identity is the certificate subject: an email for people, or for GitHub
    Actions the workflow URL, e.g.
    https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main
    """

    def __init__(
        self,
        identity: str,
        issuer: str,
        staging: bool = False,
        offline: bool = False,
        verify_function: VerifyFunction | None = None,
    ) -> None:
        if not identity or not issuer:
            raise KeylessError("keyless verification needs both an identity and an OIDC issuer")
        self.identity = identity
        self.issuer = issuer
        self._staging = staging
        self._offline = offline
        self._verify = verify_function

    @property
    def trusted_id(self) -> str:
        return f"{self.identity} via {self.issuer}"

    def signer_id(self, block: Any) -> str | None:
        return describe_signer(block)

    def check(self, block: Any, payload: Any) -> str | None:
        return self.check_timed(block, payload)[0]

    def check_timed(self, block: Any, payload: Any) -> tuple[str | None, datetime | None]:
        """(None, when it was signed) for a valid, trusted signature; otherwise (the reason, None).

        The time comes from Sigstore itself (the transparency log or a
        timestamp authority), never from the signer, so it cannot be backdated.
        """
        error = self._precheck(block)
        if error:
            return error, None
        try:
            when = self._verify(canonical_json(payload), block["bundle"], self.identity, self.issuer)  # type: ignore[misc]
        except Exception as exc:
            first_line = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
            return f"Sigstore verification failed: {first_line}", None
        return None, when if isinstance(when, datetime) else None

    def _precheck(self, block: Any) -> str | None:
        if not isinstance(block, dict):
            return "signature block is missing"
        if block.get("algorithm") != SIGSTORE_ALGORITHM:
            return f"signed with {block.get('algorithm')!r}, but a Sigstore signature by {self.trusted_id} is required"
        if not isinstance(block.get("bundle"), dict):
            return "Sigstore bundle is missing"
        if self._verify is None:
            try:
                self._verify = _real_verifier(self._staging, self._offline)
            except KeylessError as exc:
                return str(exc)
        return None


def _real_verifier(staging: bool, offline: bool) -> VerifyFunction:
    _sigstore()
    from sigstore.models import Bundle
    from sigstore.verify import Verifier, policy

    try:
        verifier = Verifier.staging(offline=offline) if staging else Verifier.production(offline=offline)
    except Exception as exc:
        raise KeylessError(f"cannot load the Sigstore trust root: {exc}") from exc

    def verify(payload: bytes, bundle: dict[str, Any], identity: str, issuer: str) -> datetime | None:
        parsed = Bundle.from_json(json.dumps(bundle))
        verifier.verify_artifact(payload, parsed, policy.Identity(identity=identity, issuer=issuer))
        # verify_artifact checked these times; sigstore has no public call that returns them.
        try:
            times = [result.time for result in verifier._establish_time(parsed)]
        except Exception:  # noqa: BLE001 - no verified time is reported as none, never guessed
            return None
        return min(times) if times else None  # the earliest: an anchor never looks newer than it is

    return verify
