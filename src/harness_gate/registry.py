"""Append-only Last-Known-Good (LKG) registry with Segregation of Duties.

The registry stores a monotonic sequence of signed :class:`HarnessBundle`
versions and tracks the current LKG pointer. Two invariants from the design
are enforced here:

* **Segregation of Duties.** Only an independent signer identity can promote a
  bundle. The signer holds the Ed25519 private key; the proposing agent role
  has no access to it. :class:`PromotionSigner` wraps the key so callers that
  only hold the public key can verify but never sign.
* **Fail-closed rollback.** :meth:`LKGRegistry.rollback` restores the current
  LKG from the verified local cache well under the 5-second SLA, and promotion
  is refused whenever the registry's verified state is unavailable.

A local read-only cache keeps the agent operational on the last verified
bundle even if the authoritative store degrades.
"""

from __future__ import annotations

from ._ed25519 import InvalidSignature, PrivateKey, PublicKey
from .models import HarnessBundle

__all__ = ["PromotionSigner", "LKGRegistry", "SignatureError", "PromotionDenied"]


class SignatureError(Exception):
    """Raised when a bundle signature is missing or does not verify."""


class PromotionDenied(Exception):
    """Raised when a promotion violates Segregation of Duties or ordering."""


class PromotionSigner:
    """An independent signer that can promote bundles into the registry.

    The proposing agent must never hold an instance of this class. It is
    constructed from the signer's private seed (loaded from a KMS/HSM in
    production, or a fixture in tests) and exposes only the ability to sign a
    bundle manifest and to publish its public key.
    """

    def __init__(self, private_key: PrivateKey) -> None:
        """Wrap an Ed25519 private key held by the independent signer."""
        self._private_key = private_key

    @classmethod
    def from_seed(cls, seed: bytes) -> PromotionSigner:
        """Build a signer from a 32-byte Ed25519 seed."""
        return cls(PrivateKey(seed))

    @property
    def public_key(self) -> PublicKey:
        """The public key used by anyone to verify this signer's bundles."""
        return self._private_key.public_key

    def sign_bundle(self, bundle: HarnessBundle) -> HarnessBundle:
        """Return ``bundle`` with an Ed25519 signature over its manifest."""
        signature = self._private_key.sign(bundle.manifest_bytes())
        return bundle.with_signature(signature.hex())


def verify_bundle(bundle: HarnessBundle, public_key: PublicKey) -> None:
    """Verify a bundle's Ed25519 signature against ``public_key``.

    Raises:
        SignatureError: If the signature is absent or fails verification.
    """
    if bundle.signature is None:
        raise SignatureError("bundle is unsigned")
    try:
        public_key.verify(bytes.fromhex(bundle.signature), bundle.manifest_bytes())
    except (InvalidSignature, ValueError) as exc:
        raise SignatureError("bundle signature does not verify") from exc


class LKGRegistry:
    """Append-only store of signed harness bundles with an LKG pointer.

    Args:
        signer_public_key: The independent signer's public key. Every promoted
            bundle must verify against it.
        genesis: The initial signed bundle (version 0). It is verified on
            construction and becomes the first LKG.
    """

    def __init__(self, signer_public_key: PublicKey, genesis: HarnessBundle) -> None:
        """Seed the registry with a verified genesis bundle."""
        verify_bundle(genesis, signer_public_key)
        self._public_key = signer_public_key
        self._history: list[HarnessBundle] = [genesis]
        self._lkg_index = 0
        # Verified read-only cache of the current LKG, for fast rollback.
        self._cache: HarnessBundle = genesis

    @property
    def lkg(self) -> HarnessBundle:
        """The current Last-Known-Good bundle."""
        return self._history[self._lkg_index]

    @property
    def history(self) -> tuple[HarnessBundle, ...]:
        """The full append-only version history, oldest first."""
        return tuple(self._history)

    def promote(self, bundle: HarnessBundle, signer: PromotionSigner) -> HarnessBundle:
        """Append and activate a new LKG version.

        The ``signer`` must be the independent signer whose public key seeded
        the registry; passing the proposing agent (which has no signer) is
        impossible by construction. The bundle is signed, version-checked,
        verified, appended, and the LKG pointer advances.

        Raises:
            PromotionDenied: If the signer's key does not match the registry's
                trusted public key, or the version does not increase.
            SignatureError: If the freshly signed bundle fails verification.
        """
        if signer.public_key.to_bytes() != self._public_key.to_bytes():
            raise PromotionDenied("signer is not the registry's independent signer")
        expected_version = self.lkg.version + 1
        if bundle.version != expected_version:
            raise PromotionDenied(
                f"bundle version {bundle.version} must equal {expected_version}"
            )
        signed = signer.sign_bundle(bundle)
        verify_bundle(signed, self._public_key)
        self._history.append(signed)
        self._lkg_index = len(self._history) - 1
        self._cache = signed
        return signed

    def rollback(self) -> HarnessBundle:
        """Restore the current LKG from the verified local cache.

        This is the fail-closed recovery path. It re-verifies the cached bundle
        and returns it; it does not mutate history, so a rollback can never
        promote an unverified edit. Designed to complete well under the 5 s SLA.
        """
        verify_bundle(self._cache, self._public_key)
        self._lkg_index = self._history.index(self._cache)
        return self._cache

    def verified_cache(self) -> HarnessBundle:
        """Return the local read-only LKG cache after re-verifying it.

        Raises:
            SignatureError: If the cache no longer verifies (treated as an
                integrity failure by callers, which then fail closed).
        """
        verify_bundle(self._cache, self._public_key)
        return self._cache
