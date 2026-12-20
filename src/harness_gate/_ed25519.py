"""Vendored pure-Python Ed25519 (RFC 8032) built on :mod:`hashlib`.

The build and test environment is offline and cannot install the
``cryptography`` package, so the core library ships a small, dependency-free
Ed25519 implementation. It covers exactly what the policy lock and registry
need: deterministic key generation from a 32-byte seed, detached signing, and
signature verification.

The algorithm follows RFC 8032 (Ed25519). It is written for clarity and
correctness over raw speed; signing or verifying a manifest hash is well under
a millisecond, which is far inside the Layer-1 latency budget.
"""

from __future__ import annotations

import hashlib

__all__ = [
    "PrivateKey",
    "PublicKey",
    "InvalidSignature",
]

# Curve constants (RFC 8032, section 5.1).
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
# Base point y coordinate (x is recovered from it below).
_BY = (4 * pow(5, _P - 2, _P)) % _P


class InvalidSignature(Exception):
    """Raised when an Ed25519 signature fails verification."""


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _sha512_int(data: bytes) -> int:
    return int.from_bytes(_sha512(data), "little")


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _x_recover(y: int) -> int:
    """Recover the x coordinate for a given y on the Edwards curve."""
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_B = (_x_recover(_BY) % _P, _BY % _P, 1, (_x_recover(_BY) * _BY) % _P)


def _edwards_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    """Add two points in extended homogeneous coordinates (X, Y, Z, T)."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    dd = (z1 * 2 * z2) % _P
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    x3 = e * f
    y3 = g * h
    t3 = e * h
    z3 = f * g
    return (x3 % _P, y3 % _P, z3 % _P, t3 % _P)


def _scalar_mult(p: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    """Multiply point ``p`` by scalar ``e`` using double-and-add."""
    q: tuple[int, int, int, int] = (0, 1, 1, 0)  # neutral element
    while e > 0:
        if e & 1:
            q = _edwards_add(q, p)
        p = _edwards_add(p, p)
        e >>= 1
    return q


def _encode_point(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = _inv(z)
    x = (x * zi) % _P
    y = (y * zi) % _P
    val = y | ((x & 1) << 255)
    return val.to_bytes(32, "little")


def _decode_point(s: bytes) -> tuple[int, int, int, int]:
    val = int.from_bytes(s, "little")
    y = val & ((1 << 255) - 1)
    sign = val >> 255
    if y >= _P:
        raise InvalidSignature("point y coordinate out of range")
    x = _x_recover(y)
    if x & 1 != sign:
        x = _P - x
    point = (x, y, 1, (x * y) % _P)
    if not _on_curve(point):
        raise InvalidSignature("decoded point is not on the curve")
    return point


def _on_curve(p: tuple[int, int, int, int]) -> bool:
    x, y, z, t = p
    zi = _inv(z)
    x = (x * zi) % _P
    y = (y * zi) % _P
    return (-x * x + y * y - 1 - _D * x * x * y * y) % _P == 0


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def _public_from_seed(seed: bytes) -> bytes:
    h = _sha512(seed)
    a = _clamp(h)
    return _encode_point(_scalar_mult(_B, a))


class PublicKey:
    """An Ed25519 public key that can verify detached signatures."""

    __slots__ = ("_raw",)

    def __init__(self, raw: bytes) -> None:
        """Create a public key from its 32-byte little-endian encoding."""
        if len(raw) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        self._raw = bytes(raw)

    def to_bytes(self) -> bytes:
        """Return the 32-byte encoding of the public key."""
        return self._raw

    def verify(self, signature: bytes, message: bytes) -> None:
        """Verify ``signature`` over ``message``.

        Raises:
            InvalidSignature: If the signature is malformed or does not match.
        """
        if len(signature) != 64:
            raise InvalidSignature("signature must be 64 bytes")
        r = signature[:32]
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            raise InvalidSignature("signature scalar out of range")
        a_point = _decode_point(self._raw)
        r_point = _decode_point(r)
        k = _sha512_int(r + self._raw + message) % _L
        left = _scalar_mult(_B, s)
        right = _edwards_add(r_point, _scalar_mult(a_point, k))
        if _encode_point(left) != _encode_point(right):
            raise InvalidSignature("signature verification failed")


class PrivateKey:
    """An Ed25519 private key derived deterministically from a 32-byte seed."""

    __slots__ = ("_seed", "_public")

    def __init__(self, seed: bytes) -> None:
        """Create a private key from a 32-byte seed."""
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        self._seed = bytes(seed)
        self._public = PublicKey(_public_from_seed(self._seed))

    @classmethod
    def generate(cls, seed: bytes | None = None) -> PrivateKey:
        """Return a new private key.

        Args:
            seed: Optional 32-byte seed. When omitted, a cryptographically
                random seed is drawn from :func:`os.urandom` via
                :func:`secrets.token_bytes`.
        """
        if seed is None:
            import secrets

            seed = secrets.token_bytes(32)
        return cls(seed)

    @property
    def public_key(self) -> PublicKey:
        """Return the matching :class:`PublicKey`."""
        return self._public

    def seed(self) -> bytes:
        """Return the 32-byte seed (treat as secret; never log or commit)."""
        return self._seed

    def sign(self, message: bytes) -> bytes:
        """Return a 64-byte detached Ed25519 signature over ``message``."""
        h = _sha512(self._seed)
        a = _clamp(h)
        prefix = h[32:]
        r = _sha512_int(prefix + message) % _L
        r_point = _encode_point(_scalar_mult(_B, r))
        k = _sha512_int(r_point + self._public.to_bytes() + message) % _L
        s = (r + k * a) % _L
        return r_point + s.to_bytes(32, "little")
