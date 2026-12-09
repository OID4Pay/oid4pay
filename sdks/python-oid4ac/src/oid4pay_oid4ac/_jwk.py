"""Base64url, SHA-256 and RFC 7638 thumbprint helpers.

The merchant SDK never trusts a presented JWK directly: it computes
the canonical thumbprint and compares it to the mandate's ``cnf.jkt``
binding. OID4AC keys are ML-DSA-65 AKP keys (RFC 9964),
whose RFC 7638 members are ``alg``, ``kty`` and ``pub``.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Union

from oid4pay_oid4ac._mldsa import b64url_encode, jwk_thumbprint


def b64url_decode(segment: str) -> bytes:
    """Decode unpadded base64url; reinstate padding before decoding.

    Lenient on purpose: it reads disclosures and JOSE segments whose
    integrity is checked by a digest or a signature afterwards. Key
    material goes through the strict decoder in ``_mldsa``.
    """

    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def sha256_b64url(data: Union[str, bytes]) -> str:
    """Return ``base64url(SHA-256(data))`` (no padding).

    Used both for the disclosure -> ``_sd`` digest mapping and for
    the KB-JWT's ``sd_hash`` claim (draft-ietf-oauth-selective-
    disclosure-jwt section 4.3.2).
    """

    if isinstance(data, str):
        data = data.encode("ascii")
    return b64url_encode(hashlib.sha256(data).digest())


def jkt_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 thumbprint of an OID4AC public JWK (AKP, ML-DSA-65).

    The canonical form is ``{"alg":"ML-DSA-65","kty":"AKP","pub":"..."}``
    with no whitespace, hashed with SHA-256 and encoded as unpadded
    base64url. ``kty`` OKP (Ed25519) and EC (P-256) are refused with a
    ``ValueError`` (``MLDSAKeyError``), as is an AKP key of another
    ``alg`` or a ``pub`` of the wrong length.
    """

    return jwk_thumbprint(jwk)


__all__ = [
    "b64url_decode",
    "b64url_encode",
    "jkt_thumbprint",
    "sha256_b64url",
]
