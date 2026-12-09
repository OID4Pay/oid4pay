"""The RFC 9964 Appendix A vector against the SDK's ML-DSA-65 module.

``tests/fixtures/mldsa65_rfc9964.json`` holds the RFC 9964 example: the
key derived from the seed of 32 zero bytes, its RFC 7638 thumbprint, and
a compact JWS over a payload that is not JSON. ML-DSA-65 signing is hedged, so this file
never compares signature bytes; it verifies the vector's signature and
signs and verifies its own.

The rest pins the gate the SDK's verifiers use: ``alg`` is checked
before any key is resolved, only ``ML-DSA-65`` passes, keys are AKP
only, and a JWKS may carry keys the profile never verifies with.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Optional

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from oid4pay_oid4ac._mldsa import (
    ALG,
    HTTP_SIG_ALG,
    KTY,
    PUBLIC_KEY_BYTES,
    SEED_BYTES,
    SIGNATURE_BYTES,
    JwsVerifyError,
    MLDSAKey,
    MLDSAKeyError,
    b64url_decode,
    b64url_encode,
    encode_jwt,
    jwk_thumbprint,
    jwks_key_resolver,
    sign_compact,
    verify_compact,
)

from tests.conftest import (
    b64_json,
    make_ed25519_signing_key,
    make_es256_signing_key,
    raw_signature,
)

VECTOR_PATH = Path(__file__).resolve().parent / "fixtures" / "mldsa65_rfc9964.json"


@pytest.fixture(scope="module")
def vector() -> dict[str, Any]:
    if not VECTOR_PATH.is_file():
        pytest.fail(f"RFC 9964 vector not found at {VECTOR_PATH}")
    return json.loads(VECTOR_PATH.read_text(encoding="utf-8"))


def _never_called(kid: Optional[str]) -> MLDSAKey:
    raise AssertionError(f"the key resolver ran (kid={kid!r}) before the alg gate refused")


# ---------------------------------------------------------------------------
# The vector
# ---------------------------------------------------------------------------


def test_constants_match_the_vector(vector):
    assert ALG == vector["alg"] == "ML-DSA-65"
    assert KTY == "AKP"
    assert HTTP_SIG_ALG == "ml-dsa-65"
    assert SEED_BYTES == len(bytes.fromhex(vector["seed_hex"])) == 32
    assert PUBLIC_KEY_BYTES == vector["public_key_bytes"] == 1952
    assert SIGNATURE_BYTES == vector["signature_bytes"] == 3309


def test_seed_derives_the_vector_public_key_and_kid(vector):
    seed = bytes.fromhex(vector["seed_hex"])
    key = MLDSAKey.from_seed(seed)

    assert key.public_jwk() == {
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "pub": vector["jwk"]["pub"],
        "kid": vector["jwk"]["kid"],
    }
    assert list(key.public_jwk()) == ["kty", "alg", "pub", "kid"]
    assert key.thumbprint() == vector["jwk"]["kid"]
    assert jwk_thumbprint(vector["jwk"]) == vector["jwk"]["kid"]
    assert key.private_jwk()["priv"] == b64url_encode(seed)

    # The thumbprint input is the canonical {"alg","kty","pub"} object.
    thumbprint_input = vector["thumbprint_input"]
    assert thumbprint_input == json.dumps(
        {"alg": "ML-DSA-65", "kty": "AKP", "pub": vector["jwk"]["pub"]}, separators=(",", ":")
    )
    digest = hashlib.sha256(thumbprint_input.encode("ascii")).digest()
    assert b64url_encode(digest) == vector["jwk"]["kid"]

    # cryptography, independently of the SDK module.
    pub = MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    assert b64url_encode(pub) == vector["jwk"]["pub"]
    assert len(pub) == PUBLIC_KEY_BYTES


def test_private_jwk_round_trips_through_from_jwk(vector):
    key = MLDSAKey.from_seed(bytes.fromhex(vector["seed_hex"]))
    again = MLDSAKey.from_jwk(key.private_jwk(), private=True)
    assert again.public_jwk() == key.public_jwk()
    assert again.seed == key.seed


def test_vector_jws_verifies(vector):
    jws = vector["jws"]
    header_b64, payload_b64, signature_b64 = jws.split(".")
    assert f"{header_b64}.{payload_b64}".encode("ascii") == bytes.fromhex(
        vector["raw_to_be_signed_hex"]
    )
    assert len(b64url_decode(signature_b64)) == SIGNATURE_BYTES

    verified = verify_compact(jws, jwks_key_resolver({"keys": [vector["jwk"]]}))
    assert verified.alg == ALG
    assert verified.header == {"alg": "ML-DSA-65", "kid": vector["jwk"]["kid"]}
    assert verified.payload == b64url_decode(payload_b64)

    public = MLDSAKey.from_jwk(vector["jwk"], private=False)
    assert public.verify(b64url_decode(signature_b64), bytes.fromhex(vector["raw_to_be_signed_hex"]))


def test_vector_jws_with_a_changed_payload_fails(vector):
    header_b64, payload_b64, signature_b64 = vector["jws"].split(".")
    changed = b64url_encode(b64url_decode(payload_b64) + b"!")
    with pytest.raises(JwsVerifyError) as exc_info:
        verify_compact(
            f"{header_b64}.{changed}.{signature_b64}",
            jwks_key_resolver({"keys": [vector["jwk"]]}),
        )
    assert exc_info.value.code == "signature_invalid"


def test_sign_and_verify_own(vector):
    key = MLDSAKey.generate(kid="own-kid")
    holder = MLDSAKey.from_seed(bytes.fromhex(vector["seed_hex"]))
    header = {
        "typ": "kb+jwt",
        "alg": "ML-DSA-65",
        "jwk": {k: holder.public_jwk()[k] for k in ("kty", "alg", "pub")},
    }
    claims = {"aud": "https://shop.example.com", "nonce": "n-1", "note": "Piñata"}
    jws = encode_jwt(header, claims, key)

    header_b64, payload_b64, signature_b64 = jws.split(".")
    # Member order and compact, non-ASCII-preserving JSON are kept.
    assert b64url_decode(header_b64) == json.dumps(header, separators=(",", ":")).encode("ascii")
    assert b64url_decode(payload_b64) == json.dumps(
        claims, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert len(b64url_decode(signature_b64)) == SIGNATURE_BYTES

    verified = verify_compact(jws, lambda kid: MLDSAKey.from_jwk(key.public_jwk(), private=False))
    assert json.loads(verified.payload) == claims

    # A header without alg gets it written first; the public key alone verifies.
    raw = sign_compact({"kid": "own-kid"}, b"not json", key)
    assert b64url_decode(raw.split(".")[0]) == b'{"alg":"ML-DSA-65","kid":"own-kid"}'
    assert verify_compact(raw, lambda kid: key.public_key).payload == b"not json"

    with pytest.raises(ValueError):
        sign_compact({"alg": "EdDSA"}, b"x", key)


def test_signature_of_the_wrong_length_is_false_not_a_crash(vector):
    key = MLDSAKey.from_jwk(vector["jwk"], private=False)
    message = bytes.fromhex(vector["raw_to_be_signed_hex"])
    signature = b64url_decode(vector["jws"].split(".")[2])
    assert key.verify(signature, message)
    assert not key.verify(signature[:-1], message)
    assert not key.verify(signature + b"\x00", message)
    assert not key.verify(b"", message)


# ---------------------------------------------------------------------------
# The gate: ML-DSA-65 only, decided before the key is resolved
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "alg",
    ["none", "None", "HS256", "HS512", "RS256", "PS256", "EdDSA", "Ed25519", "ES256",
     "ES384", "ml-dsa-65", "ML-DSA-44", "ML-DSA-87", ""],
)
def test_gate_refuses_every_other_alg_without_resolving_a_key(vector, alg):
    _, payload_b64, signature_b64 = vector["jws"].split(".")
    header_b64 = b64_json({"alg": alg, "kid": vector["jwk"]["kid"]})
    for signature in (signature_b64, ""):
        with pytest.raises(JwsVerifyError) as exc_info:
            verify_compact(f"{header_b64}.{payload_b64}.{signature}", _never_called)
        assert exc_info.value.code == "algorithm_disallowed"


@pytest.mark.parametrize("header", [{"kid": "k"}, {"alg": None}, {"alg": ["ML-DSA-65"]}, {"alg": 65}])
def test_gate_refuses_a_missing_or_non_string_alg(header):
    jws = f"{b64_json(header)}.{b64url_encode(b'{}')}.AAAA"
    with pytest.raises(JwsVerifyError) as exc_info:
        verify_compact(jws, _never_called)
    assert exc_info.value.code == "algorithm_disallowed"


@pytest.mark.parametrize(
    "classical_key", [make_ed25519_signing_key, make_es256_signing_key], ids=["EdDSA", "ES256"]
)
def test_really_signed_classical_jws_is_refused_at_the_gate(classical_key):
    key = classical_key("classical-kid")
    header_b64 = b64_json({"alg": key.alg, "kid": key.kid})
    payload_b64 = b64_json({"iss": "https://as.oid4pay.com"})
    signature = raw_signature(key, f"{header_b64}.{payload_b64}".encode("ascii"))
    jws = f"{header_b64}.{payload_b64}.{b64url_encode(signature)}"
    with pytest.raises(JwsVerifyError) as exc_info:
        verify_compact(jws, _never_called)
    assert exc_info.value.code == "algorithm_disallowed"


@pytest.mark.parametrize(
    "jws",
    [
        "only.two",
        "a.b.c.d",
        ".e30.AAAA",
        "eyJhbGciOiJNTC1EU0EtNjUifQ..AAAA",
        "!!!.e30.AAAA",
        "eyJhbGciOiJNTC1EU0EtNjUifQ=.e30.AAAA",
        f"{b64url_encode(b'[1,2]')}.e30.AAAA",
        f"{b64url_encode(b'not json')}.e30.AAAA",
        f"{b64url_encode(b'[' * 100000)}.e30.AAAA",
    ],
)
def test_malformed_compact_jws_refused(jws):
    with pytest.raises(JwsVerifyError) as exc_info:
        verify_compact(jws, _never_called)
    assert exc_info.value.code == "malformed"


def test_resolved_key_of_another_type_never_verifies(vector):
    ed = make_ed25519_signing_key("ed-kid")
    with pytest.raises(JwsVerifyError) as exc_info:
        verify_compact(vector["jws"], lambda kid: ed.raw_private.public_key())
    assert exc_info.value.code == "signature_invalid"


# ---------------------------------------------------------------------------
# Keys: AKP ML-DSA-65 only
# ---------------------------------------------------------------------------


def _x25519_enc(kid: str) -> dict[str, Any]:
    raw = X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return {"kty": "OKP", "crv": "X25519", "x": b64url_encode(raw), "use": "enc", "kid": kid}


def test_okp_and_ec_jwks_are_refused(vector):
    for jwk in (
        make_ed25519_signing_key("ed").public_jwk,
        make_es256_signing_key("ec").public_jwk,
        _x25519_enc("x"),
    ):
        with pytest.raises(MLDSAKeyError):
            MLDSAKey.from_jwk(jwk)
        with pytest.raises(MLDSAKeyError):
            jwk_thumbprint(jwk)


@pytest.mark.parametrize(
    "change",
    [
        {"alg": "ML-DSA-44"},
        {"alg": "ml-dsa-65"},
        {"alg": None},
        {"kty": "OKP"},
        {"pub": None},
        {"pub": "AAAA"},
        {"kid": ""},
    ],
)
def test_malformed_akp_jwk_is_refused(vector, change):
    jwk = {**vector["jwk"], **change}
    jwk = {k: v for k, v in jwk.items() if v is not None}
    with pytest.raises(MLDSAKeyError):
        MLDSAKey.from_jwk(jwk)


def test_akp_pub_must_be_unpadded_base64url(vector):
    pub = vector["jwk"]["pub"]
    for bad in (pub + "=", pub.replace("-", "+", 1) if "-" in pub else "+" + pub[1:], pub + "\n"):
        with pytest.raises(MLDSAKeyError):
            MLDSAKey.from_jwk({**vector["jwk"], "pub": bad})


def test_private_member_rules(vector):
    private = MLDSAKey.from_seed(bytes.fromhex(vector["seed_hex"])).private_jwk()
    with pytest.raises(MLDSAKeyError):
        MLDSAKey.from_jwk(private, private=False)
    with pytest.raises(MLDSAKeyError):
        MLDSAKey.from_jwk(vector["jwk"], private=True)
    other_pub = MLDSAKey.generate().public_jwk()["pub"]
    with pytest.raises(MLDSAKeyError):
        MLDSAKey.from_jwk({**private, "pub": other_pub})
    with pytest.raises(MLDSAKeyError):
        MLDSAKey.from_jwk({**private, "priv": b64url_encode(b"\x00" * 31)})


# ---------------------------------------------------------------------------
# A JWKS may carry keys the profile never verifies with
# ---------------------------------------------------------------------------


def test_jwks_mixing_an_x25519_enc_key_with_the_akp_signing_key(vector):
    kid = vector["jwk"]["kid"]
    jwks = {
        "keys": [
            _x25519_enc("audit-export-1"),
            _x25519_enc(kid),
            make_ed25519_signing_key("ed-signing").public_jwk,
            "not an object",
            {**vector["jwk"], "use": "sig"},
        ]
    }
    resolve = jwks_key_resolver(jwks)
    assert resolve(kid).public_jwk()["pub"] == vector["jwk"]["pub"]
    assert resolve(None).kid == kid
    assert verify_compact(vector["jws"], resolve).alg == ALG

    with pytest.raises(MLDSAKeyError):
        resolve("ed-signing")
    with pytest.raises(MLDSAKeyError):
        resolve("audit-export-1")
    with pytest.raises(MLDSAKeyError):
        resolve("missing")


def test_jwks_resolver_refuses_ambiguity_and_garbage(vector):
    second = MLDSAKey.generate(kid="second").public_jwk()
    resolve = jwks_key_resolver({"keys": [vector["jwk"], second]})
    with pytest.raises(MLDSAKeyError):
        resolve(None)
    resolve = jwks_key_resolver({"keys": [vector["jwk"], dict(vector["jwk"])]})
    with pytest.raises(MLDSAKeyError):
        resolve(vector["jwk"]["kid"])
    resolve = jwks_key_resolver({"keys": [{**vector["jwk"], "priv": b64url_encode(b"\x00" * 32)}]})
    with pytest.raises(MLDSAKeyError):
        resolve(vector["jwk"]["kid"])
    for document in ({"keys": "x"}, {"no": "keys"}, ["keys"]):
        with pytest.raises(MLDSAKeyError):
            jwks_key_resolver(document)


def test_a_trailing_newline_is_not_base64url(vector):
    """A pattern anchored with ``$`` also matches before a trailing
    newline, and on Python 3.15 the base64 decoder then decodes such a
    value with the newline dropped (3.12 and earlier fail on the
    padding), so the alphabet check must be a full match. The inputs
    here pass the length rule, so only that check refuses them on every
    Python version."""

    seed_b64 = b64url_encode(bytes.fromhex(vector["seed_hex"]))
    for value in ("AAA\n", seed_b64 + "\n", vector["jwk"]["pub"] + "\n"):
        assert len(value) % 4 != 1
        with pytest.raises(ValueError):
            b64url_decode(value)
    with pytest.raises(MLDSAKeyError):
        MLDSAKey.from_jwk({**vector["jwk"], "pub": vector["jwk"]["pub"] + "\n"})
    private = MLDSAKey.from_seed(bytes.fromhex(vector["seed_hex"])).private_jwk()
    with pytest.raises(MLDSAKeyError):
        MLDSAKey.from_jwk({**private, "priv": seed_b64 + "\n"})
