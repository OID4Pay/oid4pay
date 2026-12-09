"""Try the verifier: mint a fresh sample mandate, check it with the real SDK, then
show what a merchant refuses. Nothing is sent over the network and no payment is
made. A stand-in issuer plays the part of OID4Pay, so the example runs offline.

    pip install oid4pay-oid4ac
    python -m oid4pay_oid4ac.try_the_verifier
"""

import base64
import hashlib
import json
import os
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from oid4pay_oid4ac import MandateVerifyError, canonical_offer_digest, verify_mandate

ISSUER = "https://issuer.example"
SHOP = "https://shop.example"
LIMIT_MINOR = 5000

CATALOGUE = {
    "starter": ("Standard Starter Set", 4500),
    "refill": ("Refill Pack", 4900),
    "deluxe": ("Deluxe 10-Piece Set", 14900),
}


def offer_of(order_id):
    name, price = CATALOGUE[order_id]
    return {"@type": "Offer", "merchant": SHOP, "sku": order_id, "name": name, "price": price, "priceCurrency": "EUR"}


def money(minor):
    return f"EUR {minor / 100:.2f}"


# ---- tiny JOSE helpers (cryptography only) -----------------------------------
# OID4AC signs with ML-DSA-65 (RFC 9964): an AKP key, a pure signature with the
# empty context, 3309 bytes, different on every call.
def b64u(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sha256_b64u(text):
    return b64u(hashlib.sha256(text.encode("ascii")).digest())


def compact_json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def new_key():
    private_key = MLDSA65PrivateKey.generate()
    pub = private_key.public_key().public_bytes_raw()
    return private_key, {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64u(pub)}


def thumbprint(jwk):
    return sha256_b64u(compact_json({"alg": jwk["alg"], "kty": jwk["kty"], "pub": jwk["pub"]}))


def jws(header, payload, private_key):
    signing_input = f"{b64u(compact_json(header))}.{b64u(compact_json(payload))}"
    return f"{signing_input}.{b64u(private_key.sign(signing_input.encode()))}"


def disclosure(name, value):
    return b64u(json.dumps([b64u(os.urandom(12)), name, value], separators=(",", ":")))


# ---- the stand-in issuer: signs what the human approved ------------------------
issuer_key, issuer_jwk = new_key()
issuer_jwk["kid"] = "issuer-1"


def mint(agent_jwk, approved_offer, expires_in_seconds=3600):
    now = int(time.time())
    disclosures = [
        disclosure("amount_minor", LIMIT_MINOR),
        disclosure("currency", "EUR"),
        disclosure("merchant", SHOP),
        disclosure("offer_digest", canonical_offer_digest(approved_offer)),
    ]
    issuer_jwt = jws(
        {"typ": "vc+sd-jwt", "alg": "ML-DSA-65", "kid": issuer_jwk["kid"]},
        {
            "vct": "https://schema.oid4pay.com/oid4ac/mandate/v1",
            "iss": ISSUER,
            "sub": "human-123",
            "aud": SHOP,
            "iat": now,
            "nbf": now,
            "exp": now + expires_in_seconds,
            "mandate_id": f"mandate-{os.urandom(4).hex()}",
            "agent_client_id": "agent-1",
            "oid4ac_version": "1.0",
            "cnf": {"jkt": thumbprint(agent_jwk)},
            "_sd_alg": "sha-256",
            "_sd": sorted(sha256_b64u(d) for d in disclosures),
        },
        issuer_key,
    )
    return issuer_jwt + "~" + "~".join(disclosures) + "~"


# ---- the agent: proves it holds its key, for this shop and this nonce ----------
def present(mandate, signing_key, jwk):
    kb = jws(
        {"typ": "kb+jwt", "alg": "ML-DSA-65", "jwk": jwk},
        {"iat": int(time.time()), "aud": SHOP, "nonce": "nonce-1", "sd_hash": sha256_b64u(mandate)},
        signing_key,
    )
    return mandate + kb


# ---- the merchant: checks the mandate, then its own amount rule ---------------
def check(label, order_id, shop=SHOP, expires_in_seconds=3600, other_agent=False):
    agent_key, agent_jwk = new_key()
    mandate = mint(agent_jwk, offer_of("starter"), expires_in_seconds)  # the order the human approved
    holder_key, holder_jwk = new_key() if other_agent else (agent_key, agent_jwk)
    presentation = present(mandate, holder_key, holder_jwk)
    reasons = []
    approved_minor = LIMIT_MINOR
    try:
        verified = verify_mandate(
            presentation,
            shop,
            jwks={"keys": [issuer_jwk]},
            expected_issuer=ISSUER,
            expected_nonce="nonce-1",
            expected_offer_digest=canonical_offer_digest(offer_of(order_id)),
        )
        approved_minor = verified.amount_minor
    except MandateVerifyError as error:
        reasons.append(error.code)
    # The SDK returns the approved maximum; comparing it with the charge is the merchant's rule.
    charge = CATALOGUE[order_id][1]
    if charge > approved_minor:
        reasons.append("over_limit")
    verdict = "accepted" if not reasons else "refused"
    detail = f"{money(charge)}, within the limit" if not reasons else ", ".join(reasons)
    print(f"{verdict:<9} {label:<21} {detail}")


def main():
    check("Standard Starter Set", "starter")
    check("Refill Pack", "refill")
    check("Deluxe 10-Piece Set", "deluxe")
    check("another shop", "starter", shop="https://other-shop.example")
    check("an expired mandate", "starter", expires_in_seconds=-60)
    check("another agent", "starter", other_agent=True)


if __name__ == "__main__":
    main()
