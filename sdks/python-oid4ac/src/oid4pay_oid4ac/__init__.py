"""OID4Pay merchant SDK (Python).

Verifies SD-JWT VC mandates issued by the OID4Pay Authorization Server
(and, when configured, SD-JWT VC credentials from explicitly trusted
issuers) and RFC 9421 HTTP Message Signatures over schema.org Offer
JSON-LD bodies. The SDK exposes two top-level functions:

- :func:`verify_mandate`: validate a presented mandate. The merchant
  controls the nonce and offer-digest replay state locally; the SDK
  checks the SD-JWT VC issuer signature, canonical claims, audience
  binding, disclosures, and the KB-JWT proof of possession. Pass
  ``trusted_issuers`` (a list of :class:`TrustedIssuer`) to also
  accept credentials from issuers other than the OID4Pay AS.
- :func:`verify_offer`: validate the RFC 9421 signature header set
  attached to a signed schema.org Offer JSON-LD body. Used by the
  merchant to verify their own outbound offers in a round-trip test;
  used by an agent to verify the offer it received from a merchant.

OID4AC signs with one algorithm at every end: ML-DSA-65 (FIPS 204; JOSE
per RFC 9964). A mandate, its KB-JWT and a
signed offer or catalog must carry ``ML-DSA-65`` (RFC 9421:
``ml-dsa-65``), keys are AKP JWKs, and the algorithm is checked before
any key is resolved or any JWKS is fetched, so ``EdDSA``, ``ES256``,
``alg=none`` and HMAC are refused outright. The one exception is a
credential from a configured trusted issuer, which
keeps its issuer's algorithm and is verified in one isolated module.

References:

- draft-ietf-oauth-sd-jwt-vc, draft-ietf-oauth-selective-disclosure-jwt
- RFC 7800 (cnf claim), RFC 9449 section 6 (DPoP holder binding)
- RFC 7638 (JWK thumbprint), RFC 9421 (HTTP Message Signatures),
  RFC 9530 (Content-Digest), RFC 9964 (ML-DSA for JOSE)
"""

from __future__ import annotations

from oid4pay_oid4ac.catalog import (
    CATALOG_CONTEXT_IRI,
    CATALOG_TYPE,
    CATALOG_VERSION,
    DEFAULT_CATALOG_PAGE_SIZE,
    DEFAULT_CATALOG_PATH,
    DEFAULT_CATALOG_TTL_SECONDS,
    CatalogItem,
    CatalogPage,
    VerifiedCatalog,
    pick_cheapest_matching,
    pick_in_stock,
    serve_catalog,
    verify_catalog,
)
from oid4pay_oid4ac._jwks import (
    DEFAULT_FETCH_TIMEOUT_SECONDS,
    DEFAULT_JWKS_TTL_SECONDS,
    DEFAULT_MAX_RETRIES,
    JWKSCache,
    fetch_jwks,
)
from oid4pay_oid4ac.errors import (
    MandateVerifyError,
    NetworkError,
    OID4PayError,
    OfferVerifyError,
)
from oid4pay_oid4ac.mandate import (
    TRUSTED_ISSUER_ALGORITHMS,
    TrustedIssuer,
    VerifiedMandate,
    VerifiedTrustedCredential,
    verify_mandate,
)
from oid4pay_oid4ac.observability import (
    NoopObserver,
    Observer,
    OpenTelemetryObserver,
)
from oid4pay_oid4ac.offer import (
    OfferSignatureHeaders,
    VerifiedOffer,
    canonical_offer_digest,
    verify_offer,
)

__version__ = "0.1.0"

__all__ = [
    "CATALOG_CONTEXT_IRI",
    "CATALOG_TYPE",
    "CATALOG_VERSION",
    "DEFAULT_CATALOG_PAGE_SIZE",
    "DEFAULT_CATALOG_PATH",
    "DEFAULT_CATALOG_TTL_SECONDS",
    "DEFAULT_FETCH_TIMEOUT_SECONDS",
    "DEFAULT_JWKS_TTL_SECONDS",
    "DEFAULT_MAX_RETRIES",
    "TRUSTED_ISSUER_ALGORITHMS",
    "CatalogItem",
    "CatalogPage",
    "JWKSCache",
    "MandateVerifyError",
    "NetworkError",
    "NoopObserver",
    "OID4PayError",
    "Observer",
    "OfferSignatureHeaders",
    "OfferVerifyError",
    "OpenTelemetryObserver",
    "TrustedIssuer",
    "VerifiedCatalog",
    "VerifiedMandate",
    "VerifiedOffer",
    "VerifiedTrustedCredential",
    "__version__",
    "canonical_offer_digest",
    "fetch_jwks",
    "pick_cheapest_matching",
    "pick_in_stock",
    "serve_catalog",
    "verify_catalog",
    "verify_mandate",
    "verify_offer",
]
