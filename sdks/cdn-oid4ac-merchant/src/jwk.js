// Browser-friendly base64url + JWK thumbprint helpers.
// Browser JWK helpers built on the Web Crypto API and atob/btoa so
// the bundle stays Node-free.

export function b64urlEncode(bytes) {
  let str = "";
  for (let i = 0; i < bytes.length; i++) {
    str += String.fromCharCode(bytes[i]);
  }
  // btoa() yields standard base64; convert to base64url and strip pad.
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(segment) {
  let s = segment.replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4;
  if (pad === 2) s += "==";
  else if (pad === 3) s += "=";
  else if (pad !== 0) throw new Error("invalid base64url length");
  const decoded = atob(s);
  const out = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i++) {
    out[i] = decoded.charCodeAt(i);
  }
  return out;
}

export async function sha256B64Url(data) {
  let bytes;
  if (typeof data === "string") {
    bytes = new TextEncoder().encode(data);
  } else {
    bytes = data;
  }
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return b64urlEncode(new Uint8Array(digest));
}

// RFC 7638 thumbprint. OID4Pay keys are AKP ML-DSA-65 only, so an OKP or
// EC JWK is refused here rather than hashed.
export { jwkThumbprint as jktThumbprint } from "./mldsa.js";
