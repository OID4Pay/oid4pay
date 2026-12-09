/**
 * Storefront-side RFC 9421 verifier for signed offers (subset).
 *
 * Verifies the detached HTTP Message Signature a merchant puts on an
 * offer response, in the browser or on the server, with no Node API:
 * SHA-256 comes from @noble/hashes and the signature check from the
 * ML-DSA-65 verifier in ./mldsa.ts. It runs the same checks as the OID4AC
 * merchant verifiers (`@oid4pay/oid4ac-merchant`), so a storefront page and
 * the merchant's server reach the same verdict and the same error code.
 *
 * OID4Pay offers are signed with ml-dsa-65 only. ed25519 and
 * ecdsa-p256-sha256 are refused at the algorithm gate like any other alg.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
	ALG as ML_DSA_65,
	HTTP_SIG_ALG,
	KTY as AKP,
	publicKeyFromJwk,
	verify as mlDsaVerify
} from './mldsa.js';

export class OfferVerifyError extends Error {
	readonly code: string;

	constructor(code: string, message: string) {
		super(message);
		this.name = 'OfferVerifyError';
		this.code = code;
	}
}

export interface OfferJwk {
	kty?: string;
	kid?: string;
	alg?: string;
	use?: string;
	key_ops?: string[];
	[key: string]: unknown;
}

export interface OfferJwkSet {
	keys: OfferJwk[];
}

export interface OfferHeaders {
	signatureInput: string;
	signature: string;
	contentDigest: string;
	contentType?: string;
	method?: string;
	targetUri: string;
}

export interface OfferVerifyOptions {
	expectedTargetUri?: string;
	now?: number;
	createdSkewSeconds?: number;
}

export interface VerifiedOffer {
	keyid: string;
	alg: string;
	created: number;
	expires: number;
	method: string;
	targetUri: string;
}

const ALLOWED_ALGS: ReadonlySet<string> = new Set([HTTP_SIG_ALG]);
export const DEFAULT_OFFER_CREATED_SKEW_SECONDS = 60;
const REQUIRED_COMPONENTS = ['@method', '@target-uri', '@authority'];

const encoder = new TextEncoder();

function canonicalStringify(value: unknown): string {
	if (value === null || value === undefined) {
		return JSON.stringify(value ?? null);
	}
	if (Array.isArray(value)) {
		return `[${value.map(canonicalStringify).join(',')}]`;
	}
	if (typeof value === 'object') {
		const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
			a < b ? -1 : a > b ? 1 : 0
		);
		return `{${entries
			.map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`)
			.join(',')}}`;
	}
	return JSON.stringify(value);
}

interface ParsedSignatureInput {
	label: string;
	components: string[];
	params: Record<string, string>;
}

function parseSignatureInput(header: string): ParsedSignatureInput {
	if (typeof header !== 'string' || !header.includes('=')) {
		throw new OfferVerifyError('offer_signature_malformed', 'Signature-Input header is malformed');
	}
	const eq = header.indexOf('=');
	const label = header.slice(0, eq).trim();
	const rhs = header.slice(eq + 1).trim();
	if (!label || !rhs.startsWith('(')) {
		throw new OfferVerifyError(
			'offer_signature_malformed',
			"Signature-Input missing '(' after label"
		);
	}
	const close = rhs.indexOf(')');
	if (close === -1) {
		throw new OfferVerifyError('offer_signature_malformed', "Signature-Input missing ')'");
	}
	const components = rhs
		.slice(1, close)
		.split(/\s+/)
		.map((s) => s.trim().replace(/^"(.*)"$/, '$1'))
		.filter(Boolean);
	const paramsBlob = rhs
		.slice(close + 1)
		.replace(/^;/, '')
		.trim();
	const params: Record<string, string> = {};
	if (paramsBlob) {
		for (const pair of paramsBlob.split(';')) {
			const p = pair.trim();
			if (!p.includes('=')) continue;
			const idx = p.indexOf('=');
			const k = p.slice(0, idx).trim();
			let v = p.slice(idx + 1).trim();
			if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
				v = v.slice(1, -1);
			}
			params[k] = v;
		}
	}
	return { label, components, params };
}

// Decode an RFC 9421 base64 (not base64url) blob. A malformed blob makes
// atob throw a DOMException; it becomes a typed offer_signature_malformed.
function decodeBase64Bytes(blob: string, context: string): Uint8Array {
	const std = blob.replace(/-/g, '+').replace(/_/g, '/');
	const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
	let decoded: string;
	try {
		decoded = atob(padded);
	} catch {
		throw new OfferVerifyError('offer_signature_malformed', `${context} is not valid base64`);
	}
	const out = new Uint8Array(decoded.length);
	for (let i = 0; i < decoded.length; i++) out[i] = decoded.charCodeAt(i);
	return out;
}

function parseSignatureHeader(header: string, label: string): Uint8Array {
	const prefix = `${label}=:`;
	if (typeof header !== 'string' || !header.startsWith(prefix) || !header.endsWith(':')) {
		throw new OfferVerifyError(
			'offer_signature_malformed',
			`Signature header does not match ${label}=:<base64>:`
		);
	}
	return decodeBase64Bytes(header.slice(prefix.length, -1), 'Signature header');
}

function parseContentDigest(header: string): Uint8Array {
	if (typeof header !== 'string') {
		throw new OfferVerifyError('offer_signature_malformed', 'Content-Digest header missing');
	}
	for (const piece of header.split(',').map((p) => p.trim())) {
		if (piece.startsWith('sha-256=:') && piece.endsWith(':')) {
			return decodeBase64Bytes(piece.slice('sha-256=:'.length, -1), 'Content-Digest');
		}
	}
	throw new OfferVerifyError(
		'offer_signature_malformed',
		'Content-Digest does not contain a sha-256 entry'
	);
}

function normaliseAuthority(targetUri: string): string {
	const url = new URL(targetUri);
	let a = url.host.toLowerCase();
	if (url.protocol === 'https:' && a.endsWith(':443')) a = a.slice(0, -':443'.length);
	else if (url.protocol === 'http:' && a.endsWith(':80')) a = a.slice(0, -':80'.length);
	return a;
}

function buildSignatureBase(input: {
	components: string[];
	params: Record<string, string>;
	method: string;
	targetUri: string;
	contentType: string;
	contentDigestHeader: string;
}): Uint8Array {
	let url: URL;
	try {
		url = new URL(input.targetUri);
	} catch {
		throw new OfferVerifyError(
			'offer_signature_malformed',
			`targetUri must be an absolute http(s) URL, got ${input.targetUri}`
		);
	}
	if (url.protocol !== 'https:' && url.protocol !== 'http:') {
		throw new OfferVerifyError(
			'offer_signature_malformed',
			`targetUri must be an absolute http(s) URL, got ${input.targetUri}`
		);
	}
	const authority = normaliseAuthority(input.targetUri);
	const lines: string[] = [];
	for (const c of input.components) {
		const name = c.toLowerCase();
		if (name === '@method') lines.push(`"@method": ${input.method.toUpperCase()}`);
		else if (name === '@target-uri') lines.push(`"@target-uri": ${input.targetUri}`);
		else if (name === '@authority') lines.push(`"@authority": ${authority}`);
		else if (name === 'content-type') lines.push(`"content-type": ${input.contentType}`);
		else if (name === 'content-digest')
			lines.push(`"content-digest": ${input.contentDigestHeader}`);
		else
			throw new OfferVerifyError(
				'offer_signature_malformed',
				`signature input names unsupported component ${c}`
			);
	}
	const componentsSerialised = input.components.map((c) => `"${c}"`).join(' ');
	const pieces: string[] = [];
	for (const [k, v] of Object.entries(input.params)) {
		if (k === 'created' || k === 'expires') pieces.push(`${k}=${v}`);
		else pieces.push(`${k}="${v}"`);
	}
	let sigParams = `(${componentsSerialised})`;
	if (pieces.length > 0) sigParams = `${sigParams};${pieces.join(';')}`;
	lines.push(`"@signature-params": ${sigParams}`);
	return encoder.encode(lines.join('\n'));
}

// A JWKS member a signature may be checked against: no `use` other than
// "sig" and no `key_ops` that leave out "verify".
function isSigningMember(key: OfferJwk): boolean {
	if (typeof key.use === 'string' && key.use !== 'sig') return false;
	if (Array.isArray(key.key_ops) && !key.key_ops.includes('verify')) return false;
	return true;
}

// Resolve the keyid to the merchant's ML-DSA-65 public key. A JWKS may
// carry other keys (an X25519 `use: "enc"` key, a key kept for another
// protocol), so the keyset is parsed by skipping: members that are not
// signing keys are passed over, and only the key the keyid names must be
// an AKP ML-DSA-65 key.
function resolveOfferKey(jwks: OfferJwkSet, keyid: string): Uint8Array {
	const keys: unknown[] = jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
	const named = keys.filter(
		(k): k is OfferJwk => k !== null && typeof k === 'object' && (k as OfferJwk).kid === keyid
	);
	const signing = named.filter(isSigningMember);
	if (signing.length === 0) {
		throw new OfferVerifyError(
			'offer_keyid_unknown',
			named.length === 0
				? `merchant JWKS does not contain a key with kid=${JSON.stringify(keyid)}`
				: `merchant JWKS key kid=${JSON.stringify(keyid)} is not a signing key`
		);
	}
	const jwk = signing.find((k) => k.kty === AKP) ?? signing[0]!;
	if (jwk.kty !== AKP) {
		throw new OfferVerifyError(
			'offer_alg_mismatch',
			`JWK kid=${JSON.stringify(keyid)} is kty=${JSON.stringify(jwk.kty)}; only ${AKP} ${ML_DSA_65} keys verify signed offers`
		);
	}
	if (jwk.alg !== ML_DSA_65) {
		throw new OfferVerifyError(
			'offer_alg_mismatch',
			`JWK kid=${JSON.stringify(keyid)} alg=${JSON.stringify(jwk.alg)} does not match the signature alg ${JSON.stringify(HTTP_SIG_ALG)}; the JWK must say ${JSON.stringify(ML_DSA_65)}`
		);
	}
	try {
		return publicKeyFromJwk(jwk);
	} catch (err) {
		throw new OfferVerifyError(
			'offer_signature_invalid',
			`ML-DSA-65 public key import failed: ${(err as Error).message}`
		);
	}
}

export function verifyOffer(
	offerBody: unknown,
	headers: OfferHeaders,
	merchantJwks: OfferJwkSet,
	options: OfferVerifyOptions = {}
): VerifiedOffer {
	const { label, components, params } = parseSignatureInput(headers.signatureInput);
	for (const k of ['created', 'expires', 'keyid', 'alg']) {
		if (!(k in params)) {
			throw new OfferVerifyError(
				'offer_signature_malformed',
				`Signature-Input missing required parameter ${k}`
			);
		}
	}
	const created = Number.parseInt(params['created']!, 10);
	const expires = Number.parseInt(params['expires']!, 10);
	if (!Number.isFinite(created) || !Number.isFinite(expires)) {
		throw new OfferVerifyError('offer_signature_malformed', 'created / expires must be integers');
	}
	// The algorithm gate runs before any key is looked at.
	const alg = params['alg']!;
	if (!ALLOWED_ALGS.has(alg)) {
		throw new OfferVerifyError(
			'offer_alg_rejected',
			`alg ${JSON.stringify(alg)} is not in the signed-offer algorithm whitelist; OID4Pay offers are signed with ml-dsa-65 only`
		);
	}
	const skew = options.createdSkewSeconds ?? DEFAULT_OFFER_CREATED_SKEW_SECONDS;
	const wall = options.now ?? Math.floor(Date.now() / 1000);
	if (expires <= wall) {
		throw new OfferVerifyError(
			'offer_signature_expired',
			`offer signature expired at ${expires} (now=${wall})`
		);
	}
	if (created > wall + skew) {
		throw new OfferVerifyError(
			'offer_signature_created_in_future',
			`created ${created} is more than ${skew}s ahead of now=${wall}`
		);
	}
	const componentSet = new Set(components.map((c) => c.toLowerCase()));
	for (const r of REQUIRED_COMPONENTS) {
		if (!componentSet.has(r)) {
			throw new OfferVerifyError(
				'offer_signature_malformed',
				`signature input missing required component ${r}`
			);
		}
	}
	if (!componentSet.has('content-digest') || !componentSet.has('content-type')) {
		throw new OfferVerifyError(
			'offer_signature_malformed',
			'signature input must cover content-digest and content-type'
		);
	}

	const expectedDigest = parseContentDigest(headers.contentDigest);
	const computed = sha256(encoder.encode(canonicalStringify(offerBody)));
	if (
		expectedDigest.length !== computed.length ||
		!expectedDigest.every((b, i) => b === computed[i])
	) {
		throw new OfferVerifyError(
			'offer_body_digest_mismatch',
			'Content-Digest does not match the offer body canonical SHA-256'
		);
	}

	if (options.expectedTargetUri !== undefined && options.expectedTargetUri !== headers.targetUri) {
		throw new OfferVerifyError(
			'offer_target_uri_mismatch',
			`signature target_uri ${headers.targetUri} does not match expected ${options.expectedTargetUri}`
		);
	}

	const keyid = params['keyid']!;
	const publicKey = resolveOfferKey(merchantJwks, keyid);

	const method = headers.method ?? 'GET';
	const signatureBase = buildSignatureBase({
		components,
		params,
		method,
		targetUri: headers.targetUri,
		contentType: headers.contentType ?? 'application/json',
		contentDigestHeader: headers.contentDigest
	});
	const signature = parseSignatureHeader(headers.signature, label);
	if (!mlDsaVerify(signature, signatureBase, publicKey)) {
		throw new OfferVerifyError('offer_signature_invalid', 'ML-DSA-65 signature did not verify');
	}
	return {
		keyid,
		alg,
		created,
		expires,
		method: method.toUpperCase(),
		targetUri: headers.targetUri
	};
}
