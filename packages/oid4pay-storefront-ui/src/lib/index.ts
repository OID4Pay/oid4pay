/**
 * @oid4pay/storefront-ui
 *
 * Reusable Svelte 5 components for the Pay With Agent storefront
 * checkout flow. The components consume the canonical OID4AC wire
 * shapes (offer signatures, the oid4ac:// pay URI, mandate status).
 *
 * The package ships as a SvelteKit-packaged library (svelte-package
 * mode). Consumers import the components and hooks they need; no
 * top-level CSS is forced into the host application (the components
 * use Tailwind utility classes; the host provides the Tailwind
 * runtime and the theme tokens defined in `src/app.css`).
 */

export {
	PayWithAgentRadio,
	AgentCheckoutSheet,
	AgentCheckoutStatus,
	OfferSignatureBadge
} from './components/index.js';

export { useAgentCheckout } from './hooks/index.js';

export { defaultLabels, resolveLabels } from './labels.js';
export type { StorefrontLabels, StorefrontLabelsInput, StatusLabel } from './labels.js';

export {
	cn,
	buildOid4acPayUri,
	resolveOfferUrl,
	Oid4acUriError,
	qrToDataUrl,
	qrToSvgString
} from './utils/index.js';

export type {
	BuildOid4acPayUriOptions,
	Oid4acUriErrorCode,
	QrRenderOptions
} from './utils/index.js';

export {
	verifyOfferSignature,
	verifyOfferOnMount
} from './utils/verify_offer.js';
export type {
	VerifyOfferInputs,
	VerifyOfferOnMountOptions
} from './utils/verify_offer.js';

export type {
	AgentCheckoutInit,
	AgentCheckoutLineItem,
	AgentCheckoutReceipt,
	AgentCheckoutStatus as AgentCheckoutStatusValue,
	AgentCheckoutStore,
	MandateStatusResponse,
	OfferSignatureResult
} from './types.js';
