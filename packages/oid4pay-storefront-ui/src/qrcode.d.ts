/**
 * Ambient `qrcode` module declaration.
 *
 * Upstream `qrcode@^1.5.4` ships without `.d.ts`. We only use a small
 * surface (`toString`, `toDataURL`) so the cost of a full @types/qrcode
 * dependency does not earn its keep. If upstream publishes types in a
 * later release this file can be dropped.
 *
 * This file has no top-level imports/exports so TypeScript treats it as
 * a global script and `declare module` is interpreted as an ambient
 * module declaration (rather than an augmentation of the current
 * module, which would silently no-op).
 */
declare module 'qrcode' {
	export interface QRCodeRenderersOptions {
		type?: 'svg' | 'utf8' | 'terminal' | 'image/png' | 'image/jpeg' | 'image/webp';
		errorCorrectionLevel?: 'L' | 'M' | 'Q' | 'H';
		margin?: number;
		scale?: number;
		width?: number;
		color?: { dark?: string; light?: string };
	}
	export function toString(text: string, options?: QRCodeRenderersOptions): Promise<string>;
	export function toDataURL(text: string, options?: QRCodeRenderersOptions): Promise<string>;
	const _default: { toString: typeof toString; toDataURL: typeof toDataURL };
	export default _default;
}
