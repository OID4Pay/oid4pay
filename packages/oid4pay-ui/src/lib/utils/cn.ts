import { clsx, type ClassValue } from 'clsx';

/**
 * Conditional className combiner.
 *
 * This library is Tailwind-free: every component styles itself with a scoped
 * <style> block driven by @oid4pay/tokens custom properties, so there are no
 * utility classes whose order needs reconciling. `cn` is therefore a plain
 * clsx passthrough (no tailwind-merge). It exists so callers can compose a
 * forwarded `class` prop with component-local class names ergonomically, and
 * so the helper signature matches the usual shadcn-style `cn`.
 */
export function cn(...inputs: ClassValue[]): string {
	return clsx(inputs);
}
