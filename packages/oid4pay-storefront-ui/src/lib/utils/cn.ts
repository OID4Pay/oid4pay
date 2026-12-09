import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

/**
 * Tailwind-aware className combiner: clsx for conditionals, tailwind-merge
 * so a later utility class wins over an earlier conflicting one.
 */
export function cn(...inputs: ClassValue[]): string {
	return twMerge(clsx(inputs));
}
