import { sveltekit } from '@sveltejs/kit/vite';
import { svelteTesting } from '@testing-library/svelte/vite';
import { defineConfig } from 'vitest/config';

/**
 * No Tailwind plugin: every component in this library styles itself with a
 * scoped <style> block driven by @oid4pay/tokens custom properties, so the
 * library is consumable in a plain-CSS site and a Tailwind app
 * alike with no utility-class runtime requirement.
 */
export default defineConfig({
	plugins: [sveltekit(), svelteTesting()],
	test: {
		globals: false,
		environment: 'jsdom',
		include: [
			'tests/**/*.{test,spec}.{js,ts}',
			'tests/**/*.{test,spec}.svelte.{js,ts}',
			'src/**/*.{test,spec}.{js,ts}'
		],
		setupFiles: ['tests/setup.ts'],
		// One worker for the whole matrix; per-test cost is dominated by jsdom +
		// Svelte runtime startup and isolation is not load-bearing here.
		pool: 'threads',
		isolate: false,
		fileParallelism: false,
		testTimeout: 15_000,
		hookTimeout: 15_000,
		coverage: {
			provider: 'v8',
			reporter: ['text', 'text-summary', 'html', 'json'],
			include: ['src/lib/**/*.{ts,svelte}'],
			exclude: ['src/lib/**/index.ts', 'src/lib/types.ts'],
			reportsDirectory: './coverage'
		}
	},
	resolve: {
		conditions: ['browser']
	},
	server: {
		port: 5310,
		host: '127.0.0.1',
		strictPort: false
	}
});
