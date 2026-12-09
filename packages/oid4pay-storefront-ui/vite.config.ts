import { sveltekit } from '@sveltejs/kit/vite';
import { svelteTesting } from '@testing-library/svelte/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vitest/config';

export default defineConfig({
	plugins: [tailwindcss(), sveltekit(), svelteTesting()],
	test: {
		globals: false,
		environment: 'jsdom',
		include: [
			'tests/**/*.{test,spec}.{js,ts}',
			'tests/**/*.{test,spec}.svelte.{js,ts}',
			'src/**/*.{test,spec}.{js,ts}'
		],
		setupFiles: ['tests/setup.ts'],
		// Run the whole storefront-ui vitest matrix in one worker; the
		// per-test cost is dominated by jsdom + Svelte runtime startup,
		// and isolation is not load-bearing for component tests.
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
		port: 5300,
		host: '127.0.0.1',
		strictPort: false
	}
});
