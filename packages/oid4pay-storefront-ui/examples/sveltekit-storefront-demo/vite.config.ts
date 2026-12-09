import adapter from '@sveltejs/adapter-node';
import { sveltekit } from '@sveltejs/kit/vite';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import { svelteTesting } from '@testing-library/svelte/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vitest/config';

export default defineConfig({
	plugins: [
		tailwindcss(),
		// SvelteKit configuration lives here (there is no svelte.config.js).
		sveltekit({
			preprocess: vitePreprocess(),
			adapter: adapter({
				out: 'build',
				precompress: false,
				envPrefix: 'OID4PAY_DEMO_'
			}),
			alias: {
				$lib: './src/lib',
				'$lib/*': './src/lib/*'
			}
		}),
		svelteTesting()
	],
	test: {
		globals: false,
		environment: 'jsdom',
		include: ['tests/**/*.{test,spec}.{js,ts}'],
		setupFiles: ['tests/setup.ts']
	},
	resolve: {
		conditions: ['browser']
	}
});
