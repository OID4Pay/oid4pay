import adapter from '@sveltejs/adapter-node';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

/**
 * SvelteKit `svelte-package` build for the OID4Pay storefront UI
 * component library. The package ships as a Svelte component library;
 * the adapter is only used by the in-package vitest harness so any
 * SvelteKit utility imports resolve correctly during tests.
 *
 * @type {import('@sveltejs/kit').Config}
 */
const config = {
	preprocess: vitePreprocess(),
	kit: {
		adapter: adapter({
			out: 'build',
			precompress: false,
			envPrefix: 'OID4PAY_STOREFRONT_UI_'
		}),
		alias: {
			$lib: './src/lib',
			'$lib/*': './src/lib/*'
		}
	}
};

export default config;
