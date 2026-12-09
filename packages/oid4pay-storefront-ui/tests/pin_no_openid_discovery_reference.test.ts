/**
 * Pin test: the storefront-UI does NOT reference the OIDC discovery
 * endpoint at runtime.
 *
 * The wallet owns the OIDC flow; the storefront-UI runs after the agent
 * has presented a mandate. OIDC discovery fields (`introspection_endpoint`,
 * `revocation_endpoint`, `subject_types_supported`, etc.) do not enter the
 * storefront-UI's code path.
 *
 * Surface-level grep: any future accidental import of an OIDC
 * discovery client into `src/lib/` surfaces here.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const LIB_ROOT = join(HERE, '..', 'src', 'lib');

function walk(dir: string, out: string[] = []): string[] {
	for (const entry of readdirSync(dir)) {
		const path = join(dir, entry);
		const s = statSync(path);
		if (s.isDirectory()) {
			walk(path, out);
		} else if (s.isFile() && /\.(ts|svelte|js)$/.test(path)) {
			out.push(path);
		}
	}
	return out;
}

describe('pin: storefront-UI has no OIDC discovery reference', () => {
	it('no /src/lib file references /.well-known/openid-configuration', () => {
		const files = walk(LIB_ROOT);
		const hits: string[] = [];
		for (const file of files) {
			const body = readFileSync(file, 'utf-8');
			if (body.includes('openid-configuration')) {
				hits.push(file);
			}
		}
		expect(hits).toEqual([]);
	});

	it('no /src/lib file references introspection_endpoint or revocation_endpoint', () => {
		const files = walk(LIB_ROOT);
		const hits: string[] = [];
		for (const file of files) {
			const body = readFileSync(file, 'utf-8');
			if (
				body.includes('introspection_endpoint') ||
				body.includes('revocation_endpoint')
			) {
				hits.push(file);
			}
		}
		expect(hits).toEqual([]);
	});
});
