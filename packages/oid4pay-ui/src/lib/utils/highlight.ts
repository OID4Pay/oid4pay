/**
 * Isomorphic syntax highlighting for the Code component.
 *
 * highlight.js core is registered once at module load with only the languages
 * the docs actually use, so the client bundle stays small. highlightToHtml runs
 * identically on the server (prerender) and the client, so the {@html} string it
 * produces matches on hydration (no mismatch). The output carries class names
 * (hljs-keyword, hljs-string, ...) that the global code-highlight stylesheet
 * colours per theme, so a single highlight pass serves both light and dark.
 */
import hljs from 'highlight.js/lib/core';
import bash from 'highlight.js/lib/languages/bash';
import go from 'highlight.js/lib/languages/go';
import http from 'highlight.js/lib/languages/http';
import json from 'highlight.js/lib/languages/json';
import python from 'highlight.js/lib/languages/python';
import typescript from 'highlight.js/lib/languages/typescript';
import xml from 'highlight.js/lib/languages/xml';

hljs.registerLanguage('bash', bash);
hljs.registerLanguage('go', go);
hljs.registerLanguage('http', http);
hljs.registerLanguage('json', json);
hljs.registerLanguage('python', python);
hljs.registerLanguage('typescript', typescript);
hljs.registerLanguage('xml', xml);

// Map the `lang` prop values used across the docs to a registered grammar.
// Anything not listed (text, plaintext, unknown) renders as escaped plain text.
const LANG_ALIASES: Record<string, string> = {
	bash: 'bash',
	sh: 'bash',
	shell: 'bash',
	go: 'go',
	http: 'http',
	json: 'json',
	python: 'python',
	py: 'python',
	typescript: 'typescript',
	ts: 'typescript',
	html: 'xml',
	xml: 'xml'
};

function escapeHtml(value: string): string {
	return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/**
 * Highlighted HTML for a known language, or HTML-escaped plain text otherwise.
 * The result is inserted via {@html}, so the escaped fallback is required.
 * Never uses highlightAuto: keeping the language explicit makes the output
 * deterministic (no SSR/client drift) and the registered-language set bounded.
 */
export function highlightToHtml(src: string, lang?: string): string {
	const grammar = lang ? LANG_ALIASES[lang.toLowerCase()] : undefined;
	if (!grammar) return escapeHtml(src);
	try {
		return hljs.highlight(src, { language: grammar, ignoreIllegals: true }).value;
	} catch {
		return escapeHtml(src);
	}
}
