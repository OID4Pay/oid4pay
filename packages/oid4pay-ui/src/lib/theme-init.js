// No-flash theme init. Add this to <head> as a render-blocking script BEFORE
// any stylesheet so the correct theme is painted on the first frame, with no
// flash of the wrong theme before hydration. Serve it as a static asset (it
// loads under `script-src 'self'`, so it is CSP-safe; it carries no inline
// hash that an edit would invalidate).
//
// It MUST stay consistent with the runtime controller in stores/theme.svelte.ts:
// same localStorage key ('mode-watcher-mode'), same `dark` class, same default
// source, and the same resolve rule (dark iff explicit dark OR system-prefers-dark).
// The default comes from <html data-theme-default="dark|light|system"> and is
// 'system' when the attribute is absent. The visitor's saved choice always wins,
// and the default itself is never written to storage.
(function () {
	var root = document.documentElement;
	var attr = root.getAttribute('data-theme-default');
	var mode = attr === 'dark' || attr === 'light' ? attr : 'system';
	try {
		var saved = localStorage.getItem('mode-watcher-mode');
		if (saved === 'light' || saved === 'dark' || saved === 'system') mode = saved;
	} catch (e) {
		// localStorage can throw (privacy mode / disabled storage); keep default.
	}
	var dark =
		mode === 'dark' ||
		(mode === 'system' &&
			typeof window.matchMedia === 'function' &&
			window.matchMedia('(prefers-color-scheme: dark)').matches);
	root.classList.toggle('dark', dark);
	root.style.colorScheme = dark ? 'dark' : 'light';
})();
