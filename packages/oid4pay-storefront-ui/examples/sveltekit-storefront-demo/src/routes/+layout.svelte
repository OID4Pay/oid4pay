<script lang="ts">
	import '../app.css';
	import type { Snippet } from 'svelte';

	let { children }: { children: Snippet } = $props();
</script>

<div class="mx-auto flex min-h-screen max-w-2xl flex-col gap-6 p-6">
	<header class="border-b pb-4">
		<a href="/" class="text-xl font-semibold">OID4Pay Storefront Demo</a>
		<p class="text-xs text-muted-foreground">
			Example storefront wired with @oid4pay/storefront-ui.
		</p>
	</header>
	<main class="flex-1">
		{@render children()}
	</main>
	<footer class="border-t pt-4 text-xs text-muted-foreground">
		Demo only. Not for production. The Pay With Agent option does not move real funds.
	</footer>
</div>
