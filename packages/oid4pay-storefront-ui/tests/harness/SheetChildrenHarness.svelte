<!--
	Harness that mounts <AgentCheckoutSheet> with a children snippet so
	the tenant-injected footer branch is exercised in tests.
-->
<script lang="ts">
	import AgentCheckoutSheet from '../../src/lib/components/AgentCheckoutSheet.svelte';
	import type { AgentCheckoutStore } from '../../src/lib/types.js';

	interface Props {
		open: boolean;
		oid4acUri: string;
	}

	const props: Props = $props();

	const store: AgentCheckoutStore = {
		status: 'waiting',
		mandateId: null,
		transactionId: null,
		receipt: null,
		errorCode: null,
		errorDescription: null,
		oid4acUri: props.oid4acUri,
		open: () => undefined,
		cancel: () => undefined
	};
</script>

<AgentCheckoutSheet open={props.open} {store} onclose={() => undefined}>
	{#snippet children()}
		<div data-testid="sheet-footer">Tenant footer extension</div>
	{/snippet}
</AgentCheckoutSheet>
