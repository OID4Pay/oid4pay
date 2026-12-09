<!--
	Icon: the one custom icon set. 24px grid, 1.5px stroke, round caps and joins,
	currentColor. Decorative by default (aria-hidden); pass `label` to expose one.
-->
<script lang="ts" module>
	export type IconName =
		| 'human'
		| 'agent'
		| 'merchant'
		| 'key'
		| 'signature'
		| 'check'
		| 'refuse'
		| 'receipt'
		| 'shield'
		| 'clock'
		| 'order'
		| 'terminal'
		| 'book'
		| 'arrow'
		| 'mail'
		| 'external'
		| 'copy'
		| 'replay'
		| 'play'
		| 'lock'
		| 'building'
		| 'code'
		| 'layers'
		| 'chain'
		| 'card'
		| 'pause'
		| 'alert'
		| 'bounds';

	export const ICON_PATHS: Record<IconName, string> = {
		human: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c0-3.9 3.1-6.5 7-6.5s7 2.6 7 6.5"/>',
		agent:
			'<rect x="5" y="7" width="14" height="11" rx="3"/><path d="M12 7V4M9.5 12.5h.01M14.5 12.5h.01M9 18v2M15 18v2"/>',
		merchant:
			'<path d="M4 9l1.5-5h13L20 9"/><path d="M4 9a2.7 2.7 0 0 0 5.3 0 2.7 2.7 0 0 0 5.4 0A2.7 2.7 0 0 0 20 9"/><path d="M5 12v8h14v-8"/>',
		key: '<circle cx="8" cy="15" r="3.5"/><path d="M10.5 12.5L19 4M15 8l2.5 2.5M17 6l2 2"/>',
		signature:
			'<path d="M4 16c1-6 3-8 3.8-5.6.8 2.4-1.4 6 .8 5.8 1.8-.2 2.2-4.2 3.6-4.2s.2 4.4 1.8 4L18 14"/><path d="M4 20h16"/>',
		check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
		refuse: '<path d="M6 6l12 12M18 6L6 18"/>',
		receipt: '<path d="M6 3h12v18l-3-2-3 2-3-2-3 2z"/><path d="M9 8h6M9 12h6"/>',
		shield:
			'<path d="M12 3l7 3v5.5c0 4.3-2.9 7.6-7 9.5-4.1-1.9-7-5.2-7-9.5V6z"/><path d="M9 12l2.2 2.2L15.5 10"/>',
		clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
		order: '<path d="M7 3h8l4 4v14H7z"/><path d="M15 3v4h4M10 12h6M10 16h6"/>',
		terminal: '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M7 10l3 2.5L7 15M12.5 15H17"/>',
		book: '<path d="M5 4h10a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3z"/><path d="M5 17a3 3 0 0 1 3-3h10"/>',
		arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
		mail: '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M4 7l8 6 8-6"/>',
		external: '<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
		copy: '<rect x="8" y="8" width="12" height="12" rx="2.5"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
		replay: '<path d="M4 12a8 8 0 1 0 2.6-5.9M4 4v4.5h4.5"/>',
		play: '<path d="M8 5.5v13l11-6.5z"/>',
		lock: '<rect x="5" y="11" width="14" height="9" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
		building: '<path d="M4 20h16M6 20V9l6-4 6 4v11M10 20v-5h4v5"/>',
		code: '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>',
		layers: '<path d="M12 4l9 5-9 5-9-5z"/><path d="M3 14l9 5 9-5"/>',
		chain:
			'<path d="M9.5 14.5l5-5M8 11l-2 2a3.5 3.5 0 0 0 5 5l2-2M16 13l2-2a3.5 3.5 0 0 0-5-5l-2 2"/>',
		card: '<rect x="3" y="6" width="18" height="12" rx="2.5"/><path d="M3 10h18M7 15h3"/>',
		pause: '<path d="M9 5.5v13M15 5.5v13"/>',
		alert: '<path d="M12 4.5L21 19.5H3z"/><path d="M12 10v4M12 17v.01"/>',
		bounds: '<path d="M4 9V5a1 1 0 0 1 1-1h4M15 4h4a1 1 0 0 1 1 1v4M20 15v4a1 1 0 0 1-1 1h-4M9 20H5a1 1 0 0 1-1-1v-4"/><circle cx="12" cy="12" r="2.5"/>'
	};
</script>

<script lang="ts">
	interface Props {
		name: IconName;
		size?: number;
		label?: string;
		class?: string;
	}

	let { name, size = 24, label = undefined, class: className = '' }: Props = $props();
</script>

<svg
	class={`op-icon ${className}`}
	width={size}
	height={size}
	viewBox="0 0 24 24"
	fill="none"
	stroke="currentColor"
	stroke-width="1.5"
	stroke-linecap="round"
	stroke-linejoin="round"
	role={label ? 'img' : undefined}
	aria-label={label}
	aria-hidden={label ? undefined : 'true'}
	focusable="false"
>
	{@html ICON_PATHS[name]}
</svg>

<style>
	.op-icon {
		flex: none;
	}
</style>
