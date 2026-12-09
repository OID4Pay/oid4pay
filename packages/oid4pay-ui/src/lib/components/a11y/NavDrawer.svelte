<!--
	NavDrawer: an accessible, Tailwind-free slide-over dialog for mobile
	navigation.

	Behavior:
	  - `bind:open` two-way controls visibility.
	  - role="dialog" + aria-modal="true"; label it via `title` or `ariaLabel`.
	  - On open: remembers the previously focused element, moves focus to the
	    first focusable element in the panel, and locks body scroll.
	  - Tab is trapped within the panel; Shift+Tab wraps backward.
	  - Escape closes. The backdrop closes on click.
	  - On close: restores focus to the element that was focused before opening.
	  - Slide + fade transitions collapse to 0ms under prefers-reduced-motion
	    (Svelte JS transitions are not CSS transitions, so the reduced-motion
	    stylesheet rule does not zero them; the duration is read at call time).

	The trigger lives in the consumer's markup. Wire it up like:
	  <button aria-expanded={open} aria-controls="nav-drawer"
	          onclick={() => (open = true)}>Menu</button>
	  <NavDrawer bind:open id="nav-drawer" title="Navigation">...</NavDrawer>

	SSR-safe: all window/document access is inside the open effect or event
	handlers, never at module top level.
-->
<script lang="ts">
	import { fade, fly } from 'svelte/transition';
	import type { Snippet } from 'svelte';

	interface Props {
		open?: boolean;
		/** Side the panel slides in from. */
		side?: 'left' | 'right';
		/** Visible heading text in the panel header. Also the dialog name. */
		title?: string;
		/** Explicit accessible name when no visible title is shown. */
		ariaLabel?: string;
		/** id for the panel, referenced by the trigger's aria-controls. */
		id?: string;
		/** Show the built-in header (title + close button). */
		showHeader?: boolean;
		/** Accessible label for the close button. */
		closeLabel?: string;
		class?: string;
		children?: Snippet;
	}

	let {
		open = $bindable(false),
		side = 'left',
		title = '',
		ariaLabel = undefined,
		id = undefined,
		showHeader = true,
		closeLabel = 'Close navigation menu',
		class: className = '',
		children
	}: Props = $props();

	let panel = $state<HTMLElement | null>(null);

	function close(): void {
		open = false;
	}

	// Svelte JS transitions ignore the global reduced-motion CSS rule, so read
	// the media query at call time and collapse the duration to 0 when the user
	// asked for reduced motion (instant open/close), otherwise 180ms.
	function motionDuration(): number {
		if (
			typeof window !== 'undefined' &&
			window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
		) {
			return 0;
		}
		return 180;
	}

	// Off-canvas X for the fly transition depends on which side it docks to.
	let flyX = $derived(side === 'left' ? -288 : 288);

	// Swipe-to-dismiss: drag the panel toward its dock edge and release past a
	// threshold to close, otherwise it snaps back. Pointer events cover touch,
	// pen, and mouse. Purely additive: button, backdrop, and Esc are unchanged.
	let dragX = $state(0);
	let dragging = $state(false);
	let settling = $state(false);
	let instantClose = $state(false);
	let pointerActive = false;
	let startX = 0;
	let startY = 0;
	let swipeAxis: 'h' | 'v' | null = null;
	let panelWidth = 288;
	let settleTimer: number | undefined;
	let closeTimer: number | undefined;

	function onPointerDown(event: PointerEvent): void {
		if (event.pointerType === 'mouse' && event.button !== 0) return;
		pointerActive = true;
		clearTimeout(closeTimer);
		clearTimeout(settleTimer);
		startX = event.clientX;
		startY = event.clientY;
		swipeAxis = null;
		settling = false;
		panelWidth = panel?.offsetWidth || 288;
	}

	function onPointerMove(event: PointerEvent): void {
		if (!pointerActive || swipeAxis === 'v') return;
		const dx = event.clientX - startX;
		const dy = event.clientY - startY;
		// Lock the gesture to an axis on first meaningful movement; a vertical
		// gesture is a scroll and must not drag the panel.
		if (swipeAxis === null) {
			if (Math.abs(dx) + Math.abs(dy) < 8) return;
			swipeAxis = Math.abs(dx) > Math.abs(dy) ? 'h' : 'v';
			if (swipeAxis === 'v') return;
			panel?.setPointerCapture?.(event.pointerId);
		}
		// Only allow movement toward the dock edge (the closing direction).
		dragX = side === 'left' ? Math.min(0, dx) : Math.max(0, dx);
		dragging = true;
	}

	function onPointerUp(): void {
		if (!pointerActive) return;
		pointerActive = false;
		if (swipeAxis === 'h' && dragging) {
			const threshold = Math.max(56, panelWidth * 0.33);
			if (Math.abs(dragX) >= threshold) {
				// Past the threshold: slide the rest of the way out, then unmount
				// instantly (fly duration 0) so the manual slide is the only motion.
				instantClose = true;
				settling = true;
				dragging = false;
				dragX = side === 'left' ? -panelWidth : panelWidth;
				closeTimer = window.setTimeout(() => {
					open = false;
					settling = false;
					instantClose = false;
					dragX = 0;
				}, 200);
				swipeAxis = null;
				return;
			}
		}
		// Under the threshold (or a tap): snap back to fully open.
		settling = dragging;
		dragging = false;
		dragX = 0;
		swipeAxis = null;
		if (settling) settleTimer = window.setTimeout(() => (settling = false), 200);
	}

	// Cancel any in-flight swipe timer if the drawer unmounts mid-gesture, so a
	// stale callback cannot write open/settling on a torn-down or reopened panel.
	$effect(() => () => {
		clearTimeout(settleTimer);
		clearTimeout(closeTimer);
	});

	// Focus management + Esc + body-scroll lock while open. On open: remember
	// the trigger (whatever had focus), move focus to the first focusable
	// element in the panel, lock scroll. On close (cleanup): restore focus and
	// scroll. The keydown handler implements the Tab focus trap + Esc-to-close.
	$effect(() => {
		if (!open) return;
		const node = panel;
		if (!node) return;

		const trigger =
			typeof document !== 'undefined'
				? (document.activeElement as HTMLElement | null)
				: null;

		const focusables = () =>
			Array.from(
				node.querySelectorAll<HTMLElement>(
					'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
				)
			);

		// Move focus into the dialog; fall back to the panel itself when the body
		// has no focusable children (keeps the trap from silently no-opping).
		const initial = focusables()[0] ?? node;
		initial.focus();

		function onKeydown(event: KeyboardEvent): void {
			if (!node) return;
			if (event.key === 'Escape') {
				event.preventDefault();
				close();
				return;
			}
			if (event.key !== 'Tab') return;
			const items = focusables();
			if (items.length === 0) {
				event.preventDefault();
				node.focus();
				return;
			}
			const firstEl = items[0];
			const lastEl = items[items.length - 1];
			const active = document.activeElement as HTMLElement | null;
			if (event.shiftKey) {
				if (active === firstEl || !node.contains(active)) {
					event.preventDefault();
					lastEl.focus();
				}
			} else {
				if (active === lastEl || !node.contains(active)) {
					event.preventDefault();
					firstEl.focus();
				}
			}
		}

		document.addEventListener('keydown', onKeydown, true);
		const prevOverflow = document.body.style.overflow;
		document.body.style.overflow = 'hidden';

		return () => {
			document.removeEventListener('keydown', onKeydown, true);
			document.body.style.overflow = prevOverflow;
			trigger?.focus();
		};
	});
</script>

{#if open}
	<div
		class="op-drawer__backdrop"
		onclick={close}
		transition:fade={{ duration: motionDuration() }}
		aria-hidden="true"
	></div>
	<div
		bind:this={panel}
		{id}
		role="dialog"
		aria-modal="true"
		aria-label={ariaLabel ?? (title || 'Menu')}
		tabindex="-1"
		transition:fly={{ x: flyX, duration: instantClose ? 0 : motionDuration() }}
		class="op-drawer__panel op-drawer__panel--{side} {className}"
		class:op-drawer__panel--dragging={dragging}
		class:op-drawer__panel--settling={settling}
		style:transform={dragX !== 0 || dragging || settling ? `translateX(${dragX}px)` : null}
		onpointerdown={onPointerDown}
		onpointermove={onPointerMove}
		onpointerup={onPointerUp}
		onpointercancel={onPointerUp}
	>
		{#if showHeader}
			<div class="op-drawer__header">
				<span class="op-drawer__title">{title || 'Menu'}</span>
				<button type="button" class="op-drawer__close" onclick={close} aria-label={closeLabel}>
					<svg
						class="op-drawer__close-icon"
						viewBox="0 0 24 24"
						fill="none"
						stroke="currentColor"
						stroke-width="2"
						stroke-linecap="round"
						stroke-linejoin="round"
						aria-hidden="true"
						focusable="false"
					>
						<path d="M18 6 6 18"></path>
						<path d="m6 6 12 12"></path>
					</svg>
				</button>
			</div>
		{/if}
		<div class="op-drawer__body">
			{@render children?.()}
		</div>
	</div>
{/if}

<style>
	.op-drawer__backdrop {
		position: fixed;
		inset: 0;
		z-index: 40;
		background-color: rgb(0 0 0 / 0.5);
			/* iOS Safari does not fire a click on a bare div on tap unless it reads as
			   clickable; cursor:pointer makes tap-to-dismiss work on touch. */
			cursor: pointer;
	}

	.op-drawer__panel {
		position: fixed;
		inset-block: 0;
		z-index: 50;
		display: flex;
		flex-direction: column;
		width: 18rem;
		max-width: 80%;
		background-color: hsl(var(--background));
		color: hsl(var(--foreground));
		box-shadow: var(--shadow-md);
		/* The browser owns vertical panning (body scroll); we own horizontal
		   (swipe-to-dismiss), so a horizontal drag is not stolen as a scroll. */
		touch-action: pan-y;
	}
	.op-drawer__panel--left {
		left: 0;
		border-right: 1px solid hsl(var(--border));
	}
	.op-drawer__panel--right {
		right: 0;
		border-left: 1px solid hsl(var(--border));
	}

	/* While the finger is down the transform follows it with no transition; on
	   release the panel animates (settle) to snap-back or fully-out. Neither
	   class is present during the open/close fly transition. */
	.op-drawer__panel--dragging {
		transition: none;
		will-change: transform;
	}
	.op-drawer__panel--settling {
		transition: transform 180ms var(--ease-standard, ease-out);
	}

	.op-drawer__header {
		display: flex;
		height: 3.5rem;
		align-items: center;
		justify-content: space-between;
		padding-inline: var(--space-4);
		border-bottom: 1px solid hsl(var(--border));
	}

	.op-drawer__title {
		font-size: var(--text-base);
		font-weight: var(--weight-semibold);
		letter-spacing: -0.0125em;
	}

	.op-drawer__close {
		display: inline-flex;
		height: 2.75rem;
		width: 2.75rem;
		align-items: center;
		justify-content: center;
		border: none;
		border-radius: var(--radius);
		background: transparent;
		color: hsl(var(--muted-foreground));
		cursor: pointer;
	}
	.op-drawer__close:hover {
		background-color: hsl(var(--accent));
		color: hsl(var(--accent-foreground));
	}
	.op-drawer__close:focus-visible {
		outline: 2px solid hsl(var(--ring));
		outline-offset: 2px;
	}
	.op-drawer__close-icon {
		height: 1.25rem;
		width: 1.25rem;
	}

	.op-drawer__body {
		flex: 1 1 0%;
		overflow-y: auto;
		padding: var(--space-4);
	}
</style>
