<!--
	AgentRun: the home-page hero. A simulated agent run in three parts: the
	agent's transcript (left), what OID4Pay signs and what the merchant checks
	(right), and buttons a visitor can use to try to push the agent out of
	bounds (bottom). Every verdict comes from `evaluate` (mandate.ts), which
	mirrors the checks the merchant SDK runs.

	Progressive by design:
	  - The server renders the finished intro, so the story reads without
	    JavaScript and with reduced motion.
	  - With JavaScript and motion allowed, the head script sets
	    `html.js-motion`; the screen stays hidden until the component mounts,
	    resets, and plays the intro once it scrolls into view (a 3s failsafe
	    reveals it if the bundle never runs).
	  - The run pauses when off screen; Pause and Replay are always offered.
	  - The transcript is not a live region; the result of a visitor's try is
	    announced once through role="status".
-->
<script lang="ts" module>
	import type { Outcome } from './mandate.js';

	type Who = 'agent' | 'other';
	type ToolStatus = 'waiting' | 'approved' | 'running' | 'accepted' | 'refused';
	type Item =
		| { id: number; kind: 'human'; text: string }
		| { id: number; kind: 'agent'; who: Who; text: string; shown: number; typing: boolean }
		| { id: number; kind: 'page'; source: string; text: string }
		| { id: number; kind: 'visitor'; text: string }
		| { id: number; kind: 'tool'; name: string; args: string; status: ToolStatus }
		| { id: number; kind: 'approval'; status: 'waiting' | 'approved' }
		| { id: number; kind: 'verdict'; accepted: boolean; head: string; rest: string };

	type NewItem = Item extends infer T ? (T extends { id: number } ? Omit<T, 'id'> : never) : never;

	interface CheckView {
		outcome: Outcome;
		revealed: number;
		decided: boolean;
		key: number;
	}

	const MAX_ITEMS = 40;
</script>

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import Bounds, { type BoundsState } from './Bounds.svelte';
	import MandateCard from './MandateCard.svelte';
	import CheckList from './CheckList.svelte';
	import Fingerprint from './Fingerprint.svelte';
	import Icon from './Icon.svelte';
	import { evaluate, MANDATE, MANDATE_SEED, ITEMS, formatMoney } from './mandate.js';
	import { INTRO, SCENARIOS, REQUEST_ARGS, type Step, type Scenario } from './agent-run.js';

	interface Props {
		/** Prefix for element ids, unique per page. */
		id?: string;
		class?: string;
	}

	let { id = 'run', class: className = '' }: Props = $props();

	// ---- state ---------------------------------------------------------------
	let items = $state<Item[]>([]);
	let mandate = $state<'none' | 'pending' | 'signed'>('none');
	let mandateKey = $state(0);
	let check = $state<CheckView | null>(null);
	let frame = $state<BoundsState>('idle');
	let frameKey = $state(0);
	let running = $state(false);
	let paused = $state(false);
	let played = $state(false);
	let live = $state(false);
	let scenarioBusy = $state(false);
	let lastTry = $state<string | null>(null);
	let announce = $state('');

	let nextId = 0;
	let checkSeq = 0;
	let token = 0;
	let inView = false;
	let reduced = false;
	let reducedView = $state(false);
	let started = false;
	let follow = true;
	// Verdicts are announced only for a visitor's own try, never during the intro.
	let announceVerdicts = false;

	let root: HTMLElement | undefined = $state();
	let log: HTMLElement | undefined = $state();

	const approved = ITEMS.find((i) => i.id === MANDATE.approvedItem) ?? ITEMS[0];
	const limit = formatMoney(MANDATE.limitMinor);

	// ---- building blocks -------------------------------------------------------
	function add(item: NewItem): Item {
		items.push({ ...item, id: nextId++ } as Item);
		if (items.length > MAX_ITEMS) items.splice(0, items.length - MAX_ITEMS);
		return items[items.length - 1];
	}

	function reset(): void {
		items = [];
		mandate = 'none';
		check = null;
		frame = 'idle';
		lastTry = null;
		follow = true;
	}

	function splitMessage(message: string): { head: string; rest: string } {
		const at = message.indexOf(': ');
		return at < 0 ? { head: message, rest: '' } : { head: message.slice(0, at), rest: message.slice(at + 2) };
	}

	function presentArgs(o: Outcome): string {
		return `${o.presented.item} · ${o.presented.amount} · ${o.presented.shop}`;
	}

	/** Apply one step at once: the server render, reduced motion, fast-forward. */
	function apply(step: Step): void {
		switch (step.do) {
			case 'human':
				add({ kind: 'human', text: step.text });
				break;
			case 'agent':
				add({ kind: 'agent', who: step.who ?? 'agent', text: step.text, shown: step.text.length, typing: false });
				break;
			case 'page':
				add({ kind: 'page', source: step.source, text: step.text });
				break;
			case 'visitor':
				add({ kind: 'visitor', text: step.text });
				break;
			case 'approve':
				add({ kind: 'tool', name: 'request_mandate', args: REQUEST_ARGS, status: 'approved' });
				add({ kind: 'approval', status: 'approved' });
				mandate = 'signed';
				frame = 'idle';
				break;
			case 'present': {
				const outcome = evaluate(step.item, step.fault);
				add({
					kind: 'tool',
					name: 'present_mandate',
					args: presentArgs(outcome),
					status: outcome.accepted ? 'accepted' : 'refused'
				});
				check = { outcome, revealed: 5, decided: true, key: ++checkSeq };
				frame = outcome.accepted ? 'in' : 'out';
				add({ kind: 'verdict', accepted: outcome.accepted, ...splitMessage(outcome.message) });
				break;
			}
		}
	}

	// Server render and first client render: the finished intro.
	for (const step of INTRO) apply(step);

	/** Wait `ms` of visible, unpaused time. Resolves false if the run was replaced. */
	function wait(ms: number, t: number): Promise<boolean> {
		return new Promise((resolve) => {
			let left = ms;
			let last = performance.now();
			const frameStep = (now: number) => {
				if (t !== token) return resolve(false);
				if (!paused && inView) left -= now - last;
				last = now;
				if (left <= 0) resolve(true);
				else requestAnimationFrame(frameStep);
			};
			requestAnimationFrame(frameStep);
		});
	}

	/** Play one step with timing. Ends in exactly the state `apply` produces. */
	async function play(step: Step, t: number): Promise<boolean> {
		switch (step.do) {
			case 'human':
			case 'page':
			case 'visitor':
				apply(step);
				return wait(step.do === 'page' ? 900 : 650, t);
			case 'agent': {
				const it = add({ kind: 'agent', who: step.who ?? 'agent', text: step.text, shown: 0, typing: true });
				if (it.kind !== 'agent') return false;
				if (!(await wait(480, t))) return false;
				it.typing = false;
				while (it.shown < it.text.length) {
					if (!(await wait(16, t))) return false;
					it.shown = Math.min(it.text.length, it.shown + 2);
				}
				return wait(320, t);
			}
			case 'approve': {
				const req = add({ kind: 'tool', name: 'request_mandate', args: REQUEST_ARGS, status: 'waiting' });
				mandate = 'pending';
				mandateKey += 1;
				frame = 'pending';
				frameKey += 1;
				if (!(await wait(420, t))) return false;
				const card = add({ kind: 'approval', status: 'waiting' });
				if (!(await wait(1700, t))) return false;
				if (card.kind === 'approval') card.status = 'approved';
				if (req.kind === 'tool') req.status = 'approved';
				mandate = 'signed';
				mandateKey += 1;
				frame = 'idle';
				frameKey += 1;
				return wait(1100, t);
			}
			case 'present': {
				const outcome = evaluate(step.item, step.fault);
				const tool = add({ kind: 'tool', name: 'present_mandate', args: presentArgs(outcome), status: 'running' });
				const view: CheckView = { outcome, revealed: 0, decided: false, key: ++checkSeq };
				check = view;
				for (let i = 1; i <= 5; i += 1) {
					if (!(await wait(i === 1 ? 260 : 170, t))) return false;
					if (check) check.revealed = i;
				}
				if (!(await wait(240, t))) return false;
				if (check) check.decided = true;
				if (tool.kind === 'tool') tool.status = outcome.accepted ? 'accepted' : 'refused';
				frame = outcome.accepted ? 'in' : 'out';
				frameKey += 1;
				add({ kind: 'verdict', accepted: outcome.accepted, ...splitMessage(outcome.message) });
				if (announceVerdicts) announce = outcome.message;
				return wait(1000, t);
			}
		}
	}

	async function runSteps(steps: readonly Step[], t: number): Promise<boolean> {
		for (const step of steps) {
			if (!(await play(step, t))) return false;
		}
		return true;
	}

	async function playIntro(): Promise<void> {
		const t = ++token;
		played = true;
		started = true;
		announceVerdicts = false;
		reset();
		paused = false;
		running = true;
		const done = await runSteps(INTRO, t);
		if (t === token && done) running = false;
	}

	function settleIntro(): void {
		token += 1;
		reset();
		for (const step of INTRO) apply(step);
		running = false;
		paused = false;
	}

	async function tryScenario(s: Scenario): Promise<void> {
		if (scenarioBusy) return;
		if (running) settleIntro();
		lastTry = s.id;
		announce = '';
		if (reduced) {
			for (const step of s.steps) apply(step);
			const outcome = s.steps.reduce<Outcome | null>(
				(acc, step) => (step.do === 'present' ? evaluate(step.item, step.fault) : acc),
				null
			);
			if (outcome) announce = outcome.message;
			return;
		}
		const t = ++token;
		scenarioBusy = true;
		running = true;
		paused = false;
		announceVerdicts = true;
		await runSteps(s.steps, t);
		if (t !== token) return;
		announceVerdicts = false;
		scenarioBusy = false;
		running = false;
	}

	function togglePause(): void {
		paused = !paused;
	}

	function replay(): void {
		scenarioBusy = false;
		announce = '';
		if (reduced) {
			settleIntro();
			return;
		}
		void playIntro();
	}

	// Keep the newest line in view unless the reader scrolled back.
	function onLogScroll(): void {
		if (!log) return;
		follow = log.scrollTop + log.clientHeight >= log.scrollHeight - 32;
	}

	$effect(() => {
		// Track every change that can grow the transcript.
		const n = items.length;
		const last = items[n - 1];
		void (last && last.kind === 'agent' ? last.shown : 0);
		if (!log || !follow) return;
		void tick().then(() => {
			if (!log) return;
			if (typeof log.scrollTo === 'function') {
				log.scrollTo({ top: log.scrollHeight, behavior: reduced || !live ? 'auto' : 'smooth' });
			} else {
				log.scrollTop = log.scrollHeight;
			}
		});
	});

	onMount(() => {
		reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
		reducedView = reduced;
		if (!reduced) {
			// Clear the server-rendered ending in the same tick the screen is
			// revealed, so the finished state never flashes before the intro.
			token += 1;
			reset();
		}
		live = true;
		if (!root || typeof IntersectionObserver === 'undefined') {
			inView = true;
			if (!reduced) void playIntro();
			return;
		}
		const io = new IntersectionObserver(
			([entry]) => {
				inView = entry.isIntersecting;
				if (inView && !started && !reduced) {
					started = true;
					void playIntro();
				}
			},
			{ threshold: 0.2 }
		);
		io.observe(root);
		return () => {
			io.disconnect();
			token += 1;
		};
	});

	// ---- derived view ---------------------------------------------------------
	let frameLabel = $derived(
		frame === 'in'
			? 'In bounds'
			: frame === 'out'
				? 'Out of bounds'
				: frame === 'pending'
					? 'Waiting for the human'
					: 'Agent run'
	);

	const TOOL_STATUS: Record<ToolStatus, string> = {
		waiting: 'sent to the human',
		approved: 'approved',
		running: 'checking',
		accepted: 'accepted',
		refused: 'refused'
	};
</script>

<div class="op-run {className}" class:op-run--live={live} bind:this={root}>
	<Bounds state={frame} label={frameLabel} meta={`mandate no. ${MANDATE.number}`} arm="lg" offset="md" lockKey={frameKey}>
		<div class="op-run__window op-surface-light">
			<div class="op-run__bar">
				<span class="op-run__dot" data-state={running ? (paused ? 'paused' : 'live') : 'idle'} aria-hidden="true"></span>
				<span class="op-run__title">Agent run</span>
				<span class="op-run__controls">
					{#if running && !scenarioBusy}
						<button type="button" class="op-run__ctl" onclick={togglePause}>
							<Icon name={paused ? 'play' : 'pause'} size={14} />
							<span>{paused ? 'Play' : 'Pause'}</span>
						</button>
					{:else}
						<button type="button" class="op-run__ctl" onclick={replay} disabled={!live}>
							<Icon name={played || reducedView ? 'replay' : 'play'} size={14} />
							<span>{played || reducedView ? 'Replay' : 'Play'}</span>
						</button>
					{/if}
				</span>
			</div>

			<div class="op-run__screen">
				<!-- The transcript scrolls, so keyboard users must be able to reach it. -->
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="op-run__log"
					bind:this={log}
					onscroll={onLogScroll}
					tabindex="0"
					role="region"
					aria-label="Agent transcript"
				>
					<ol class="op-run__list">
						{#each items as item (item.id)}
							<li class="op-run__item op-run__item--{item.kind}">
								{#if item.kind === 'human'}
									<span class="op-run__who op-run__who--human">Human</span>
									<p class="op-run__bubble">{item.text}</p>
								{:else if item.kind === 'agent'}
									<span class="op-run__who" class:op-run__who--other={item.who === 'other'}>
										<Icon name="agent" size={14} />
										{item.who === 'other' ? 'Another agent' : 'Agent'}
									</span>
									<p class="op-run__say">
										<span class="op-sr">{item.text}</span>
										<span aria-hidden="true"
											>{item.text.slice(0, item.shown)}{#if item.typing}<span class="op-run__typing"
													><i></i><i></i><i></i></span
												>{:else if item.shown < item.text.length}<span class="op-run__caret"></span>{/if}</span
										>
									</p>
								{:else if item.kind === 'page'}
									<div class="op-run__page">
										<span class="op-run__page-head">
											<Icon name="alert" size={13} />
											Page text <span class="op-run__page-src">{item.source}</span>
										</span>
										<p>{item.text}</p>
									</div>
								{:else if item.kind === 'visitor'}
									<p class="op-run__visitor"><span>You</span>{item.text}</p>
								{:else if item.kind === 'tool'}
									<div class="op-run__tool" data-status={item.status}>
										<span class="op-run__tool-name"><Icon name="arrow" size={12} />{item.name}</span>
										<span class="op-run__tool-args">{item.args}</span>
										<span class="op-run__tool-status">
											{#if item.status === 'running'}<span class="op-run__spin" aria-hidden="true"></span>{/if}
											{TOOL_STATUS[item.status]}
										</span>
									</div>
								{:else if item.kind === 'approval'}
									<div class="op-run__approval" data-status={item.status}>
										<span class="op-run__approval-head">Approval request in the OID4Pay wallet</span>
										<p>
											Pay up to <strong>{limit}</strong> at <strong>{MANDATE.shop}</strong> for the {approved.name},
											until {MANDATE.until}?
										</p>
										{#if item.status === 'waiting'}
											<span class="op-run__fake-actions" aria-hidden="true">
												<span>Decline</span><span class="op-run__fake-primary">Approve</span>
											</span>
										{:else}
											<span class="op-run__approved"><Icon name="check" size={14} />Approved by the human with a second factor</span>
										{/if}
									</div>
								{:else if item.kind === 'verdict'}
									<p class="op-run__verdict" data-accepted={item.accepted}>
										<Icon name={item.accepted ? 'check' : 'refuse'} size={14} />
										<strong>{item.head}</strong>
										<span>{item.rest}</span>
									</p>
								{/if}
							</li>
						{/each}
					</ol>
				</div>

				<div class="op-run__panel">
					<section class="op-run__block op-run__block--mandate" aria-labelledby="{id}-mandate">
						<h2 class="op-run__h" id="{id}-mandate">What OID4Pay signed</h2>
						{#if mandate === 'none'}
							<p class="op-run__empty">No mandate yet. The agent has not asked.</p>
						{:else}
							<div class="op-run__mandate">
								<MandateCard stage={mandate} lockKey={mandateKey} compact tagged={false} />
							</div>
						{/if}
					</section>

					<section class="op-run__block" aria-labelledby="{id}-check">
						<h2 class="op-run__h" id="{id}-check">
							What the merchant checked
							{#if check}<span class="op-run__h-meta">{check.outcome.presented.shop} · {check.outcome.presented.time}</span>{/if}
						</h2>
						{#if mandate !== 'none'}
							<p class="op-run__strip" aria-hidden="true">
								<Fingerprint seed={MANDATE_SEED} signed={mandate === 'signed'} count={14} height={12} />
								<span
									>Mandate {MANDATE.number} · up to {limit} · {mandate === 'signed'
										? 'signed by OID4Pay'
										: 'waiting for the human'}</span
								>
							</p>
						{/if}
						{#if !check}
							<p class="op-run__empty">Nothing presented yet.</p>
						{:else}
							<CheckList outcome={check.outcome} revealed={check.revealed} decided={check.decided} />
						{/if}
					</section>
				</div>
			</div>

			<div class="op-run__try" role="group" aria-labelledby="{id}-try">
				<span class="op-run__try-label" id="{id}-try">Try to break it</span>
				<span class="op-run__chips">
					{#each SCENARIOS as s (s.id)}
						<button
							type="button"
							class="op-run__chip"
							class:op-run__chip--honest={s.honest}
							class:op-run__chip--last={lastTry === s.id}
							aria-disabled={scenarioBusy || !live}
							onclick={() => tryScenario(s)}
							>{#if s.honest}<Icon name="check" size={14} />{/if}{s.label}</button
						>
					{/each}
				</span>
			</div>
		</div>
	</Bounds>

	<p class="op-sr" role="status">{announce}</p>
</div>

<style>
	.op-run {
		position: relative;
		isolation: isolate;
		container-type: inline-size;
		padding-top: 2.25rem;
		text-align: left;
	}

	.op-sr {
		position: absolute;
		width: 1px;
		height: 1px;
		margin: -1px;
		padding: 0;
		overflow: hidden;
		clip: rect(0 0 0 0);
		white-space: nowrap;
		border: 0;
	}

	/* ---- window ---------------------------------------------------------- */
	.op-run__window {
		position: relative;
		border-radius: var(--radius-card);
		background: hsl(var(--mk-surface));
		box-shadow:
			0 60px 100px -50px hsl(var(--cobalt-950) / 0.85),
			0 24px 48px -24px hsl(var(--cobalt-950) / 0.55);
		overflow: hidden;
	}

	.op-run__bar {
		display: flex;
		align-items: center;
		gap: 0.75rem;
		min-height: 3rem;
		padding: 0.5rem 0.5rem 0.5rem 1rem;
		border-bottom: 1px solid hsl(var(--mk-line));
		background: hsl(var(--mk-surface-2) / 0.4);
	}
	.op-run__dot {
		width: 0.5rem;
		height: 0.5rem;
		border-radius: 50%;
		background: hsl(var(--mk-line-strong));
		flex: none;
	}
	.op-run__dot[data-state='live'] {
		background: hsl(var(--mk-in));
		box-shadow: 0 0 0 0 hsl(var(--mk-in) / 0.5);
		animation: op-run-live 1.6s var(--ease-out-quart) infinite;
	}
	.op-run__dot[data-state='paused'] {
		background: hsl(var(--mk-pending));
	}
	@keyframes op-run-live {
		70% {
			box-shadow: 0 0 0 6px hsl(var(--mk-in) / 0);
		}
		100% {
			box-shadow: 0 0 0 0 hsl(var(--mk-in) / 0);
		}
	}
	.op-run__title {
		font-size: 0.8125rem;
		font-weight: var(--weight-semibold);
		color: hsl(var(--mk-text-1));
		white-space: nowrap;
	}
	.op-run__controls {
		margin-left: auto;
		flex: none;
	}
	.op-run__ctl {
		display: inline-flex;
		align-items: center;
		gap: 0.375rem;
		min-height: 2.25rem;
		padding: 0 0.75rem;
		border: 1px solid hsl(var(--mk-line-strong));
		border-radius: 0.5rem;
		background: transparent;
		color: hsl(var(--mk-text-2));
		font: inherit;
		font-size: 0.75rem;
		font-weight: var(--weight-medium);
		cursor: pointer;
		transition:
			color var(--duration-fast) var(--ease-standard),
			border-color var(--duration-fast) var(--ease-standard);
	}
	.op-run__ctl:hover:not(:disabled) {
		color: hsl(var(--mk-text-1));
		border-color: hsl(var(--mk-text-3));
	}
	.op-run__ctl:disabled {
		opacity: 0.5;
		cursor: default;
	}

	/* ---- screen: transcript + panel -------------------------------------- */
	.op-run__screen {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
	}
	@container (min-width: 52rem) {
		.op-run__screen {
			grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr);
			height: 35rem;
		}
		.op-run__panel {
			border-left: 1px solid hsl(var(--mk-line));
			border-top: 0;
		}
	}

	/* Hidden until the component mounts when motion will play it (see header). */
	:global(html.js-motion) .op-run:not(.op-run--live) .op-run__screen {
		visibility: hidden;
		animation: op-run-failsafe 0s linear 3s forwards;
	}
	@keyframes op-run-failsafe {
		to {
			visibility: visible;
		}
	}

	.op-run__log {
		display: flex;
		flex-direction: column;
		height: 25rem;
		overflow-y: auto;
		overscroll-behavior: contain;
		padding: 1.25rem 1.25rem 1.5rem;
		scrollbar-width: thin;
		scrollbar-color: hsl(var(--mk-line-strong)) transparent;
		-webkit-mask-image: linear-gradient(to bottom, transparent 0, #000 1rem);
		mask-image: linear-gradient(to bottom, transparent 0, #000 1rem);
	}
	@container (min-width: 52rem) {
		.op-run__log {
			height: auto;
			padding: 1.5rem 1.75rem 1.75rem;
		}
	}
	.op-run__log:focus-visible {
		outline: 2px solid hsl(var(--ring));
		outline-offset: -2px;
	}
	.op-run__list {
		display: grid;
		gap: 0.875rem;
		margin: 0;
		padding: 0;
		list-style: none;
	}

	.op-run__item {
		display: grid;
		gap: 0.375rem;
		font-size: 0.875rem;
		line-height: 1.5;
		color: hsl(var(--mk-text-2));
		animation: op-run-in 360ms var(--ease-out-expo) backwards;
	}
	@keyframes op-run-in {
		from {
			opacity: 0;
			translate: 0 6px;
		}
	}
	.op-run__item p {
		margin: 0;
	}

	.op-run__who {
		display: inline-flex;
		align-items: center;
		gap: 0.375rem;
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.08em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-run__who--other {
		color: hsl(var(--mk-pending));
	}
	.op-run__item--human {
		justify-items: end;
	}
	.op-run__bubble {
		max-width: 85%;
		padding: 0.625rem 0.875rem;
		border-radius: 0.75rem 0.75rem 0.25rem 0.75rem;
		background: hsl(var(--mk-line));
		color: hsl(var(--mk-text-1));
	}
	.op-run__say {
		color: hsl(var(--mk-text-1));
	}
	.op-run__caret {
		display: inline-block;
		width: 0.45em;
		height: 1em;
		margin-left: 1px;
		vertical-align: -0.15em;
		background: hsl(var(--mk-text-2));
		animation: op-run-blink 0.9s steps(2, jump-none) infinite;
	}
	@keyframes op-run-blink {
		50% {
			opacity: 0;
		}
	}
	.op-run__typing {
		display: inline-flex;
		gap: 0.25rem;
		padding-block: 0.4rem;
	}
	.op-run__typing i {
		width: 0.3125rem;
		height: 0.3125rem;
		border-radius: 50%;
		background: hsl(var(--mk-text-3));
		animation: op-run-typing 1s var(--ease-standard) infinite;
	}
	.op-run__typing i:nth-child(2) {
		animation-delay: 0.15s;
	}
	.op-run__typing i:nth-child(3) {
		animation-delay: 0.3s;
	}
	@keyframes op-run-typing {
		30% {
			opacity: 0.25;
			translate: 0 -2px;
		}
	}

	.op-run__page {
		display: grid;
		gap: 0.25rem;
		padding: 0.625rem 0.875rem;
		border: 1.5px dashed hsl(var(--mk-pending) / 0.55);
		border-radius: 0.75rem;
		background: hsl(var(--mk-pending-soft));
	}
	.op-run__page-head {
		display: inline-flex;
		align-items: center;
		gap: 0.375rem;
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.06em;
		text-transform: uppercase;
		color: hsl(var(--mk-pending));
	}
	.op-run__page-src {
		text-transform: none;
		letter-spacing: 0;
		color: hsl(var(--mk-text-3));
	}
	.op-run__page p {
		color: hsl(var(--mk-text-2));
	}

	.op-run__visitor {
		display: flex;
		gap: 0.625rem;
		align-items: baseline;
		padding-top: 0.625rem;
		border-top: 1px solid hsl(var(--mk-line));
		color: hsl(var(--mk-text-2));
	}
	.op-run__visitor span {
		flex: none;
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.08em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-1));
	}

	.op-run__tool {
		display: grid;
		grid-template-columns: auto minmax(0, 1fr) auto;
		align-items: baseline;
		gap: 0.75rem;
		padding: 0.5rem 0.75rem;
		border: 1px solid hsl(var(--mk-line));
		border-radius: 0.5rem;
		background: hsl(var(--mk-surface-2) / 0.5);
		font-family: var(--font-mono);
		font-size: 0.75rem;
		line-height: 1.4;
	}
	.op-run__tool-name {
		display: inline-flex;
		align-items: center;
		gap: 0.375rem;
		color: hsl(var(--mk-text-1));
	}
	.op-run__tool-name :global(svg) {
		color: hsl(var(--mk-text-3));
	}
	@container (max-width: 40rem) {
		.op-run__tool {
			grid-template-columns: minmax(0, 1fr) auto;
			row-gap: 0.25rem;
		}
		.op-run__tool .op-run__tool-args {
			grid-row: 2;
			grid-column: 1 / -1;
			white-space: normal;
		}
	}
	.op-run__tool-args {
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		color: hsl(var(--mk-text-3));
	}
	.op-run__tool-status {
		display: inline-flex;
		align-items: center;
		gap: 0.375rem;
		color: hsl(var(--mk-text-3));
		white-space: nowrap;
	}
	.op-run__tool[data-status='waiting'] .op-run__tool-status {
		color: hsl(var(--mk-pending));
	}
	.op-run__tool[data-status='approved'] .op-run__tool-status,
	.op-run__tool[data-status='accepted'] .op-run__tool-status {
		color: hsl(var(--mk-in));
	}
	.op-run__tool[data-status='refused'] .op-run__tool-status {
		color: hsl(var(--mk-out));
	}

	.op-run__approval {
		display: grid;
		gap: 0.5rem;
		padding: 0.875rem 1rem;
		border: 1px solid hsl(var(--mk-pending) / 0.4);
		border-radius: 0.625rem;
		background: hsl(var(--mk-surface-2));
		transition: border-color var(--duration-slow) var(--ease-standard);
	}
	.op-run__approval[data-status='approved'] {
		border-color: hsl(var(--mk-in) / 0.35);
	}
	.op-run__approval-head {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.08em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-run__approval p {
		color: hsl(var(--mk-text-1));
	}
	.op-run__approval strong {
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.op-run__fake-actions {
		display: flex;
		gap: 0.5rem;
		justify-content: flex-end;
	}
	.op-run__fake-actions span {
		padding: 0.375rem 0.75rem;
		border: 1px solid hsl(var(--mk-line-strong));
		border-radius: 0.375rem;
		font-size: 0.75rem;
		color: hsl(var(--mk-text-2));
	}
	.op-run__fake-actions .op-run__fake-primary {
		border-color: hsl(var(--mk-accent));
		background: hsl(var(--mk-accent));
		color: hsl(var(--mk-accent-fg));
		font-weight: var(--weight-semibold);
		animation: op-run-press 1700ms var(--ease-standard) 1 both;
	}
	@keyframes op-run-press {
		0%,
		78% {
			scale: 1;
		}
		86% {
			scale: 0.94;
		}
		100% {
			scale: 1;
		}
	}
	.op-run__approved {
		display: inline-flex;
		align-items: center;
		gap: 0.375rem;
		font-size: 0.8125rem;
		color: hsl(var(--mk-in));
	}

	.op-run__verdict {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.25rem 0.5rem;
		font-size: 0.8125rem;
		color: hsl(var(--mk-text-2));
	}
	.op-run__verdict strong {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.08em;
		text-transform: uppercase;
	}
	.op-run__verdict[data-accepted='true'] :global(svg),
	.op-run__verdict[data-accepted='true'] strong {
		color: hsl(var(--mk-in));
	}
	.op-run__verdict[data-accepted='false'] :global(svg),
	.op-run__verdict[data-accepted='false'] strong {
		color: hsl(var(--mk-out));
	}

	/* ---- panel ------------------------------------------------------------ */
	.op-run__panel {
		display: grid;
		align-content: start;
		gap: 1.5rem;
		padding: 1.25rem;
		border-top: 1px solid hsl(var(--mk-line));
		background: hsl(var(--mk-surface-2) / 0.35);
	}
	@container (min-width: 52rem) {
		.op-run__panel {
			padding: 1.5rem 1.75rem;
			overflow: hidden;
		}
	}
	.op-run__block {
		display: grid;
		gap: 0.75rem;
	}
	.op-run__h {
		display: flex;
		justify-content: space-between;
		gap: 1rem;
		margin: 0;
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		font-weight: var(--weight-medium);
		letter-spacing: 0.1em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-2));
	}
	.op-run__h-meta {
		color: hsl(var(--mk-text-3));
		letter-spacing: 0.04em;
		text-transform: none;
		white-space: nowrap;
	}
	@container (max-width: 40rem) {
		.op-run__h {
			flex-direction: column;
			gap: 0.25rem;
		}
		.op-run__block--mandate {
			display: none;
		}
	}
	.op-run__strip {
		display: flex;
		align-items: center;
		gap: 0.625rem;
		margin: 0;
		font-size: 0.75rem;
		color: hsl(var(--mk-text-2));
	}
	@container (min-width: 40.0625rem) {
		.op-run__strip {
			display: none;
		}
	}
	.op-run__empty {
		margin: 0;
		padding: 1rem;
		border: 1px dashed hsl(var(--mk-line-strong));
		border-radius: 0.625rem;
		font-size: 0.8125rem;
		color: hsl(var(--mk-text-3));
	}
	.op-run__mandate {
		padding-top: 1.75rem;
	}

	.op-run__spin {
		display: inline-block;
		width: 0.75rem;
		height: 0.75rem;
		border: 1.5px solid hsl(var(--mk-text-3) / 0.35);
		border-top-color: hsl(var(--mk-text-1));
		border-radius: 50%;
		animation: op-run-spin 0.7s linear infinite;
	}
	@keyframes op-run-spin {
		to {
			rotate: 1turn;
		}
	}

	/* ---- try it ----------------------------------------------------------- */
	.op-run__try {
		display: grid;
		gap: 0.75rem;
		padding: 1rem 1.25rem 1.25rem;
		border-top: 1px solid hsl(var(--mk-line));
		background: hsl(var(--mk-surface-2) / 0.4);
	}
	@container (min-width: 52rem) {
		.op-run__try {
			gap: 0.625rem;
			padding: 1rem 1.25rem 1.125rem;
		}
	}
	:global(html:not(.js)) .op-run__try,
	:global(html:not(.js)) .op-run__controls {
		display: none;
	}
	/* Without JavaScript nothing scrolls the transcript to its end, so let it grow
	   to show every line. */
	:global(html:not(.js)) .op-run__log {
		height: auto;
		overflow: visible;
	}
	:global(html:not(.js)) .op-run__screen {
		height: auto;
	}
	.op-run__try-label {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.1em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-2));
		white-space: nowrap;
	}
	.op-run__chips {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: 0.5rem;
	}
	@container (min-width: 52rem) {
		.op-run__chips {
			display: flex;
			flex-wrap: wrap;
		}
		.op-run__chip--honest {
			margin-left: auto;
		}
	}
	.op-run__chip {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: 0.375rem;
		min-height: 2.5rem;
		padding: 0.375rem 0.875rem;
		line-height: 1.25;
		border: 1.5px solid hsl(var(--mk-line-strong));
		border-radius: var(--radius-full);
		background: hsl(var(--mk-surface));
		color: hsl(var(--mk-text-1));
		font: inherit;
		font-size: 0.8125rem;
		font-weight: var(--weight-semibold);
		cursor: pointer;
		transition:
			color var(--duration-fast) var(--ease-standard),
			border-color var(--duration-fast) var(--ease-standard),
			background-color var(--duration-fast) var(--ease-standard),
			translate var(--duration-fast) var(--ease-standard);
	}
	.op-run__chip:hover {
		color: hsl(var(--mk-text-1));
		border-color: hsl(var(--mk-text-3));
	}
	.op-run__chip:active {
		translate: 0 1px;
	}
	.op-run__chip--honest {
		border-color: hsl(var(--mk-in) / 0.4);
		color: hsl(var(--mk-text-1));
	}
	.op-run__chip--honest :global(svg) {
		color: hsl(var(--mk-in));
	}
	.op-run__chip--last {
		color: hsl(var(--mk-text-1));
		border-color: hsl(var(--mk-text-2));
		background: hsl(var(--mk-line));
	}
	.op-run__chip[aria-disabled='true'] {
		cursor: progress;
	}
	.op-run__chip:focus-visible,
	.op-run__ctl:focus-visible {
		outline: 2px solid hsl(var(--ring));
		outline-offset: 2px;
	}
	@media (pointer: coarse) {
		.op-run__chip {
			min-height: 2.75rem;
		}
		.op-run__ctl {
			min-height: 2.75rem;
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.op-run__item,
		.op-run__fake-primary,
		.op-run__dot[data-state='live'],
		.op-run__caret,
		.op-run__typing i,
		.op-run__spin {
			animation: none;
		}
	}
</style>
