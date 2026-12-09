<!--
	Table: an accessible, token-styled data table. Correct semantics by default:

	  - Always renders a <caption>. It is visually hidden by default (still read
	    by assistive tech); pass `captionVisible` to show it.
	  - Every column header is a <th scope="col">.
	  - Designate one column as the per-row header via `rowHeaderKey`; that cell
	    renders as <th scope="row"> so each data row has an accessible name.

	Data-driven API: pass `columns` (key + label + optional align) and `rows`
	(array of records). Override any cell's rendering with the `cell` snippet,
	which receives { row, column, value }. A `caption` is required so the table
	is never unlabelled.
-->
<script lang="ts" module>
	export interface TableColumn {
		/** Property key read from each row. */
		key: string;
		/** Visible column-header text. */
		label: string;
		/** Cell text alignment. */
		align?: 'start' | 'center' | 'end';
	}
</script>

<script lang="ts" generics="Row extends Record<string, unknown>">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		columns: TableColumn[];
		rows: Row[];
		/** Accessible table name. Rendered as <caption>. */
		caption: string;
		/** Show the caption visually (default: visually hidden but announced). */
		captionVisible?: boolean;
		/** Column key whose cell becomes the row header (<th scope="row">). */
		rowHeaderKey?: string;
		/** Stable key for each row; defaults to the row index. */
		rowKey?: (row: Row, index: number) => string | number;
		/** Per-cell render override. */
		cell?: Snippet<[{ row: Row; column: TableColumn; value: unknown }]>;
		class?: string;
		[key: string]: unknown;
	}

	let {
		columns,
		rows,
		caption,
		captionVisible = false,
		rowHeaderKey = undefined,
		rowKey = undefined,
		cell,
		class: className = '',
		...rest
	}: Props = $props();

	function keyOf(row: Row, index: number): string | number {
		return rowKey ? rowKey(row, index) : index;
	}
</script>

<div class="op-table__scroll">
	<table {...rest} class={cn('op-table', className)}>
		<caption class={captionVisible ? 'op-table__caption' : 'op-table__caption--hidden'}>
			{caption}
		</caption>
		<thead>
			<tr>
				{#each columns as column (column.key)}
					<th scope="col" class={`op-table__th op-table__cell--${column.align ?? 'start'}`}>
						{column.label}
					</th>
				{/each}
			</tr>
		</thead>
		<tbody>
			{#each rows as row, i (keyOf(row, i))}
				<tr class="op-table__row">
					{#each columns as column (column.key)}
						{@const value = row[column.key]}
						{#if column.key === rowHeaderKey}
							<th
								scope="row"
								class={`op-table__rowhead op-table__cell--${column.align ?? 'start'}`}
							>
								{#if cell}{@render cell({ row, column, value })}{:else}{value}{/if}
							</th>
						{:else}
							<td class={`op-table__td op-table__cell--${column.align ?? 'start'}`}>
								{#if cell}{@render cell({ row, column, value })}{:else}{value}{/if}
							</td>
						{/if}
					{/each}
				</tr>
			{/each}
		</tbody>
	</table>
</div>

<style>
	/* Horizontal scroll container so wide tables stay usable on narrow screens
	   without breaking the page layout. */
	.op-table__scroll {
		width: 100%;
		overflow-x: auto;
	}

	.op-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
		/* base.css also sets this on <table>; restated so columns of numbers,
		   dates and IDs align even without that layer. */
		font-variant-numeric: tabular-nums;
		color: hsl(var(--foreground));
	}

	.op-table__caption {
		caption-side: top;
		padding-bottom: var(--space-3);
		text-align: start;
		font-size: var(--text-sm);
		color: hsl(var(--muted-foreground));
	}

	/* Visually hidden but kept in the accessibility tree (sr-only pattern). */
	.op-table__caption--hidden {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip: rect(0, 0, 0, 0);
		white-space: nowrap;
		border: 0;
	}

	.op-table__th {
		padding: var(--space-2) var(--space-3);
		font-weight: var(--weight-semibold);
		color: hsl(var(--muted-foreground));
		border-bottom: 1px solid hsl(var(--border));
		white-space: nowrap;
	}

	.op-table__td,
	.op-table__rowhead {
		padding: var(--space-3);
		border-bottom: 1px solid hsl(var(--border));
		vertical-align: top;
	}

	.op-table__rowhead {
		font-weight: var(--weight-medium);
		color: hsl(var(--foreground));
	}

	.op-table__row:hover {
		background-color: hsl(var(--muted) / 0.4);
	}

	.op-table__cell--start {
		text-align: start;
	}
	.op-table__cell--center {
		text-align: center;
	}
	.op-table__cell--end {
		text-align: end;
	}
</style>
