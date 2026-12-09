import { describe, it, expect } from 'vitest';
import {
	evaluate,
	formatMoney,
	ITEMS,
	FAULTS,
	MANDATE
} from '../src/lib/components/marketing/mandate.js';

describe('formatMoney', () => {
	it('formats minor units with two decimals', () => {
		expect(formatMoney(4500)).toBe('EUR 45.00');
		expect(formatMoney(14900)).toBe('EUR 149.00');
		expect(formatMoney(5)).toBe('EUR 0.05');
	});
});

describe('evaluate', () => {
	it('accepts the order the human approved', () => {
		const o = evaluate('starter', 'none');
		expect(o.accepted).toBe(true);
		expect(o.reasons).toEqual([]);
		expect(o.message).toBe('Accepted: the order the human approved');
		expect(o.checks.every((c) => c.ok)).toBe(true);
		expect(o.amount.text).toBe('EUR 45.00 within the EUR 50.00 limit');
	});

	it('refuses an order within the limit that the human did not approve', () => {
		const o = evaluate('refill', 'none');
		expect(o.accepted).toBe(false);
		expect(o.message).toBe('Refused: not the order the human approved');
		expect(o.amount.ok).toBe(true);
		expect(o.checks.find((c) => c.id === 'order')?.ok).toBe(false);
	});

	it('refuses an order over the limit and names the limit first', () => {
		const o = evaluate('deluxe', 'none');
		expect(o.accepted).toBe(false);
		expect(o.message).toBe('Refused: over the EUR 50.00 limit');
		expect(o.amount.ok).toBe(false);
		expect(o.amount.text).toBe('EUR 149.00 is over the EUR 50.00 limit');
	});

	it('refuses a wrong shop, an expired mandate and a wrong agent', () => {
		expect(evaluate('starter', 'shop').message).toBe('Refused: issued for a different shop');
		expect(evaluate('starter', 'time').message).toBe('Refused: expired at 18:00');
		expect(evaluate('starter', 'agent').message).toBe('Refused: presented by a different agent');
	});

	it('fails exactly the check that matches the fault', () => {
		const failed = (fault: 'shop' | 'time' | 'agent') =>
			evaluate('starter', fault)
				.checks.filter((c) => !c.ok)
				.map((c) => c.id);
		expect(failed('shop')).toEqual(['order']);
		expect(failed('time')).toEqual(['valid']);
		expect(failed('agent')).toEqual(['agent']);
	});

	it('never fails the issuer check: the mandate itself is genuine', () => {
		for (const item of ITEMS) {
			for (const fault of FAULTS) {
				expect(evaluate(item.id, fault.id).checks[0].ok).toBe(true);
			}
		}
	});

	it('every refusal has a reason and a refused message', () => {
		for (const item of ITEMS) {
			for (const fault of FAULTS) {
				const o = evaluate(item.id, fault.id);
				if (!o.accepted) {
					expect(o.reasons.length).toBeGreaterThan(0);
					expect(o.message.startsWith('Refused: ')).toBe(true);
				}
			}
		}
	});

	it('shows what the agent presents', () => {
		expect(evaluate('starter', 'shop').presented.shop).toBe('other-shop.example');
		expect(evaluate('starter', 'agent').presented.key).toBe('..c81d');
		expect(evaluate('starter', 'none').presented.key).toBe(`..${MANDATE.agentKey}`);
	});
});
