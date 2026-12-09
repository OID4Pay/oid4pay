/**
 * Singleton cart store for the demo. In a multi-tenant production
 * storefront this lives per-page, but the single-tenant demo keeps
 * one shared cart for simplicity.
 */

import { createCart } from './cart.svelte.js';

export const cart = createCart();
