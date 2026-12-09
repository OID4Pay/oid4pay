// Tests never reach the network, but the network guard resolves host names
// for URLs it is asked to fetch with the runtime fetch (which some tests
// replace on globalThis). Resolve every name to a public address so the
// guard passes without a DNS server. Tests of the guard itself set their
// own resolver.

import { beforeEach } from "vitest";

import { __setResolverForTest } from "../src/lib/netGuard.js";

beforeEach(() => {
  __setResolverForTest(async () => ["93.184.216.34"]);
});
