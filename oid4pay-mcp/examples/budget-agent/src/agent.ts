// The agent side of OID4Pay Approvals, acting for ONE end user.
//
//   1. Register this agent for the user, from the setup token the user made.
//   2. Ask the user once for a budget: EUR 50 for 7 days, at most EUR 20 per payment.
//   3. Print the approve link and resume until the user decides.
//   4. Pay inside the budget (no human step), then outside it (approval_pending).
//
// Start the backend first (src/backend.ts): it is the payee of these payments.

import { setTimeout as sleep } from "node:timers/promises";

import {
  AgentNotRegisteredError,
  AgentPaymentsClient,
  registerAgentForUser,
} from "@oid4pay/oid4pay-mcp/agent-sdk";

// Every answer of requestBudget(), pay() and resume() is one of these.
type Outcome = Awaited<ReturnType<AgentPaymentsClient["resume"]>>;

const AS_URL = process.env.OID4PAY_AS_URL ?? "https://as.oid4pay.com";
// One store directory per end user: it holds that user's agent keys.
const STORE_DIR = process.env.AGENT_STORE_DIR ?? ".data/agent/user-1";
const BACKEND_URL = process.env.BACKEND_URL ?? "";
const POLL_SECONDS = 5;

async function main(): Promise<void> {
  if (BACKEND_URL.length === 0) {
    throw new Error("Set BACKEND_URL to the public https URL of src/backend.ts. See README.md.");
  }

  // 1. Once per end user, with the one-shot setup token the user made in the wallet.
  const setupToken = process.env.SETUP_TOKEN;
  if (setupToken !== undefined && setupToken.length > 0) {
    const { clientId } = await registerAgentForUser({
      setupToken,
      asUrl: AS_URL,
      storeDir: STORE_DIR,
      clientName: "Budget agent example",
    });
    console.log(`Registered agent client ${clientId} for this user.`);
  }
  const agent = await AgentPaymentsClient.fromAgentState({ storeDir: STORE_DIR });

  // 2. Ask once for a budget. Only the backend's origin may be paid from it.
  console.log("Asking for a budget: EUR 50.00 for 7 days, at most EUR 20.00 per payment.");
  const asked = await agent.requestBudget({
    currency: "EUR",
    maxTotalMinor: 5000,
    maxPerPaymentMinor: 2000,
    validDays: 7,
    payees: [new URL(BACKEND_URL).origin],
    label: "Budget agent example",
  });

  // 3. A budget always needs the human: print the link, then resume until decided.
  const budget = await untilDecided(agent, asked);
  if (budget.status !== "granted") {
    console.log(`No budget: ${describe(budget)}`);
    process.exitCode = 1;
    return;
  }
  console.log(
    `Budget granted: ${budget.grant_id}, ${money(budget.max_total_minor)} in total, ` +
      `${money(budget.max_per_payment_minor)} per payment, ` +
      `until ${new Date(budget.valid_until * 1000).toISOString()}.`,
  );

  // 4a. Inside the budget: OID4Pay approves the mandate without a human step.
  //     The "scan" hint only matters when a payment falls outside the budget.
  const beans = await createOrder("coffee-beans");
  console.log(`Paying ${money(beans.total_minor)} for coffee beans (inside the budget).`);
  console.log(`  ${describe(await agent.pay({ offerUrl: beans.offer_url, consentModeHint: "scan" }))}`);

  // 4b. Outside the budget: EUR 35.00 is over the EUR 20.00 cap per payment,
  //     so the human must approve this payment on its own.
  const headphones = await createOrder("headphones");
  console.log(`Paying ${money(headphones.total_minor)} for headphones (over the cap per payment).`);
  const stepUp = await agent.pay({ offerUrl: headphones.offer_url, consentModeHint: "scan" });
  console.log(`  ${describe(stepUp)}`);
  if (stepUp.status === "approval_pending") {
    console.log(`  ${describe(await untilDecided(agent, stepUp))}`);
  }
}

// Resume a pending approval until the human decides (or it expires). A
// resume token lives in this process only, so the same process resumes.
async function untilDecided(agent: AgentPaymentsClient, first: Outcome): Promise<Outcome> {
  let current = first;
  if (current.status !== "approval_pending") return current;
  console.log(`  Ask the user to approve: ${current.approve_url}`);
  if (current.approval_code !== undefined) {
    console.log(`  (or to enter the code ${current.approval_code} in the wallet)`);
  }
  console.log(`  Waiting up to ${current.expires_in} seconds for the decision.`);
  while (current.status === "approval_pending") {
    await sleep(POLL_SECONDS * 1000);
    current = await agent.resume(current.resume_token);
  }
  return current;
}

function describe(outcome: Outcome): string {
  switch (outcome.status) {
    case "approval_pending":
      return "approval_pending: the human must approve this request";
    case "granted":
      return `granted: budget ${outcome.grant_id}`;
    case "paid":
      return `paid: order ${outcome.order_id}, receipt ${outcome.receipt === null ? "none" : "signed"}`;
    case "processing":
      return `processing: order ${outcome.order_id} is not final yet`;
    case "action_required":
      return `action_required: the card holder must act on order ${outcome.order_id}`;
    case "failed":
      return `failed: ${outcome.error.code}${outcome.failure_code !== undefined ? ` (${outcome.failure_code})` : ""}`;
    case "verified":
      return `verified: mandate ${outcome.mandate_id}, nothing was charged`;
  }
}

// Your agent asks your backend for an order; the backend sets the price.
async function createOrder(sku: string): Promise<{ offer_url: string; total_minor: number }> {
  const res = await fetch(new URL("/orders", BACKEND_URL), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ sku }),
  });
  if (!res.ok) throw new Error(`the backend refused the order: ${res.status}`);
  return (await res.json()) as { offer_url: string; total_minor: number };
}

function money(minor: number): string {
  return `EUR ${(minor / 100).toFixed(2)}`;
}

main().catch((err: unknown) => {
  if (err instanceof AgentNotRegisteredError) {
    console.error("This user has no agent yet: run once with SETUP_TOKEN set. See README.md.");
  } else {
    console.error(err instanceof Error ? err.message : err);
  }
  process.exitCode = 1;
});
