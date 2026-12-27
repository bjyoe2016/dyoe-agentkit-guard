#!/usr/bin/env node
// preflight-demo.mjs — see the DYOE pre-payment guard decide, with no wallet and no money.
//
//   node examples/preflight-demo.mjs          # offline: canned DYOE answers, nothing leaves this machine
//   node examples/preflight-demo.mjs --live   # also shows the REAL unpaid 402 quote for /verify (still $0)
//   npx dyoe-guard-demo [--live]              # same, after installing the package
//
// What it shows: an agent is about to pay two x402 sellers. Before anything is signed, the guard asks
// DYOE /verify about each seller's host. A normal site is allowed; a phishing lookalike on a free host
// is refused, and the wallet never signs. In production you pass a real x402 fetch (capped at $0.10)
// as dyoeFetch; here it is a stand-in that returns the shape the live /verify returns.
import { createGuard } from "../index.js";

const LIVE = process.argv.includes("--live");
const in10min = () => new Date(Date.now() + 10 * 60_000).toISOString();

// Stand-in for a paying fetch to DYOE. Real verdicts come from https://agents.dyoeway.org/verify.
const CANNED = {
  "api.example-weather.com": { verdict: "safe", trust_score: 82, red_flags: [] },
  "trezor-login-start.pages.dev": { verdict: "avoid", trust_score: 20, red_flags: ["shared_host_subdomain", "brand_impersonation"], impersonates: "trezor" },
};
async function mockDyoeFetch(url) {
  const u = new URL(url);
  const target = u.searchParams.get("target");
  const v = CANNED[target];
  if (!v) return new Response("{}", { status: 404 });
  const body = { target: `https://${target}/`, ...v, attestation: { expires_at: in10min(), signature: "0xdemo" } };
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

// Two x402 quotes an agent might receive (USDC on Base, 0.05 USDC each).
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const quote = (host) => ({
  scheme: "exact", network: "base", maxAmountRequired: "50000", asset: USDC_BASE,
  payTo: "0x1111111111111111111111111111111111111111", resource: `https://${host}/v1/data`,
});

const guard = createGuard({ dyoeFetch: mockDyoeFetch });
for (const host of Object.keys(CANNED)) {
  const r = await guard(quote(host), { resourceUrl: `https://${host}/v1/data` });
  console.log(`${r.decision === "allow" ? "ALLOW " : "REFUSE"}  pay ${host}  ->  ${r.reason || "DYOE says safe; wallet may sign"}`);
}

if (LIVE) {
  // Unpaid request: DYOE answers 402 with its price. No X-PAYMENT header is sent, so nothing is charged.
  const res = await fetch("https://agents.dyoeway.org/verify?target=example.com");
  const q = await res.json();
  const a = q.accepts && q.accepts[0];
  console.log(`\nLive /verify quote: HTTP ${res.status}, x402Version ${q.x402Version}, ${Number(a.maxAmountRequired) / 1e6} USDC on ${a.network} to ${a.payTo}`);
  console.log("To get real verdicts, pass an x402 paying fetch (e.g. wrapFetchWithPayment capped at $0.10) as dyoeFetch.");
}
