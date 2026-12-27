// Acceptance tests for dyoe-agentkit-guard. MOCKS ONLY: no network, no wallet, no payment.
// DYOE is a fake dyoeFetch; sellers are fake probe/paying fetches; the clock is injected.
// Run: node test.js

import {
  createGuard, withGuardedFetch, beforePaymentCreationHook, attachToX402Client, outcomeHooks,
  guardAgentKitX402Provider, quoteHash, GuardRefusedError, checkToken,
} from "./index.js";

let failures = 0, passes = 0;
const ok = (cond, msg) => { if (cond) { passes++; console.log("  ✓ " + msg); } else { failures++; console.error("  ✗ " + msg); } };

const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SELLER = "0x2222222222222222222222222222222222222222";
const OTHER = "0x3333333333333333333333333333333333333333";
const RESOURCE = "https://api.seller.example/data?q=1";

// v2-shaped requirements ($2.50 USDC on Base) and a cheap one ($0.05).
const req = (over = {}) => ({ scheme: "exact", network: "eip155:8453", amount: "2500000", asset: USDC, payTo: SELLER, maxTimeoutSeconds: 60, extra: { name: "USD Coin", version: "2" }, ...over });
const cheap = (over = {}) => req({ amount: "50000", ...over });

// Fake DYOE. Each knob changes one thing about what it answers.
function fakeDyoe(k = {}) {
  const calls = [];
  const clock = k.clock || (() => Date.now());
  const att = (evidence, ttl = 3600_000) => ({ protocol: "dyoe-attestation-v1", evidence, expires_at: new Date(clock() + ttl).toISOString(), signature: "0xfake" });
  const fetch = async (url, init) => {
    const u = new URL(url);
    calls.push(u.pathname + u.search);
    if (k.delayMs) await new Promise((r, rej) => { const t = setTimeout(r, k.delayMs); init && init.signal && init.signal.addEventListener("abort", () => { clearTimeout(t); rej(new Error("aborted")); }); });
    if (k.throws) throw new Error("network down");
    if (k.status) return new Response("oops", { status: k.status });
    if (u.pathname === "/verify") {
      const target = u.searchParams.get("target");
      return Response.json({ target, verdict: k.verify || "safe", trust_score: 80, red_flags: k.verify === "avoid" ? ["new_domain"] : [], attestation: k.noAttestation ? undefined : att([], k.verifyTtl) });
    }
    if (u.pathname === "/transaction") {
      const wallet = k.echoWallet || u.searchParams.get("wallet");
      const amount = k.echoAmount != null ? k.echoAmount : parseFloat(u.searchParams.get("amount"));
      const decision = k.tx || "proceed";
      return Response.json({ decision, amount, wallet: { target: wallet, verdict: "safe" }, reasons: decision === "stop" ? ["payee wallet is OFAC-sanctioned"] : [], attestation: att([`decision=${decision}`, `wallet=${wallet}:safe`, `amount=${amount}`], k.txTtl) });
    }
    return new Response("not found", { status: 404 });
  };
  return { fetch, calls };
}

console.log("dyoe-agentkit-guard acceptance (mocks only):");

// 1. allow path — below threshold: /verify only; at/above: /verify + /transaction.
{
  const d = fakeDyoe();
  const g = createGuard({ dyoeFetch: d.fetch });
  const r1 = await g(cheap(), { resourceUrl: RESOURCE });
  ok(r1.decision === "allow" && d.calls.length === 1 && d.calls[0].startsWith("/verify?target=api.seller.example"), "allow: $0.05 calls /verify only and allows");
  const r2 = await g(req(), { resourceUrl: RESOURCE });
  ok(r2.decision === "allow" && d.calls.some((c) => c.startsWith("/transaction?") && c.includes(`wallet=${SELLER.toLowerCase()}`) && c.includes("amount=2.5")), "allow: $2.50 adds /transaction with payee + amount and allows");
}

// 2. deny path.
{
  const g1 = createGuard({ dyoeFetch: fakeDyoe({ tx: "stop" }).fetch });
  const r1 = await g1(req(), { resourceUrl: RESOURCE });
  ok(r1.decision === "refuse" && /stop/.test(r1.reason), "deny: /transaction stop refuses");
  const g2 = createGuard({ dyoeFetch: fakeDyoe({ verify: "avoid" }).fetch });
  const r2 = await g2(cheap(), { resourceUrl: RESOURCE });
  ok(r2.decision === "refuse" && /avoid/.test(r2.reason), "deny: /verify avoid refuses");
}

// 3. review path: caution refuses unless allowReview is set.
{
  const r1 = await createGuard({ dyoeFetch: fakeDyoe({ tx: "caution" }).fetch })(req(), { resourceUrl: RESOURCE });
  ok(r1.decision === "refuse" && /review/.test(r1.reason), "review: /transaction caution refuses by default");
  const r2 = await createGuard({ dyoeFetch: fakeDyoe({ verify: "caution" }).fetch })(cheap(), { resourceUrl: RESOURCE });
  ok(r2.decision === "refuse", "review: /verify caution refuses by default");
  const r3 = await createGuard({ dyoeFetch: fakeDyoe({ tx: "caution" }).fetch, allowReview: true })(req(), { resourceUrl: RESOURCE });
  ok(r3.decision === "allow" && r3.verdict.review === true, "review: allowed only when allowReview: true");
}

// 4. timeout / error / missing verdict = refuse.
{
  const t0 = Date.now();
  const r1 = await createGuard({ dyoeFetch: fakeDyoe({ delayMs: 5000 }).fetch, timeoutMs: 50 })(cheap(), { resourceUrl: RESOURCE });
  ok(r1.decision === "refuse" && /timed out/.test(r1.reason) && Date.now() - t0 < 2000, "timeout: a slow DYOE refuses (no wait for the late answer)");
  const r2 = await createGuard({ dyoeFetch: fakeDyoe({ throws: true }).fetch })(cheap(), { resourceUrl: RESOURCE });
  ok(r2.decision === "refuse" && /network down/.test(r2.reason), "error: DYOE unreachable refuses");
  const r3 = await createGuard({ dyoeFetch: fakeDyoe({ status: 500 }).fetch })(cheap(), { resourceUrl: RESOURCE });
  ok(r3.decision === "refuse" && /HTTP 500/.test(r3.reason), "error: DYOE HTTP 500 refuses");
  const r4 = await createGuard({ dyoeFetch: fakeDyoe({ noAttestation: true }).fetch })(cheap(), { resourceUrl: RESOURCE });
  ok(r4.decision === "refuse" && /attestation/.test(r4.reason), "missing: no signed attestation refuses");
  const r5 = await createGuard({ dyoeFetch: fakeDyoe().fetch })(req({ asset: "0x4444444444444444444444444444444444444444" }), { resourceUrl: RESOURCE });
  ok(r5.decision === "refuse" && /allowed list/.test(r5.reason), "unknown asset refuses before any DYOE call");
  const r6 = await createGuard({ dyoeFetch: fakeDyoe().fetch })(cheap(), {});
  ok(r6.decision === "refuse" && /resource URL/.test(r6.reason), "no resource URL refuses");
}

// 5. payee mismatch = refuse (DYOE judged a different wallet, or the terms changed after the check).
{
  const r1 = await createGuard({ dyoeFetch: fakeDyoe({ echoWallet: OTHER }).fetch })(req(), { resourceUrl: RESOURCE });
  ok(r1.decision === "refuse" && /payee mismatch/.test(r1.reason), "payee mismatch: DYOE answer for another wallet refuses");
  const g = createGuard({ dyoeFetch: fakeDyoe().fetch });
  const v = await g.check(req(), { resourceUrl: RESOURCE });
  const e = g.enforce(v, req({ payTo: OTHER }), { resourceUrl: RESOURCE });
  ok(v.decision === "allow" && e.decision === "refuse" && /payee mismatch/.test(e.reason), "payee mismatch: terms swapped after the check refuse at signing");
}

// 6. amount mismatch = refuse.
{
  const r1 = await createGuard({ dyoeFetch: fakeDyoe({ echoAmount: 0.5 }).fetch })(req(), { resourceUrl: RESOURCE });
  ok(r1.decision === "refuse" && /amount mismatch/.test(r1.reason), "amount mismatch: DYOE judged a different amount refuses");
  const g = createGuard({ dyoeFetch: fakeDyoe().fetch });
  const v = await g.check(req(), { resourceUrl: RESOURCE });
  const e = g.enforce(v, req({ amount: "25000000" }), { resourceUrl: RESOURCE });
  ok(e.decision === "refuse" && /amount mismatch/.test(e.reason), "amount mismatch: re-quoted higher after the check refuses");
  const v2 = await createGuard({ dyoeFetch: fakeDyoe().fetch }).check(req(), { resourceUrl: RESOURCE });
  const g2 = createGuard({ dyoeFetch: fakeDyoe().fetch });
  ok(g2.enforce(v2, req(), { resourceUrl: RESOURCE }).decision === "refuse", "a verdict from another guard instance (unknown nonce) refuses");
  const g3 = createGuard({ dyoeFetch: fakeDyoe().fetch });
  const v3 = await g3.check(req(), { resourceUrl: RESOURCE });
  const e3 = g3.enforce(v3, req({ extra: { name: "USD Coin", version: "3" } }), { resourceUrl: RESOURCE });
  ok(e3.decision === "refuse" && /quote hash/.test(e3.reason), "quote hash: any other term changed after the check refuses");
}

// 7. expired verdict = refuse.
{
  const r1 = await createGuard({ dyoeFetch: fakeDyoe({ txTtl: -1000 }).fetch })(req(), { resourceUrl: RESOURCE });
  ok(r1.decision === "refuse" && /expired/.test(r1.reason), "expired: DYOE attestation already expired refuses");
  let t = 1_000_000_000_000;
  const clock = () => t;
  const g = createGuard({ dyoeFetch: fakeDyoe({ clock }).fetch, now: clock, maxVerdictAgeMs: 60_000 });
  const v = await g.check(req(), { resourceUrl: RESOURCE });
  t += 61_000;
  const e = g.enforce(v, req(), { resourceUrl: RESOURCE });
  ok(v.decision === "allow" && e.decision === "refuse" && /expired/.test(e.reason), "expired: a verdict older than maxVerdictAgeMs refuses at signing");
}

// 8. duplicate-payment protection.
{
  let t = 1_000_000_000_000;
  const clock = () => t;
  const d = fakeDyoe({ clock });
  const g = createGuard({ dyoeFetch: d.fetch, now: clock, dedupeWindowMs: 60_000 });
  const a = await g(req(), { resourceUrl: RESOURCE });
  const callsAfterFirst = d.calls.length;
  const b = await g(req(), { resourceUrl: RESOURCE });
  ok(a.decision === "allow" && b.decision === "refuse" && /duplicate/.test(b.reason), "duplicate: same quote hash refused inside the window");
  ok(d.calls.length === callsAfterFirst, "duplicate: refused before paying DYOE again");
  const v1 = await g.check(cheap(), { resourceUrl: RESOURCE });
  const e1 = g.enforce(v1, cheap(), { resourceUrl: RESOURCE });
  const e2 = g.enforce(v1, cheap(), { resourceUrl: RESOURCE });
  ok(e1.decision === "allow" && e2.decision === "refuse", "duplicate: a verdict's nonce authorizes one payment only");
  t += 61_000;
  const c = await g(req(), { resourceUrl: RESOURCE });
  ok(c.decision === "allow", "duplicate: same quote allowed again after the window");
  const other = await g(req(), { resourceUrl: "https://api.seller.example/data?q=2" });
  ok(other.decision === "allow", "duplicate: a different resource is a different quote");
}

// 9. x402-fetch v1 wrapper: result delivered on allow; seller never paid on refuse.
{
  const v1Body = { x402Version: 1, accepts: [{ scheme: "exact", network: "base", maxAmountRequired: "2500000", asset: USDC, payTo: SELLER, resource: RESOURCE, maxTimeoutSeconds: 60, extra: { name: "USD Coin", version: "2" } }] };
  const probeFetch = async () => Response.json(v1Body, { status: 402 });
  let signed = 0;
  // Stands in for x402-fetch v1's wrapFetchWithPayment: calls the selector, then "signs" and fetches.
  const createPayingFetch = (selector) => async () => {
    const chosen = selector(JSON.parse(JSON.stringify(v1Body.accepts)), "base", "exact");
    signed++;
    return Response.json({ data: "the paid result", paidTo: chosen.payTo });
  };
  const g = createGuard({ dyoeFetch: fakeDyoe().fetch, assets: { [`base|${USDC.toLowerCase()}`]: 6 } });
  const res = await withGuardedFetch({ guard: g, probeFetch, createPayingFetch })(RESOURCE);
  const body = await res.json();
  ok(res.status === 200 && body.data === "the paid result" && signed === 1, "allow: the paid result is delivered to the caller");

  const gStop = createGuard({ dyoeFetch: fakeDyoe({ tx: "stop" }).fetch, assets: { [`base|${USDC.toLowerCase()}`]: 6 } });
  let err = null;
  try { await withGuardedFetch({ guard: gStop, probeFetch, createPayingFetch })(RESOURCE); } catch (e) { err = e; }
  ok(err instanceof GuardRefusedError && signed === 1, "deny: GuardRefusedError thrown and the seller is not paid");

  // Seller re-quotes between the probe and the paid retry: selector refuses before signing.
  const gSwap = createGuard({ dyoeFetch: fakeDyoe().fetch, assets: { [`base|${USDC.toLowerCase()}`]: 6 } });
  const swapping = (selector) => async () => { selector([{ ...v1Body.accepts[0], payTo: OTHER }], "base", "exact"); signed++; return Response.json({}); };
  err = null;
  try { await withGuardedFetch({ guard: gSwap, probeFetch, createPayingFetch: swapping })(RESOURCE); } catch (e) { err = e; }
  ok(err instanceof GuardRefusedError && /payee mismatch/.test(err.message) && signed === 1, "re-quote: payee swapped on the paid retry is refused before signing");

  const free = await withGuardedFetch({ guard: g, probeFetch: async () => Response.json({ free: true }), createPayingFetch })(RESOURCE);
  ok((await free.json()).free === true, "non-402 responses pass straight through, nothing checked");
}

// 10. x402Client hook (shape confirmed in @x402/core 2.28.0) and the AgentKit binding.
{
  const g = createGuard({ dyoeFetch: fakeDyoe().fetch });
  const hook = beforePaymentCreationHook(g);
  const allowed = await hook({ paymentRequired: { x402Version: 2, resource: { url: RESOURCE }, accepts: [req()] }, selectedRequirements: req() });
  ok(allowed === undefined, "hook: allow returns undefined (payment proceeds)");
  const gStop = createGuard({ dyoeFetch: fakeDyoe({ tx: "stop" }).fetch });
  const aborted = await beforePaymentCreationHook(gStop)({ paymentRequired: { x402Version: 2, resource: { url: RESOURCE }, accepts: [req()] }, selectedRequirements: req() });
  ok(aborted && aborted.abort === true && /stop/.test(aborted.reason), "hook: refuse returns { abort: true, reason }");
  const crashed = await beforePaymentCreationHook(() => { throw new Error("boom"); })({});
  ok(crashed && crashed.abort === true, "hook: a throwing guard aborts (fail closed)");

  let threw = false;
  try { attachToX402Client({}, g); } catch { threw = true; }
  ok(threw, "attachToX402Client: a client without onBeforePaymentCreation throws instead of running unguarded");

  // AgentKit 0.10.4 shape: a provider whose (private) createX402Client builds the client.
  const hooks = [];
  const fakeProvider = { async createX402Client() { return { onBeforePaymentCreation(h) { hooks.push(h); return this; } }; } };
  guardAgentKitX402Provider(fakeProvider, g);
  await fakeProvider.createX402Client({});
  ok(hooks.length === 1, "AgentKit binding: every client the provider builds gets the hook");
  threw = false;
  try { guardAgentKitX402Provider({}, g); } catch { threw = true; }
  ok(threw, "AgentKit binding: a provider without createX402Client throws at bind time");
}

// 11. Real @x402/core x402Client (root devDependency): abort happens before the scheme signs.
{
  let core = null;
  try { core = await import("@x402/core/client"); } catch {}
  if (!core || !core.x402Client) {
    console.log("  - @x402/core not installed here; real-client check skipped");
  } else {
    const mk = (dyoe) => {
      let signs = 0;
      const client = new core.x402Client();
      client.setSpendControls(false); // fake scheme has no default-asset table; spend caps are not under test
      client.register("eip155:8453", { scheme: "exact", async createPaymentPayload() { signs++; return { x402Version: 2, payload: { fake: true } }; } });
      attachToX402Client(client, createGuard({ dyoeFetch: dyoe.fetch }));
      return { client, signs: () => signs };
    };
    const pr = { x402Version: 2, resource: { url: RESOURCE }, accepts: [req()] };
    const a = mk(fakeDyoe());
    let payload = null;
    try { payload = await a.client.createPaymentPayload(pr); } catch (e) { console.error("    ", e.message); }
    ok(payload && a.signs() === 1, "real x402Client: allowed payment reaches the scheme once");
    const b = mk(fakeDyoe({ tx: "stop" }));
    let err = null;
    try { await b.client.createPaymentPayload(pr); } catch (e) { err = e; }
    ok(err && /aborted/.test(err.message) && b.signs() === 0, "real x402Client: refused payment never reaches the scheme (nothing signed)");
  }
}

// 12. Outcome audit (0.1.1): after/failure/response hooks record what happened and refund the budget
//     only when the money provably did not move.
{
  let core = null;
  try { core = await import("@x402/core/client"); } catch {}
  if (!core || !core.x402Client) {
    console.log("  - @x402/core not installed here; outcome-hook check skipped");
  } else {
    const mk = (dyoe, { failSign = false } = {}) => {
      const events = [];
      const client = new core.x402Client();
      client.setSpendControls(false);
      client.register("eip155:8453", { scheme: "exact", async createPaymentPayload() { if (failSign) throw new Error("wallet locked"); return { x402Version: 2, payload: { fake: true } }; } });
      const guard = createGuard({ dyoeFetch: dyoe.fetch, budgetUsd: 100, onOutcome: (e) => events.push(e) });
      attachToX402Client(client, guard);
      return { client, guard, events };
    };
    const pr = () => ({ x402Version: 2, resource: { url: RESOURCE }, accepts: [req()] });

    const a = mk(fakeDyoe());
    const payload = await a.client.createPaymentPayload(pr());
    ok(a.events.length === 1 && a.events[0].phase === "signed" && a.events[0].quoteHash && a.guard.spentUsd() === "2.5", "outcome: allowed payment records 'signed' with its quote hash");
    const hookRet = await a.client.handlePaymentResponse({ paymentPayload: payload, requirements: payload.accepted, settleResponse: { success: true, transaction: "0xabc", network: "eip155:8453", payer: "0xme" } });
    const st = a.events[1];
    ok(hookRet === undefined && st && st.phase === "settled" && st.txHash === "0xabc" && st.quoteHash === a.events[0].quoteHash && a.guard.spentUsd() === "2.5", "outcome: settle success records 'settled' + txHash, same quote hash, stays charged, no recovery signal");

    const b = mk(fakeDyoe());
    const pb = await b.client.createPaymentPayload(pr());
    await b.client.handlePaymentResponse({ paymentPayload: pb, requirements: pb.accepted, settleResponse: { success: false, errorReason: "insufficient_funds" } });
    ok(b.events[1].phase === "settle_failed" && b.events[1].released === true && b.guard.spentUsd() === "0", "outcome: settle failure releases the quote and refunds the budget");
    let again = null;
    try { again = await b.client.createPaymentPayload(pr()); } catch {}
    ok(again, "outcome: a released quote can be paid again (not blocked as a duplicate)");

    const c = mk(fakeDyoe());
    const pc = await c.client.createPaymentPayload(pr());
    await c.client.handlePaymentResponse({ paymentPayload: pc, requirements: pc.accepted, paymentRequired: { x402Version: 2, error: "invalid_signature", accepts: [] } });
    ok(c.events[1].phase === "verify_failed" && c.events[1].released === true, "outcome: a 402 after paying (verify failed) releases the quote");

    const d = mk(fakeDyoe());
    const pd = await d.client.createPaymentPayload(pr());
    await d.client.handlePaymentResponse({ paymentPayload: pd, requirements: pd.accepted, error: new Error("socket hang up") });
    ok(d.events[1].phase === "transport_error" && !d.events[1].released && d.guard.spentUsd() === "2.5", "outcome: transport error is uncertain, so the quote stays charged");
    const d2 = mk(fakeDyoe());
    const pd2 = await d2.client.createPaymentPayload(pr());
    await d2.client.handlePaymentResponse({ paymentPayload: pd2, requirements: pd2.accepted });
    ok(d2.events[1].phase === "unconfirmed" && !d2.events[1].released, "outcome: no settlement header is 'unconfirmed' and stays charged");

    const e = mk(fakeDyoe(), { failSign: true });
    let err = null;
    try { await e.client.createPaymentPayload(pr()); } catch (x) { err = x; }
    ok(err && /wallet locked/.test(err.message) && e.events.some((x) => x.phase === "creation_failed" && x.released) && e.guard.spentUsd() === "0", "outcome: signing failure records 'creation_failed' and refunds the budget");

    const f = mk(fakeDyoe({ tx: "stop" }));
    try { await f.client.createPaymentPayload(pr()); } catch {}
    ok(f.events.length === 0, "outcome: a guard refusal adds no outcome event (onDecision already has it)");

    const boom = outcomeHooks({ recordOutcome() { throw new Error("x"); } });
    let r1 = "unset";
    try { r1 = await boom.onPaymentResponse({ paymentPayload: {}, settleResponse: { success: true } }); } catch { r1 = "threw"; }
    ok(r1 === undefined, "outcome: a crashing logger never throws into the payment flow");

    const legacy = { onBeforePaymentCreation() { return this; } };
    let threw2 = false;
    try { attachToX402Client(legacy, a.guard); } catch { threw2 = true; }
    ok(!threw2, "outcome: a client without outcome hooks still attaches (guarded, no audit events)");
  }
}

// spending limits (opt-in): per-payment max and a running budget. Over-limit refuses BEFORE any DYOE call.
{
  const d = fakeDyoe();
  const g = createGuard({ dyoeFetch: d.fetch, maxPaymentUsd: 1 });
  const r1 = await g(req(), { resourceUrl: RESOURCE });
  ok(r1.decision === "refuse" && /per-payment limit/.test(r1.reason) && d.calls.length === 0, "limit: $2.50 over maxPaymentUsd $1 refuses with no DYOE call (no fee spent)");
  const r2 = await g(cheap(), { resourceUrl: RESOURCE });
  ok(r2.decision === "allow", "limit: $0.05 under maxPaymentUsd $1 allows");

  const b = createGuard({ dyoeFetch: fakeDyoe().fetch, budgetUsd: "0.12" });
  const a1 = await b(cheap(), { resourceUrl: RESOURCE });
  const a2 = await b(cheap({ payTo: OTHER }), { resourceUrl: RESOURCE });
  const a3 = await b(cheap({ amount: "50001" }), { resourceUrl: RESOURCE });
  ok(a1.decision === "allow" && a2.decision === "allow" && b.spentUsd() === "0.1", "budget: two $0.05 payments fit a $0.12 budget and are counted");
  ok(a3.decision === "refuse" && /over the budget/.test(a3.reason), "budget: a third payment that would exceed $0.12 refuses");
  b.release(a1.verdict.bound.quoteHash);
  ok(b.spentUsd() === "0.05", "budget: release() refunds a payment that never left");

  // budget re-checked at signing: two checks pass, only the first one to enforce gets the money.
  const c = createGuard({ dyoeFetch: fakeDyoe().fetch, budgetUsd: 0.05 });
  const v1 = await c.check(cheap(), { resourceUrl: RESOURCE });
  const v2 = await c.check(cheap({ payTo: OTHER }), { resourceUrl: RESOURCE });
  const e1 = c.enforce(v1, cheap(), { resourceUrl: RESOURCE });
  const e2 = c.enforce(v2, cheap({ payTo: OTHER }), { resourceUrl: RESOURCE });
  ok(v1.decision === "allow" && v2.decision === "allow" && e1.decision === "allow" && e2.decision === "refuse" && /budget/.test(e2.reason), "budget: re-checked at signing, so concurrent checks cannot overspend");

  let threw = false;
  try { createGuard({ dyoeFetch: fakeDyoe().fetch, maxPaymentUsd: "-1" }); } catch { threw = true; }
  ok(threw, "limit: a malformed limit throws at construction, not at payment time");
}

// token check before buying (0.1.3): free /token/check by default, fail closed on anything else.
{
  const TOKEN = "0x4444444444444444444444444444444444444444";
  const tokenDyoe = (k = {}) => {
    const calls = [];
    const fetch = async (url) => {
      const u = new URL(url);
      calls.push(u.pathname + u.search);
      if (k.throws) throw new Error("network down");
      if (k.status) return new Response("oops", { status: k.status });
      return Response.json({ ok: true, token: (k.answerFor || u.searchParams.get("address")).toLowerCase(), chain: "base", verdict: k.verdict || "safe", confidence: "high", flags: k.flags || [], observed_at: "2026-12-01T00:00:00Z" });
    };
    return { fetch, calls };
  };

  const d1 = tokenDyoe();
  const r1 = await checkToken(TOKEN, { fetch: d1.fetch });
  ok(r1.decision === "allow" && r1.verdict === "safe" && d1.calls[0] === `/token/check?address=${TOKEN}`, "token: safe allows, via the free /token/check");

  const r2 = await checkToken(TOKEN, { fetch: tokenDyoe({ verdict: "avoid", flags: ["honeypot"] }).fetch });
  ok(r2.decision === "refuse" && /avoid/.test(r2.reason) && /honeypot/.test(r2.reason), "token: avoid refuses and names the flag");

  const r3 = await checkToken(TOKEN, { fetch: tokenDyoe({ verdict: "unknown" }).fetch });
  const r3b = await checkToken(TOKEN, { fetch: tokenDyoe({ verdict: "unknown" }).fetch, allowUnknown: true });
  ok(r3.decision === "refuse" && r3b.decision === "allow", "token: unknown refuses by default, allowed only with allowUnknown");

  const r4 = await checkToken(TOKEN, { fetch: tokenDyoe({ verdict: "caution", flags: ["thin_liquidity"] }).fetch });
  const r4b = await checkToken(TOKEN, { fetch: tokenDyoe({ verdict: "caution" }).fetch, allowCaution: true });
  ok(r4.decision === "refuse" && r4.review === true && r4b.decision === "allow", "token: caution refuses by default, allowed only with allowCaution");

  const r5 = await checkToken(TOKEN, { fetch: tokenDyoe({ throws: true }).fetch });
  const r5b = await checkToken(TOKEN, { fetch: tokenDyoe({ status: 503 }).fetch });
  ok(r5.decision === "refuse" && r5.verdict === undefined && r5b.decision === "refuse", "token: network error / HTTP 503 refuse, never safe");

  const r6 = await checkToken(TOKEN, { fetch: tokenDyoe({ answerFor: "0x5555555555555555555555555555555555555555" }).fetch });
  ok(r6.decision === "refuse" && /not/.test(r6.reason), "token: an answer about a different token refuses");

  const d7 = tokenDyoe();
  const r7 = await checkToken("0x123", { fetch: d7.fetch });
  ok(r7.decision === "refuse" && d7.calls.length === 0, "token: invalid address refuses without calling DYOE");

  const slow = async (url, init) => new Promise((_, rej) => init.signal.addEventListener("abort", () => rej(new Error("aborted"))));
  const r8 = await checkToken(TOKEN, { fetch: slow, timeoutMs: 20 });
  ok(r8.decision === "refuse" && /timed out/.test(r8.reason), "token: timeout refuses");

  const r9 = await checkToken(TOKEN, { fetch: tokenDyoe({ status: 402 }).fetch, full: true });
  ok(r9.decision === "refuse" && /paying fetch/.test(r9.reason), "token: full verdict without a paying fetch refuses with a clear reason");

  const pd = tokenDyoe();
  const decisions = [];
  const g = createGuard({ dyoeFetch: pd.fetch, allowReview: true, onDecision: (r) => decisions.push(r) });
  const r10 = await g.checkToken(TOKEN, { full: true });
  const r11 = await g.checkToken(TOKEN, { fetch: tokenDyoe({ verdict: "caution" }).fetch });
  ok(r10.decision === "allow" && pd.calls[0].startsWith("/token/verdict?") && r11.decision === "allow" && decisions.length === 2 && decisions[0].kind === "token",
    "token: guard.checkToken pays through dyoeFetch for full, follows allowReview for caution, and logs via onDecision");
}

// quote hash is stable across key order and payTo case.
ok(quoteHash(req(), RESOURCE) === quoteHash({ ...req(), payTo: SELLER.toUpperCase().replace("0X", "0x") }, RESOURCE), "quote hash ignores key order and address case");

console.log(failures ? `\n❌ ${failures} failed, ${passes} passed` : `\n✅ dyoe-agentkit-guard: ${passes} checks passed (mocks only, nothing paid).`);
process.exit(failures ? 1 : 0);
