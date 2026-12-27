# dyoe-agentkit-guard

A pre-payment check for AI agents that pay x402 endpoints. Before the wallet signs, it asks DYOE about the payee and refuses the payment unless every check passes. If DYOE's answer is missing, slow, expired, malformed, or doesn't match the exact payment, the payment does not happen.

```js
import { createGuard, attachToX402Client } from "dyoe-agentkit-guard";
const guard = createGuard({ dyoeFetch: feeFetch });   // feeFetch: a separate, unguarded x402 fetch that pays DYOE's fee
attachToX402Client(client, guard);                     // client: your @x402/core x402Client
```

Install: `npm install dyoe-agentkit-guard`. It has no dependencies (Node 18+). The guard is code that runs between "pay" and "sign". It is not a prompt, and it never holds or sees a signing key.

## Quickstart: see ALLOW and REFUSE ($0, no wallet, no account)

Needs Node 18 or newer. No dependencies to install.

From a copy of this package folder:

```bash
node examples/preflight-demo.mjs
```

Or from the packed tarball (`npm pack` makes `dyoe-agentkit-guard-0.1.2.tgz`), in an empty folder:

```bash
npm init -y
npm install ./dyoe-agentkit-guard-0.1.2.tgz
npx dyoe-guard-demo
```

You should see:

```
ALLOW   pay api.example-weather.com  ->  DYOE checks passed for api.example-weather.com
REFUSE  pay trezor-login-start.pages.dev  ->  DYOE /verify: trezor-login-start.pages.dev is avoid (shared_host_subdomain, brand_impersonation)
```

What happened: an agent was about to pay two x402 sellers 0.05 USDC each. Before signing, the guard
asked DYOE `/verify` about each seller's host. The normal site was allowed. The phishing lookalike was
refused, so a wallet would never have been asked to sign. The DYOE answers in this demo are canned, in
the same shape the live `/verify` returns. Nothing leaves your machine.

Add `--live` (`npx dyoe-guard-demo --live`) to also fetch DYOE's real price quote for `/verify`. That
request sends no payment header, so it costs nothing; DYOE answers HTTP 402 with its price.

### Use real DYOE verdicts (paid, capped at $0.10 per call)

Swap the demo's `mockDyoeFetch` for an x402 paying fetch. This needs a funded USDC wallet on Base and
costs $0.01 per `/verify` call ($0.10 for `/transaction`, which only runs at or above `approveAtUsd`).
With x402-fetch v1 (`npm install x402-fetch`):

```js
import { wrapFetchWithPayment, createSigner } from "x402-fetch";
import { createGuard } from "dyoe-agentkit-guard";

const signer = await createSigner("base", process.env.PRIVATE_KEY);   // keep the key in your env, never in code
const feeFetch = wrapFetchWithPayment(fetch, signer, 100_000n);        // 100000 = $0.10 in USDC atomic units
const guard = createGuard({ dyoeFetch: feeFetch });
```

`wrapFetchWithPayment` throws `Payment amount exceeds maximum allowed` on any quote above the cap you
pass (its default is also $0.10). `feeFetch` pays DYOE's fee only; do not guard it, and do not use it
for the agent's own purchases.

The guard can also cap what the agent pays sellers. Both caps are off by default:

- `maxPaymentUsd`: refuses any single payment above this amount.
- `budgetUsd`: refuses once the payments it has allowed would total more than this, for the life of
  that guard. `guard.spentUsd()` reads the running total. `guard.release(quoteHash)` refunds a
  payment that never left.

A payment over a cap is refused before DYOE is asked, so it costs no fee. The budget is checked again
right before signing, so two payments checked at the same moment can't overspend it. Your payment
client's own cap still applies on top (see "Good to know").

## What it checks

For every x402 payment, before anything is signed:

1. **/verify** ($0.01), `?target=<host asking to be paid>`: domain age, HTTPS, reachability and scam signals. `avoid` refuses.
2. At or above `approveAtUsd` (default $1): **/transaction** ($0.10), `?domain=<host>&wallet=<payTo>&amount=<usd>`: the site check, plus an OFAC sanctions screen and on-chain footprint check of the payee wallet, plus DYOE's policy line. `stop` refuses.
3. `caution` from either endpoint means a human should look. The guard refuses it unless you set `allowReview: true`.

Then it binds the verdict to the payment and refuses on any mismatch:

| Bound field | How |
|---|---|
| payee (`payTo`) | DYOE's `/transaction` answer and its signed attestation must name the quoted wallet. At signing time the terms must still pay that wallet. |
| amount | DYOE must have judged the quoted amount. At signing time the atomic amount must be unchanged. |
| asset + network | Must be on the allow list (default: USDC on Base, `base` / `eip155:8453`), and unchanged at signing. |
| quote hash | sha256 of the normalized payment requirements plus the resource URL. Any change to the terms after the check refuses. |
| nonce | Each verdict gets a random nonce and authorizes exactly one payment. |
| expiry | The earliest of DYOE's attestation `expires_at` and `maxVerdictAgeMs` (default 60 s). |

Duplicate protection: if the same quote hash was authorized within `dedupeWindowMs` (default 10 min), it is refused before DYOE is called again. If you know a payment never left, `guard.release(quoteHash)` clears it.

What this is not: DYOE's answers are risk signals. They catch sanctioned wallets, brand-new or unreachable sites, and known scam patterns. They are not a guarantee that a payee is honest, and they can't see everything. The guard limits what an agent can pay. It does not promise the payment is safe.

## Wiring it in

**Generic.** Use this with any framework:

```js
const { decision, reason } = await guard(paymentRequirements, { resourceUrl });
// decision: "allow" | "refuse". guard() never throws. Any error comes back as "refuse".
```

**@x402/core x402Client** (this is what `@x402/fetch` v2 and AgentKit use):

```js
attachToX402Client(client, guard); // registers client.onBeforePaymentCreation(...)
```

A refusal returns `{ abort: true, reason }` from the hook. x402Client then throws `Payment creation aborted: …` before the scheme signs anything.

**x402-fetch v1** (`wrapFetchWithPayment(fetch, wallet, maxValue, selector)`):

```js
const guardedFetch = withGuardedFetch({
  guard,
  createPayingFetch: (selector) => wrapFetchWithPayment(fetch, wallet, undefined, selector),
});
const res = await guardedFetch(url); // throws GuardRefusedError on refuse; the seller is not paid
```

The guard checks the 402 terms, then enforces the verdict inside x402-fetch's requirements selector, which runs right before signing. If the seller re-quotes between the first 402 and the paid retry, the selector refuses.

## AgentKit

**Confirmed from source** (`@coinbase/agentkit` 0.10.4, `dist/action-providers/x402/x402ActionProvider.js`):
- `X402ActionProvider`'s constructor takes no options. There is no `beforePayment` or payment-policy option.
- It builds its client in a **private** method, `createX402Client(walletProvider)`: `new x402Client()` plus `registerExactEvmScheme` / `registerExactSvmScheme`. Then it pays through `@x402/fetch`'s `wrapFetchWithPayment(fetch, client)` in `makeHttpRequestWithX402` and `retryWithX402`.
- `x402Client.onBeforePaymentCreation(hook)` exists in `@x402/core` 2.28.0. It receives `{ paymentRequired, selectedRequirements }` before signing, and `{ abort: true, reason }` stops the payment. The tests run against the real `x402Client` class.

So the AgentKit binding is thin:

```js
import { x402ActionProvider } from "@coinbase/agentkit";
const x402 = guardAgentKitX402Provider(x402ActionProvider(), guard);
// pass `x402` in actionProviders as usual
```

**Verified end-to-end (2026-11-26)** with `examples/agentkit-e2e.mjs`. It runs the real `@coinbase/agentkit` 0.10.4 `X402ActionProvider` and `ViemWalletProvider` against a local test seller. The key is random and unfunded, the seller never settles, and DYOE's answers are canned, so nothing is paid. Results:

| Case | Wallet signed? |
|---|---|
| safe seller, $0.05 | yes |
| phishing seller (`/verify` avoid) | no |
| DYOE unreachable | no (fails closed) |
| safe payee, $1.00 (`/verify` + `/transaction` proceed) | yes |
| sanctioned payee, $1.00 (`/transaction` stop) | no |
| $1.00 over `maxPaymentUsd` $0.50 | no |
| $1.00 `/transaction` caution, `allowReview` off | no |

Every refusal surfaces in the tool result as `Payment creation aborted: DYOE guard: …`, so the agent can explain it.

```bash
npm install --no-save @coinbase/agentkit@0.10.4 viem
node examples/agentkit-e2e.mjs
```

**The one caveat:** this replaces a private method on one provider instance. A future AgentKit could rename it. If the method is missing, `guardAgentKitX402Provider` throws at setup instead of running unguarded. If AgentKit adds a public policy hook (proposed in issue #1576, with open PRs #1577 and #1454), wire `beforePaymentCreationHook(guard)` into that instead.

### What this looks like in an agent

AgentKit issue #1576 asks for a way to screen `payTo` against a sanctions list or apply an org's spend policy right before signing. Issue #1544 makes the related point that the model's retry carries the payee and amount, which is where a prompt injection can redirect a payment. In the stock 0.10.4 provider, nothing sits between the LLM choosing a URL and the wallet paying the 402. With the guard attached, the agent's tool calls look the same, but:

```js
const guard = createGuard({
  dyoeFetch: feeFetch,   // a separate x402 fetch for DYOE's fee only, capped at $0.10
  approveAtUsd: 1,       // wallet + amount screen from $1 up
  allowReview: false,    // "caution" means no
  onDecision: (r) => log.info("x402 guard", r.decision, r.reason),
});
const x402 = guardAgentKitX402Provider(x402ActionProvider(), guard);

// The LLM asks to pay a $1.00 endpoint whose payTo is a sanctioned wallet:
//   -> /transaction answers stop; the x402Client aborts; the tool returns an error; nothing is signed.
// The 402 changes payee between the first request and the paid retry:
//   -> the quote hash and payTo no longer match the verdict; refused.
// The agent loops and asks to pay the same quote again within 10 minutes:
//   -> refused as a duplicate; DYOE is not charged again.
// agents.dyoeway.org is down or slow (> timeoutMs):
//   -> refused. This guard fails closed.
```

## AgentKit example

[`dyoe-agentkit-guard`](https://www.npmjs.com/package/dyoe-agentkit-guard) `0.1.2` (MIT) is a fail-closed check that runs before an x402 wallet signs. It asks [DYOE `/verify`](https://agents.dyoeway.org/verify) about the payee and refuses the payment if the verdict is missing, expired, mismatched, or failed. It does not hold or see a signing key.

```js
import { createGuard, guardAgentKitX402Provider } from "dyoe-agentkit-guard";
import { x402ActionProvider } from "@coinbase/agentkit";

const guard = createGuard({ dyoeFetch: feeFetch }); // feeFetch: a separate, unguarded x402 fetch that pays DYOE's fee only
const x402 = guardAgentKitX402Provider(x402ActionProvider(), guard);
// pass `x402` in actionProviders as usual
```

Install: `npm install dyoe-agentkit-guard`. Each real check costs $0.01 for `/verify`. From $1 up (the default `approveAtUsd`) it also calls `/transaction` for $0.10. If DYOE is unreachable, the payment does not happen.

This wiring was verified with `@coinbase/agentkit` 0.10.4 on 2026-11-26 using canned DYOE answers and an unfunded key; nothing was settled. The helper replaces a private method on one provider instance and throws at setup if that method is missing, rather than running unguarded.

Zero-cost demo (no wallet): `npx dyoe-guard-demo`.

## Token check before buying

Before your agent buys or swaps into a token on Base, ask DYOE whether it is safe. The default check is **free** (no wallet, no payment) and uses the same fail-closed rules as the payment guard:

```js
import { checkToken } from "dyoe-agentkit-guard";

const r = await checkToken("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
if (r.decision !== "allow") throw new Error(r.reason);   // e.g. "DYOE token check: avoid (honeypot)"
// ...swap
```

- `avoid` (honeypot, high sell tax, hidden owner, no liquidity, …) always refuses.
- `caution` refuses unless `allowCaution: true`. `unknown` refuses unless `allowUnknown: true`.
- A timeout, an HTTP error, a malformed answer or an answer about a different token refuses. A network failure is never treated as safe.
- `{ full: true, fetch: payingFetch }` calls the paid `/token/verdict` ($0.02 via x402) for the evidence, market data and a signed attestation.
- From a guard: `guard.checkToken(address)` uses the guard's `dyoeBase`, `timeoutMs` and `allowReview` (which also allows `caution`), pays through `dyoeFetch` when `full: true`, and reports to `onDecision` with `kind: "token"`.

## Options

```js
createGuard({
  dyoeFetch,                 // required; pays DYOE's $0.01 / $0.10 fee
  dyoeBase: "https://agents.dyoeway.org",
  approveAtUsd: 1,
  timeoutMs: 8000,           // per DYOE call
  allowReview: false,
  requireAttestation: true,  // an answer without an unexpired attestation refuses
  maxVerdictAgeMs: 60_000,
  dedupeWindowMs: 600_000,
  maxPaymentUsd: null,       // e.g. 5: refuse any single payment over $5
  budgetUsd: null,           // e.g. 20: refuse once allowed payments would total over $20
  assets: { "eip155:8453|0x8335…2913": 6, "base|0x8335…2913": 6 },  // network|asset -> decimals
  onDecision: (result) => {},   // the allow/refuse decision
  onOutcome: (event) => {},     // what happened after it (0.1.1, below)
});
```

## Audit trail: decision and outcome

`onDecision` records what the guard decided. It cannot know whether the payment then went through. `attachToX402Client` (and so `guardAgentKitX402Provider`) also registers `@x402/core`'s `onAfterPaymentCreation`, `onPaymentCreationFailure` and `onPaymentResponse` hooks. Each one sends `onOutcome` one event:

| `phase` | When | Budget |
|---|---|---|
| `signed` | A payload was signed. It has not been sent yet. | stays charged |
| `settled` | Settle succeeded. The event includes `txHash`. | stays charged |
| `settle_failed` | Settle reported `success: false`. | **refunded**, and the quote can be paid again |
| `verify_failed` | The server answered 402 again and nothing settled. | **refunded** |
| `creation_failed` | Signing failed, so nothing left the wallet. | **refunded** |
| `transport_error` | Error after sending. The outcome is unknown. | stays charged (fail closed) |
| `unconfirmed` | No settlement header. The outcome is unknown. | stays charged |

Every event carries `quoteHash`, `payTo`, `amount`, `asset`, `network`, `resourceUrl` and `at`. Use `quoteHash` to join it to the decision. The hooks only observe. They never return `{ recovered }` and they never throw, so they can't retry or unblock a payment. `onPaymentResponse` fires for x402 v2 payloads only. Using a custom client? `outcomeHooks(guard)` returns the three hooks so you can register them yourself.

## Good to know

- Pay DYOE's fee with a **separate** fetch that is not guarded, or every DYOE call would need its own check. The guard refuses payments whose resource host is DYOE's own.
- Every payment costs at least $0.01 extra (/verify). From `approveAtUsd` up it costs $0.11 extra. Verdicts are not cached.
- `@x402/core`'s x402Client has its own default spend cap of `$1` per payment (`DEFAULT_MAX_AMOUNT_PER_PAYMENT`). x402-fetch v1 defaults to `$0.10`. Those caps still apply. The guard only adds refusals.
- The guard checks that DYOE's attestation is present, unexpired, and names the right wallet and amount. It does **not** verify the EIP-191 signature against `https://agents.dyoeway.org/authority`. It relies on TLS to DYOE for that.
- `/transaction` screens wallets on Base only, so other networks are refused unless you add them to `assets`.
- Duplicate and nonce state is in memory, per guard instance. A restarted process forgets it.

MIT. Questions: info@dyoeway.org.
