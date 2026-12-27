// dyoe-agentkit-guard: a FAIL-CLOSED pre-payment check for agents that pay x402 endpoints.
//
// The guard is code, not a prompt. It sits between "the agent wants to pay" and "the wallet signs".
// Before any x402 payment it asks DYOE about the payee, binds the answer to the exact payment terms,
// and refuses unless every check passes. Anything missing, slow, expired, malformed or mismatched
// is a refusal. No signing key ever passes through it; it only says allow or refuse.
//
//   1. /verify?target=<host>          ($0.01)  every payment: is the site asking to be paid a scam?
//   2. /transaction?domain=&wallet=&amount=    ($0.10)  at or above `approveAtUsd`: site + payee
//      wallet (OFAC + on-chain footprint) + amount, one proceed/caution/stop with a signed attestation
//      that echoes the wallet and amount it judged.
//
// Three ways to wire it (all share one core):
//   - guard(requirements, { resourceUrl })            generic: { decision: "allow"|"refuse", reason }
//   - beforePaymentCreationHook(guard)                 @x402/core x402Client.onBeforePaymentCreation
//   - outcomeHooks(guard)                              @x402/core after/failure/response hooks (audit)
//   - guardAgentKitX402Provider(provider, guard)       AgentKit x402ActionProvider (see README caveat)
//   - withGuardedFetch({ guard, createPayingFetch })   x402-fetch v1 wrapFetchWithPayment
//   - checkToken(address) / guard.checkToken(address)  before buying or swapping a Base token (0.1.3)
//
// No dependencies. Node >= 18 (global fetch, node:crypto).

import { createHash, randomBytes } from "node:crypto";

const DEFAULT_BASE = "https://agents.dyoeway.org";

// USDC, the only asset DYOE's dollar thresholds understand. Keys are `${network}|${asset lowercase}`.
// Base mainnet is the only chain DYOE's wallet screen reads (wallet-check.js: chain "base").
const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
export const DEFAULT_ASSETS = {
  [`base|${USDC_BASE}`]: 6,
  [`eip155:8453|${USDC_BASE}`]: 6,
};

export class GuardRefusedError extends Error {
  constructor(result) {
    super(`dyoe-agentkit-guard refused the payment: ${result.reason}`);
    this.name = "GuardRefusedError";
    this.result = result;
  }
}

// ── payment terms ────────────────────────────────────────────────────────────────────────────

// One shape for v1 (maxAmountRequired, network "base") and v2 (amount, network "eip155:8453").
export function normalizeRequirements(req, resourceUrl) {
  if (!req || typeof req !== "object") return null;
  const amount = req.amount ?? req.maxAmountRequired;
  const resource = (typeof req.resource === "string" && req.resource) || resourceUrl || null;
  return {
    scheme: req.scheme ?? null,
    network: req.network ?? null,
    amount: amount == null ? null : String(amount),
    asset: req.asset ? String(req.asset).toLowerCase() : null,
    payTo: req.payTo ? String(req.payTo).toLowerCase() : null,
    maxTimeoutSeconds: req.maxTimeoutSeconds ?? null,
    resource,
    extra: req.extra ?? null,
  };
}

function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
  }
  return JSON.stringify(v ?? null);
}

// The quote hash: sha256 over the normalized terms the wallet would sign for.
export function quoteHash(req, resourceUrl) {
  const n = normalizeRequirements(req, resourceUrl);
  return "0x" + createHash("sha256").update(canonical(n)).digest("hex");
}

// atomic "2500000" with 6 decimals -> "2.5" (exact; no float on the way in).
export function atomicToDecimal(atomic, decimals) {
  const s = String(atomic);
  if (!/^\d+$/.test(s)) return null;
  const padded = s.padStart(decimals + 1, "0");
  const whole = padded.slice(0, padded.length - decimals);
  const frac = padded.slice(padded.length - decimals).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole;
}

// The payment terms from a 402 Response. prefer "body" reads the v1 JSON body first (what x402-fetch v1
// signs); prefer "header" reads the v2 PAYMENT-REQUIRED header first. Either falls back to the other.
export async function readPaymentRequired(res, prefer = "body") {
  const fromHeader = () => { const h = res.headers.get("payment-required"); try { return h ? JSON.parse(Buffer.from(h, "base64").toString("utf8")) : null; } catch { return null; } };
  const fromBody = async () => { try { return await res.clone().json(); } catch { return null; } };
  const ok = (b) => b && Array.isArray(b.accepts) && b.accepts.length > 0;
  const first = prefer === "header" ? fromHeader() : await fromBody();
  if (ok(first)) return first;
  const second = prefer === "header" ? await fromBody() : fromHeader();
  return ok(second) ? second : null;
}

// "2.5" / 2.5 -> 2500000n (millionths of a dollar). Digits past the 6th round UP, so a limit check
// can never let a fraction of a cent slip under the cap. Returns null for anything that isn't a
// plain non-negative decimal.
export function usdToMicro(v) {
  const s = String(v).trim();
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) return null;
  const frac = m[2] || "";
  let micro = BigInt(m[1]) * 1_000_000n + BigInt((frac.slice(0, 6) || "0").padEnd(6, "0"));
  if (/[1-9]/.test(frac.slice(6))) micro += 1n;
  return micro;
}

const microToUsd = (m) => atomicToDecimal(m.toString(), 6);

function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch { return null; }
}

function sameHost(a, b) {
  const strip = (h) => String(h || "").trim().toLowerCase().replace(/^https?:\/\//, "").split(/[/?#:]/)[0].replace(/^www\./, "");
  return !!a && !!b && strip(a) === strip(b);
}

// ── the guard ────────────────────────────────────────────────────────────────────────────────

export function createGuard(opts = {}) {
  const {
    dyoeFetch,                         // REQUIRED: a fetch that can pay DYOE's own x402 fee ($0.01 / $0.10)
    dyoeBase = DEFAULT_BASE,
    approveAtUsd = 1,                  // at or above this (USD), also call /transaction
    timeoutMs = 8000,                  // per DYOE call; a timeout is a refusal
    allowReview = false,               // "caution" (review) answers refuse unless this is true
    requireAttestation = true,         // a DYOE answer without an unexpired attestation refuses
    maxVerdictAgeMs = 60_000,          // a verdict older than this cannot authorize a payment
    dedupeWindowMs = 10 * 60_000,      // the same quote hash is not paid twice inside this window
    assets = DEFAULT_ASSETS,           // `${network}|${asset}` -> decimals; anything else refuses
    maxPaymentUsd = null,              // optional: refuse any single payment above this (USD)
    budgetUsd = null,                  // optional: refuse once authorized payments would total more than this (USD, life of this guard)
    now = () => Date.now(),
    onDecision = () => {},             // (result) => void, for logging; never changes the outcome
    onOutcome = () => {},              // (event) => void, what happened AFTER the decision (signed / settled / failed); never changes the outcome
  } = opts;
  if (typeof dyoeFetch !== "function") {
    throw new TypeError("createGuard({ dyoeFetch }): pass a fetch that can pay DYOE's x402 fee (e.g. an UNGUARDED wrapFetchWithPayment capped at $0.10)");
  }
  const maxMicro = maxPaymentUsd == null ? null : usdToMicro(maxPaymentUsd);
  if (maxPaymentUsd != null && maxMicro == null) throw new TypeError(`createGuard({ maxPaymentUsd }): ${maxPaymentUsd} is not a non-negative dollar amount`);
  const budgetMicro = budgetUsd == null ? null : usdToMicro(budgetUsd);
  if (budgetUsd != null && budgetMicro == null) throw new TypeError(`createGuard({ budgetUsd }): ${budgetUsd} is not a non-negative dollar amount`);
  const dyoeHost = hostOf(dyoeBase);
  const issued = new Map();   // nonce -> verdict (single use)
  const paid = new Map();     // quoteHash -> time it was authorized
  const charged = new Map();  // quoteHash -> micro-USD counted against the budget (refundable via release)
  let spentMicro = 0n;        // total authorized by enforce(), for budgetUsd

  // null when within limits, otherwise the refusal reason. Checked in check() (before paying DYOE's
  // fee) and again in enforce() (another payment may have used the budget in between).
  function overLimit(micro) {
    if (maxMicro != null && micro > maxMicro) return `spending limit: $${microToUsd(micro)} is over the per-payment limit of $${microToUsd(maxMicro)}`;
    if (budgetMicro != null && spentMicro + micro > budgetMicro) return `spending limit: $${microToUsd(micro)} would take total spend to $${microToUsd(spentMicro + micro)}, over the budget of $${microToUsd(budgetMicro)}`;
    return null;
  }

  function prune(t) {
    for (const [h, at] of paid) if (t - at >= dedupeWindowMs) { paid.delete(h); charged.delete(h); }
    for (const [n, v] of issued) if (t >= v.expiresAt) issued.delete(n);
  }

  async function ask(path, params) {
    const u = new URL(path, dyoeBase);
    for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
    const ctrl = new AbortController();
    let timer;
    const timeout = new Promise((_, rej) => { timer = setTimeout(() => { ctrl.abort(); rej(new Error(`DYOE ${path} timed out after ${timeoutMs} ms`)); }, timeoutMs); });
    try {
      const r = await Promise.race([dyoeFetch(u.toString(), { method: "GET", signal: ctrl.signal }), timeout]);
      if (!r || !r.ok) throw new Error(`DYOE ${path} answered HTTP ${r ? r.status : "nothing"}`);
      const b = await Promise.race([r.json(), timeout]);
      if (!b || typeof b !== "object") throw new Error(`DYOE ${path} returned no JSON verdict`);
      return b;
    } finally { clearTimeout(timer); }
  }

  function attestationExpiry(b, path, t) {
    const att = b.attestation;
    if (!att || !att.expires_at) {
      if (requireAttestation) throw new Error(`DYOE ${path} returned no signed attestation${b.attestation_error ? ` (${b.attestation_error})` : ""}`);
      return Infinity;
    }
    const exp = Date.parse(att.expires_at);
    if (!Number.isFinite(exp)) throw new Error(`DYOE ${path} attestation has an unreadable expires_at`);
    if (exp <= t) throw new Error(`DYOE ${path} verdict expired at ${att.expires_at}`);
    return exp;
  }

  // check(): ask DYOE and build a verdict bound to these exact terms. Does not authorize by itself.
  async function check(requirements, ctx = {}) {
    const t = now();
    prune(t);
    const n = normalizeRequirements(requirements, ctx.resourceUrl);
    const refuse = (reason, extra = {}) => ({ decision: "refuse", reason, bound: n, ...extra });

    if (!n) return refuse("no payment requirements");
    for (const f of ["scheme", "network", "amount", "asset", "payTo"]) if (!n[f]) return refuse(`payment requirements missing ${f}`);
    if (n.scheme !== "exact") return refuse(`unsupported scheme ${n.scheme}`);
    const decimals = assets[`${n.network}|${n.asset}`];
    if (decimals == null) return refuse(`asset ${n.asset} on ${n.network} is not on the allowed list`);
    const usd = atomicToDecimal(n.amount, decimals);
    if (usd == null) return refuse(`amount ${n.amount} is not an atomic integer`);
    const limit = overLimit(usdToMicro(usd));
    if (limit) return refuse(limit);
    const host = hostOf(n.resource);
    if (!host) return refuse("no resource URL to check (the guard needs the host asking to be paid)");
    if (host === dyoeHost) return refuse("payments to DYOE itself go through dyoeFetch, not the guard");
    const hash = quoteHash(requirements, ctx.resourceUrl);
    if (paid.has(hash)) return refuse(`duplicate payment: quote ${hash.slice(0, 18)}… was already authorized within ${dedupeWindowMs} ms`);

    const dyoe = {};
    let expiresAt = t + maxVerdictAgeMs;
    let review = false;
    try {
      // 1. the site
      const v = await ask("/verify", { target: host });
      dyoe.verify = { verdict: v.verdict ?? null, red_flags: v.red_flags || [], attestation: v.attestation || null };
      if (!sameHost(v.target, host)) return refuse(`DYOE /verify answered for ${v.target}, not ${host}`, { dyoe });
      if (!["safe", "caution", "avoid"].includes(v.verdict)) return refuse(`DYOE /verify returned no verdict`, { dyoe });
      expiresAt = Math.min(expiresAt, attestationExpiry(v, "/verify", t));
      if (v.verdict === "avoid") return refuse(`DYOE /verify: ${host} is avoid${v.red_flags && v.red_flags.length ? ` (${v.red_flags.join(", ")})` : ""}`, { dyoe });
      if (v.verdict === "caution") review = true;

      // 2. the payee wallet + amount, at or above the threshold
      if (Number(usd) >= approveAtUsd) {
        const x = await ask("/transaction", { domain: host, wallet: n.payTo, amount: usd });
        dyoe.transaction = { decision: x.decision ?? null, reasons: x.reasons || [], attestation: x.attestation || null };
        const w = x.wallet && x.wallet.target ? String(x.wallet.target).toLowerCase() : null;
        if (w !== n.payTo) return refuse(`payee mismatch: DYOE /transaction judged wallet ${w}, the quote pays ${n.payTo}`, { dyoe });
        if (x.amount == null || Number(x.amount) !== Number(usd)) return refuse(`amount mismatch: DYOE /transaction judged $${x.amount}, the quote charges $${usd}`, { dyoe });
        if (!["proceed", "caution", "stop"].includes(x.decision)) return refuse("DYOE /transaction returned no decision", { dyoe });
        expiresAt = Math.min(expiresAt, attestationExpiry(x, "/transaction", t));
        const ev = (x.attestation && x.attestation.evidence) || [];
        if (requireAttestation && !ev.some((e) => String(e).toLowerCase().startsWith(`wallet=${n.payTo}:`))) return refuse("payee mismatch: DYOE attestation does not name the quoted wallet", { dyoe });
        if (requireAttestation && !ev.some((e) => String(e) === `amount=${Number(usd)}`)) return refuse("amount mismatch: DYOE attestation does not name the quoted amount", { dyoe });
        if (x.decision === "stop") return refuse(`DYOE /transaction: stop${x.reasons && x.reasons.length ? ` (${x.reasons.join("; ")})` : ""}`, { dyoe });
        if (x.decision === "caution") review = true;
      }
    } catch (e) {
      return refuse(`DYOE check failed: ${e && e.message ? e.message : e}`, { dyoe });
    }

    if (review && !allowReview) return refuse("DYOE says caution (review): refused because allowReview is off", { dyoe, review: true });

    const nonce = "0x" + randomBytes(16).toString("hex");
    const verdict = {
      decision: "allow",
      reason: review ? "DYOE caution, allowed by allowReview" : `DYOE checks passed for ${host}`,
      review,
      bound: { ...n, usd, quoteHash: hash },
      nonce,
      issuedAt: t,
      expiresAt,
      dyoe,
    };
    issued.set(nonce, verdict);
    return verdict;
  }

  // enforce(): the last gate before signing. Synchronous so it can run inside a requirements selector.
  // Re-derives every bound field from the terms about to be signed and spends the verdict's nonce.
  function enforce(verdict, requirements, ctx = {}) {
    const t = now();
    const refuse = (reason) => ({ decision: "refuse", reason });
    if (!verdict || verdict.decision !== "allow") return refuse(verdict && verdict.reason ? verdict.reason : "no verdict");
    if (!verdict.nonce || issued.get(verdict.nonce) !== verdict) return refuse("verdict nonce unknown or already used");
    if (t >= verdict.expiresAt) { issued.delete(verdict.nonce); return refuse(`verdict expired ${t - verdict.expiresAt} ms ago`); }
    const n = normalizeRequirements(requirements, ctx.resourceUrl ?? verdict.bound.resource);
    if (!n) return refuse("no payment requirements");
    const b = verdict.bound;
    if (n.payTo !== b.payTo) return refuse(`payee mismatch: verdict is for ${b.payTo}, payment is to ${n.payTo}`);
    if (n.amount !== b.amount) return refuse(`amount mismatch: verdict is for ${b.amount}, payment is ${n.amount}`);
    if (n.asset !== b.asset) return refuse(`asset mismatch: verdict is for ${b.asset}, payment is in ${n.asset}`);
    if (n.network !== b.network) return refuse(`network mismatch: verdict is for ${b.network}, payment is on ${n.network}`);
    const hash = quoteHash(requirements, ctx.resourceUrl ?? verdict.bound.resource);
    if (hash !== b.quoteHash) return refuse("quote hash mismatch: the payment terms changed after DYOE checked them");
    prune(t);
    if (paid.has(hash)) return refuse(`duplicate payment: quote ${hash.slice(0, 18)}… was already authorized within ${dedupeWindowMs} ms`);
    const micro = usdToMicro(b.usd);
    const limit = micro == null ? "spending limit: verdict has no readable amount" : overLimit(micro);
    if (limit) { issued.delete(verdict.nonce); return refuse(limit); }
    issued.delete(verdict.nonce);
    paid.set(hash, t);
    charged.set(hash, micro);
    spentMicro += micro;
    return { decision: "allow", reason: verdict.reason, quoteHash: hash };
  }

  // guard(): check + enforce in one call. Never throws; any failure is a refusal.
  async function guard(requirements, ctx = {}) {
    let result;
    try {
      const verdict = await check(requirements, ctx);
      const final = verdict.decision === "allow" ? enforce(verdict, requirements, ctx) : verdict;
      result = { decision: final.decision, reason: final.reason, verdict };
      if (final.quoteHash) result.quoteHash = final.quoteHash;
    } catch (e) {
      result = { decision: "refuse", reason: `guard error: ${e && e.message ? e.message : e}` };
    }
    try { onDecision(result); } catch {}
    return result;
  }

  guard.check = check;
  guard.enforce = enforce;
  // let a quote be paid again (e.g. the payment provably never left); also refunds it to the budget
  guard.release = (hash) => {
    const m = charged.get(hash);
    if (m != null) { spentMicro -= m; charged.delete(hash); }
    return paid.delete(hash);
  };
  guard.spentUsd = () => microToUsd(spentMicro); // total authorized so far, as a decimal string
  // guard.checkToken(): the token pre-buy check with this guard's DYOE base, timeout and review policy
  // (allowReview also allows "caution"). Free tier by default; { full: true } pays through dyoeFetch.
  guard.checkToken = async (address, o = {}) => {
    let r;
    try {
      r = await checkToken(address, { dyoeBase, timeoutMs, allowCaution: allowReview, ...o, fetch: o.fetch || (o.full ? dyoeFetch : globalThis.fetch) });
    } catch (e) {
      r = { decision: "refuse", reason: `guard error: ${e && e.message ? e.message : e}` };
    }
    try { onDecision({ ...r, kind: "token" }); } catch {}
    return r;
  };

  // guard.recordOutcome(): the audit half. Called by outcomeHooks() after the decision. When the
  // money provably did not move (payload never created, verify refused, settle reported failure)
  // the quote is released: its budget is refunded and it may be paid again. Anything uncertain
  // (transport error, no settlement header) keeps it charged. Never throws.
  const NOT_MOVED = new Set(["creation_failed", "verify_failed", "settle_failed"]);
  guard.recordOutcome = (phase, requirements, resourceUrl, extra = {}) => {
    let hash = null;
    try { hash = quoteHash(requirements, resourceUrl); } catch {}
    const r = requirements || {};
    const event = { phase, quoteHash: hash, payTo: r.payTo, amount: r.amount ?? r.maxAmountRequired, asset: r.asset, network: r.network, resourceUrl, at: new Date(now()).toISOString(), ...extra };
    if (hash && charged.has(hash) && NOT_MOVED.has(phase)) { guard.release(hash); event.released = true; }
    try { onOutcome(event); } catch {}
    return event;
  };
  return guard;
}

// ── token check before buying (0.1.3) ───────────────────────────────────────────────────────────
//
// checkToken(address): ask DYOE whether a Base token is safe to buy BEFORE the agent swaps into it.
//   free (default):  GET /token/check?address=   verdict + flag codes, no payment, rate-limited per IP
//   full: true:      GET /token/verdict?address=  $0.02 via x402: evidence, market data, signed attestation.
//                    Needs a fetch that can pay (pass it as `fetch`), e.g. an unguarded wrapFetchWithPayment.
// Same rules as the payment guard: fail closed. "avoid" refuses; "caution" refuses unless allowCaution;
// "unknown" refuses unless allowUnknown; a timeout, HTTP error, malformed answer or an answer about a
// different token is a refusal. A network failure is never reported as safe. Never throws.
const TOKEN_ADDR = /^0x[0-9a-fA-F]{40}$/;
const TOKEN_VERDICTS = ["safe", "caution", "avoid", "unknown"];

export async function checkToken(address, opts = {}) {
  const {
    fetch: fetchImpl = globalThis.fetch,
    dyoeBase = DEFAULT_BASE,
    full = false,
    timeoutMs = 8000,
    allowCaution = false,
    allowUnknown = false,
  } = opts;
  const a = String(address || "").trim();
  const refuse = (reason, extra = {}) => ({ decision: "refuse", reason, token: a.toLowerCase() || null, ...extra });
  if (!TOKEN_ADDR.test(a)) return refuse(`not a token contract address: ${address}`);
  if (typeof fetchImpl !== "function") return refuse("no fetch available to ask DYOE");

  const path = full ? "/token/verdict" : "/token/check";
  const u = new URL(path, dyoeBase);
  u.searchParams.set("address", a);
  const ctrl = new AbortController();
  let timer;
  const timeout = new Promise((_, rej) => { timer = setTimeout(() => { ctrl.abort(); rej(new Error(`DYOE ${path} timed out after ${timeoutMs} ms`)); }, timeoutMs); });
  let b;
  try {
    const r = await Promise.race([fetchImpl(u.toString(), { method: "GET", signal: ctrl.signal }), timeout]);
    if (!r || !r.ok) throw new Error(`DYOE ${path} answered HTTP ${r ? r.status : "nothing"}${r && r.status === 402 ? " (the full verdict is paid: pass a paying fetch)" : ""}`);
    b = await Promise.race([r.json(), timeout]);
  } catch (e) {
    return refuse(`DYOE token check failed: ${e && e.message ? e.message : e}`);
  } finally { clearTimeout(timer); }

  if (!b || typeof b !== "object" || b.ok !== true) return refuse(`DYOE token check returned no verdict${b && b.error ? ` (${b.error})` : ""}`);
  if (String(b.token || "").toLowerCase() !== a.toLowerCase()) return refuse(`DYOE answered for token ${b.token}, not ${a.toLowerCase()}`);
  if (!TOKEN_VERDICTS.includes(b.verdict)) return refuse("DYOE token check returned no verdict");
  const flags = Array.isArray(b.flags) ? b.flags : [];
  const out = { token: a.toLowerCase(), verdict: b.verdict, confidence: b.confidence ?? null, flags, observedAt: b.observed_at ?? null, dyoe: b };
  const why = flags.length ? ` (${flags.join(", ")})` : "";
  if (b.verdict === "avoid") return { decision: "refuse", reason: `DYOE token check: avoid${why}`, ...out };
  if (b.verdict === "unknown" && !allowUnknown) return { decision: "refuse", reason: "DYOE token check: unknown (not enough data); refused because allowUnknown is off", ...out };
  if (b.verdict === "caution" && !allowCaution) return { decision: "refuse", reason: `DYOE token check: caution${why}; refused because allowCaution is off`, review: true, ...out };
  return { decision: "allow", reason: b.verdict === "safe" ? "DYOE token check: safe" : `DYOE token check: ${b.verdict}, allowed by config`, ...out };
}

// ── bindings ─────────────────────────────────────────────────────────────────────────────────

// @x402/core x402Client: client.onBeforePaymentCreation(beforePaymentCreationHook(guard)).
// Confirmed in @x402/core 2.28.0: the hook gets { paymentRequired, selectedRequirements } and runs
// before the scheme signs; returning { abort: true, reason } makes createPaymentPayload throw.
export function beforePaymentCreationHook(guard) {
  return async function dyoeBeforePaymentCreation(context) {
    try {
      const pr = context && context.paymentRequired;
      const resourceUrl = (pr && pr.resource && pr.resource.url) || (pr && typeof pr.resource === "string" ? pr.resource : undefined);
      const r = await guard(context && context.selectedRequirements, { resourceUrl });
      if (r.decision === "allow") return undefined;
      return { abort: true, reason: `DYOE guard: ${r.reason}` };
    } catch (e) {
      return { abort: true, reason: `DYOE guard error: ${e && e.message ? e.message : e}` };
    }
  };
}

// Outcome hooks for the audit trail. The before-hook sees the decision; these see what happened:
//   signed           onAfterPaymentCreation    a payload was signed (not yet sent)
//   creation_failed  onPaymentCreationFailure  signing failed; nothing left the wallet
//   settled          onPaymentResponse         settle succeeded (txHash when the server returns one)
//   settle_failed    onPaymentResponse         settle reported success: false
//   verify_failed    onPaymentResponse         server answered 402 again, nothing settled
//   transport_error  onPaymentResponse         error; outcome unknown, quote stays charged
//   unconfirmed      onPaymentResponse         no settlement header; outcome unknown, stays charged
// They only observe: each returns undefined (never { recovered }) and never throws, so they cannot
// change, retry or unblock a payment. onPaymentResponse fires for x402 v2 payloads only.
export function outcomeHooks(guard) {
  const urlOf = (res) => (res && res.url) || (typeof res === "string" ? res : undefined);
  const rec = (...a) => { try { guard.recordOutcome(...a); } catch {} };
  return {
    async onAfterPaymentCreation(ctx) {
      rec("signed", ctx && ctx.selectedRequirements, urlOf(ctx && ctx.paymentRequired && ctx.paymentRequired.resource));
    },
    async onPaymentCreationFailure(ctx) {
      const msg = ctx && ctx.error && ctx.error.message;
      if (msg && /^Payment creation aborted:/.test(msg)) return undefined; // our own refusal, already logged by onDecision
      rec("creation_failed", ctx && ctx.selectedRequirements, urlOf(ctx && ctx.paymentRequired && ctx.paymentRequired.resource), { error: msg || String(ctx && ctx.error) });
    },
    async onPaymentResponse(ctx) {
      const pp = (ctx && ctx.paymentPayload) || {};
      const url = urlOf(pp.resource);
      const req = (ctx && ctx.requirements) || pp.accepted;
      const s = ctx && ctx.settleResponse;
      if (ctx && ctx.error) rec("transport_error", req, url, { error: ctx.error.message || String(ctx.error) });
      else if (s && s.success === true) rec("settled", req, url, { txHash: s.transaction, payer: s.payer, settleNetwork: s.network });
      else if (s) rec("settle_failed", req, url, { error: s.errorReason || "settle failed" });
      else if (ctx && ctx.paymentRequired) rec("verify_failed", req, url, { error: ctx.paymentRequired.error || "server answered 402 after payment" });
      else rec("unconfirmed", req, url);
    },
  };
}

export function attachToX402Client(client, guard) {
  if (!client || typeof client.onBeforePaymentCreation !== "function") {
    throw new TypeError("attachToX402Client: client has no onBeforePaymentCreation(); refusing to run unguarded");
  }
  client.onBeforePaymentCreation(beforePaymentCreationHook(guard));
  // audit hooks are optional: a client without them still runs guarded, just without outcome events
  const o = outcomeHooks(guard);
  for (const k of ["onAfterPaymentCreation", "onPaymentCreationFailure", "onPaymentResponse"]) {
    if (typeof client[k] === "function") client[k](o[k]);
  }
  return client;
}

// AgentKit's X402ActionProvider (checked against @coinbase/agentkit 0.10.4) builds its x402Client in
// a PRIVATE method, createX402Client(walletProvider), and exposes no policy option. This replaces that
// method on one instance so every client it builds carries the guard hook. It relies on a private
// method: if a future AgentKit renames it, this throws at bind time rather than running unguarded.
export function guardAgentKitX402Provider(provider, guard) {
  const original = provider && provider.createX402Client;
  if (typeof original !== "function") {
    throw new TypeError("guardAgentKitX402Provider: this AgentKit version has no createX402Client(); wire beforePaymentCreationHook into your own x402Client instead");
  }
  provider.createX402Client = async function guardedCreateX402Client(walletProvider) {
    return attachToX402Client(await original.call(this, walletProvider), guard);
  };
  return provider;
}

// x402-fetch v1: wrapFetchWithPayment(fetch, wallet, maxValue, selector). The selector runs right
// before x402-fetch signs, so it is where the verdict is bound to the terms actually being paid.
//   const guarded = withGuardedFetch({ guard, createPayingFetch: (selector) =>
//     wrapFetchWithPayment(fetch, wallet, undefined, selector) });
export function withGuardedFetch({ guard, createPayingFetch, probeFetch = globalThis.fetch } = {}) {
  if (typeof guard !== "function" || typeof guard.check !== "function") throw new TypeError("withGuardedFetch: pass a guard from createGuard()");
  if (typeof createPayingFetch !== "function") throw new TypeError("withGuardedFetch: pass createPayingFetch(selector) => paying fetch");

  return async function guardedFetch(input, init) {
    const url = typeof input === "string" ? input : input.url;
    const probe = await probeFetch(typeof input === "string" ? input : input.clone(), init);
    if (probe.status !== 402) return probe;               // nothing to pay, nothing checked
    const pr = await readPaymentRequired(probe);
    if (!pr) throw new GuardRefusedError({ decision: "refuse", reason: "402 without readable payment requirements" });
    const resourceUrl = (pr.resource && pr.resource.url) || url;
    const req = pr.accepts.find((a) => a && a.scheme === "exact") || pr.accepts[0];

    let verdict;
    try { verdict = await guard.check(req, { resourceUrl }); }
    catch (e) { verdict = { decision: "refuse", reason: `guard error: ${e && e.message ? e.message : e}` }; }
    if (verdict.decision !== "allow") throw new GuardRefusedError(verdict);

    let outcome = null;
    const selector = (accepts) => {
      const match = (accepts || []).find((a) => quoteHash(a, resourceUrl) === verdict.bound.quoteHash) || (accepts || [])[0];
      outcome = guard.enforce(verdict, match, { resourceUrl });
      if (outcome.decision !== "allow") throw new GuardRefusedError(outcome);
      return match;
    };
    const paying = createPayingFetch(selector);
    const res = await paying(input, init);
    if (!outcome) throw new GuardRefusedError({ decision: "refuse", reason: "paying fetch never consulted the guard's selector; result discarded" });
    return res;
  };
}
