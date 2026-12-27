#!/usr/bin/env node
// agentkit-e2e.mjs: runs the guard inside the REAL @coinbase/agentkit X402ActionProvider + ViemWalletProvider.
// A local test seller on 127.0.0.1 answers 402 and never settles; the wallet key is random and unfunded;
// DYOE answers are canned. Nothing touches a chain and nothing is paid.
//
//   npm install --no-save @coinbase/agentkit@0.10.4 viem
//   node examples/agentkit-e2e.mjs
import http from "node:http";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { x402ActionProvider, ViemWalletProvider } = require("@coinbase/agentkit");
const { createWalletClient, http: vhttp } = require("viem");
const { privateKeyToAccount, generatePrivateKey } = require("viem/accounts");
const { base } = require("viem/chains");
const G = await import(new URL("../index.js", import.meta.url));

const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
let signedHits = 0, lastPayTo = "0x2222222222222222222222222222222222222222", amount = "50000";
const srv = http.createServer((req, res) => {
  const sig = req.headers["payment-signature"] || req.headers["x-payment"];
  if (sig) { signedHits++; res.writeHead(200, { "content-type": "application/json" }); return res.end('{"ok":true}'); }
  const pr = { x402Version: 2, resource: { url: `http://localhost:${port}${req.url}`, description: "test", mimeType: "application/json" },
    accepts: [{ scheme: "exact", network: "eip155:8453", amount, asset: USDC, payTo: lastPayTo, maxTimeoutSeconds: 60, extra: { name: "USD Coin", version: "2" } }] };
  res.writeHead(402, { "content-type": "application/json", "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(pr)).toString("base64") });
  res.end("{}");
});
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const port = srv.address().port;

function dyoe(verdict, tx = "proceed") {
  const att = (ev = []) => ({ protocol: "dyoe-attestation-v1", evidence: ev, expires_at: new Date(Date.now() + 600_000).toISOString(), signature: "0xtest" });
  return async (url) => { const u = new URL(url);
    if (u.pathname === "/verify") return Response.json({ target: u.searchParams.get("target"), verdict, trust_score: 80, red_flags: verdict === "avoid" ? ["brand_impersonation"] : [], attestation: att() });
    const w = u.searchParams.get("wallet"), a = parseFloat(u.searchParams.get("amount"));
    return Response.json({ decision: tx, amount: a, wallet: { target: w, verdict: "safe" }, reasons: tx === "stop" ? ["payee wallet is OFAC-sanctioned"] : [], attestation: att([`decision=${tx}`, `wallet=${w}:safe`, `amount=${a}`]) }); };
}
const wp = new ViemWalletProvider(createWalletClient({ account: privateKeyToAccount(generatePrivateKey()), chain: base, transport: vhttp("http://127.0.0.1:1") }));
async function run(label, guardOpts, expectPaid) {
  const p = G.guardAgentKitX402Provider(x402ActionProvider(), G.createGuard(guardOpts));
  const before = signedHits;
  const out = JSON.parse(await p.makeHttpRequestWithX402(wp, { url: `http://localhost:${port}/data`, method: "GET" }));
  const paid = signedHits > before;
  const pass = paid === expectPaid;
  console.log(`${pass ? "PASS" : "FAIL"}  ${label}: signed=${paid}  ->  ${out.success ? "success" : (out.message + " " + (out.details || out.error || "")).slice(0, 160)}`);
  return pass;
}
let all = true;
all &= await run("safe seller, $0.05", { dyoeFetch: dyoe("safe") }, true);
all &= await run("phishing seller (/verify avoid)", { dyoeFetch: dyoe("avoid") }, false);
all &= await run("DYOE down, $0.05 (fail closed)", { dyoeFetch: async () => { throw new Error("down"); } }, false);
amount = "1000000";
all &= await run("safe payee $1.00 (/verify + /transaction proceed)", { dyoeFetch: dyoe("safe") }, true);
all &= await run("sanctioned payee $1.00 (/transaction stop)", { dyoeFetch: dyoe("safe", "stop") }, false);
all &= await run("$1.00 over maxPaymentUsd $0.50", { dyoeFetch: dyoe("safe"), maxPaymentUsd: 0.5 }, false);
all &= await run("$1.00 caution, allowReview off", { dyoeFetch: dyoe("safe", "caution") }, false);
srv.close();
console.log(all ? "\nALL PASS against real AgentKit 0.10.4" : "\nFAILURES");
process.exit(all ? 0 : 1);
