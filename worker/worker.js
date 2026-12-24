// arma-x402-audit — Cloudflare Worker (ES Module, zero external deps)
// Live free x402 v2 & Bazaar Readiness Auditor + Auto-Fixer + optional live x402 v2 paid route.
// MIT core: https://github.com/pjrpjr/arma-x402-kit
// Pro Kit ($9): https://panjinrun.gumroad.com/l/arma-x402-kit

const VERSION = "1.1.0";
const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const DEFAULT_PAY_TO = "0xABC09A1A1735Bad229e4A3d8032B1B1267C058c2";
const GUMROAD_URL = "https://panjinrun.gumroad.com/l/arma-x402-kit";
const GITHUB_URL = "https://github.com/pjrpjr/arma-x402-kit";

const KNOWN_USDC = {
  "eip155:8453": { name: "USD Coin", version: "2", decimals: 6, address: BASE_USDC.toLowerCase(), label: "Base Mainnet" },
  "eip155:84532": { name: "USDC", version: "2", decimals: 6, address: "0x036cbd53842c5426634e7929541ec2318f3dcf7e", label: "Base Sepolia" },
  "eip155:137": { name: "USD Coin", version: "2", decimals: 6, address: "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", label: "Polygon" },
  "eip155:42161": { name: "USD Coin", version: "2", decimals: 6, address: "0xaf88d065e77c8cc2239327c5edb3a432268e5831", label: "Arbitrum One" },
  "eip155:56": { name: "USD Coin", version: "2", decimals: 18, address: "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d", label: "BNB Smart Chain" },
};

const LEGACY_NET = {
  base: "eip155:8453",
  "base-sepolia": "eip155:84532",
  polygon: "eip155:137",
  arbitrum: "eip155:42161",
  avalanche: "eip155:43114",
  bsc: "eip155:56",
  solana: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
};

const EVM_RE = /^0x[0-9a-fA-F]{40}$/;
const SOL_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const HEX_NONCE_RE = /^0x[0-9a-fA-F]{16,128}$/;
const CAIP2_RE = /^[a-z0-9-]+:[A-Za-z0-9_-]+$/;
const BURN_SET = new Set([
  "0x0000000000000000000000000000000000000000",
  "0xdead000000000000000000000000000000000000",
]);

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-REQUIRED, X-PAYMENT-RESPONSE",
    ...extra,
  };
}

function jsonResp(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: corsHeaders({
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    }),
  });
}

function b64EncodeJson(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64DecodeJson(str) {
  try {
    const clean = str.trim().replace(/-/g, "+").replace(/_/g, "/");
    const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const parsed = JSON.parse(new TextDecoder().decode(bytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { data: null, error: "Decoded challenge must be a JSON object." };
    }
    return { data: parsed, error: null };
  } catch (err) {
    return { data: null, error: `Base64/JSON decode failed: ${err.message}` };
  }
}

function isBlockedHost(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Invalid URL." };
  }
  if (u.protocol !== "https:") return { ok: false, error: "Only https:// URLs are permitted." };
  const h = u.hostname.toLowerCase();
  if (!h || h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".localhost")) {
    return { ok: false, error: `Blocked local/private host: ${h}` };
  }
  if (/^\[/.test(h) || h.includes(":")) return { ok: false, error: "IPv6 literal targets are blocked." };
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (
      a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    ) {
      return { ok: false, error: `Blocked private IP literal: ${h}` };
    }
  }
  return { ok: true, url: u.toString(), origin: u.origin };
}

function normNet(net) {
  if (typeof net !== "string") return "";
  return LEGACY_NET[net.trim().toLowerCase()] || net.trim();
}

function finding(id, severity, title, detail, fix = "") {
  return { id, severity, title, detail, fix };
}

function buildFix(payload, targetUrl) {
  const fixed = payload && typeof payload === "object" ? JSON.parse(JSON.stringify(payload)) : {};
  fixed.x402Version = 2;
  fixed.error = fixed.error || "Payment Required";
  fixed.resource = fixed.resource && typeof fixed.resource === "object" ? fixed.resource : {};
  fixed.resource.url = fixed.resource.url || targetUrl || "https://api.example.com/v1/endpoint";
  fixed.resource.description = fixed.resource.description || "Pay-per-call HTTP API secured by x402 v2.";
  fixed.resource.mimeType = fixed.resource.mimeType || "application/json";

  const srcAccepts = Array.isArray(fixed.accepts) && fixed.accepts.length ? fixed.accepts : [{}];
  fixed.accepts = srcAccepts.map((entry) => {
    const item = entry && typeof entry === "object" ? { ...entry } : {};
    item.scheme = item.scheme || "exact";
    const caip = normNet(item.network || "eip155:8453") || "eip155:8453";
    item.network = caip;
    let rawAmt = item.amount !== undefined ? item.amount : item.maxAmountRequired;
    delete item.maxAmountRequired;
    const known = KNOWN_USDC[caip];
    const dec = known ? known.decimals : 6;
    if (rawAmt === undefined || rawAmt === null || rawAmt === "") {
      item.amount = String(10 ** (dec - 2));
    } else if (String(rawAmt).includes(".")) {
      const v = Number(rawAmt);
      item.amount = Number.isFinite(v) && v > 0 ? String(Math.round(v * 10 ** dec)) : String(10 ** (dec - 2));
    } else {
      item.amount = String(rawAmt);
    }
    item.asset = known
      ? (caip === "eip155:8453" ? BASE_USDC : (item.asset || known.address))
      : (item.asset || BASE_USDC);
    const pt = String(item.payTo || "").trim();
    if (!pt || BURN_SET.has(pt.toLowerCase()) || (!EVM_RE.test(pt) && !SOL_RE.test(pt))) {
      item.payTo = "0xYOUR_BASE_USDC_RECEIVING_ADDRESS";
    }
    if (!Number.isInteger(item.maxTimeoutSeconds) || item.maxTimeoutSeconds < 10 || item.maxTimeoutSeconds > 3600) {
      item.maxTimeoutSeconds = 300;
    }
    const extra = item.extra && typeof item.extra === "object" ? { ...item.extra } : {};
    if (known) {
      extra.name = known.name;
      extra.version = known.version;
    } else {
      extra.name = extra.name || "USD Coin";
      extra.version = extra.version || "2";
    }
    if (extra.nonce !== undefined && (typeof extra.nonce !== "string" || extra.nonce.startsWith("b'") || extra.nonce.startsWith('b"') || !HEX_NONCE_RE.test(extra.nonce))) {
      delete extra.nonce;
    }
    item.extra = extra;
    return item;
  });

  const ext = fixed.extensions && typeof fixed.extensions === "object" ? fixed.extensions : {};
  if (!ext.bazaar || typeof ext.bazaar !== "object") {
    ext.bazaar = {
      info: {
        input: { type: "http", method: "GET", queryParams: { example: "value" } },
        output: { type: "json", example: { ok: true } },
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { const: "http" },
              method: { enum: ["GET", "POST"] },
            },
            required: ["type", "method"],
          },
        },
        required: ["input"],
      },
    };
  }
  fixed.extensions = ext;
  return fixed;
}

function runAudit({ payload, httpStatus = null, headers = {}, headerPayload = null, headerError = null, wellKnown = null, url = "" }) {
  const f = [];
  const live = httpStatus !== null;
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) h[k.toLowerCase()] = v;

  if (live) {
    if (httpStatus === 402) f.push(finding("X402-01", "PASS", "Returns HTTP 402 on unpaid probe", "Unauthenticated request properly gated with 402."));
    else if (httpStatus === 200) f.push(finding("X402-01", "CRITICAL", "Free-leak / cache bypass (HTTP 200)", "Unpaid request returned 200 OK instead of 402.", "Run paywall middleware before handlers and set Cache-Control: no-store."));
    else if (httpStatus === 404 || httpStatus === 405) {
      const allow = h["allow"] ? ` (Allow: ${h["allow"]})` : "";
      const methodHint = h["allow"] && !h["allow"].toUpperCase().includes("GET")
        ? `Server returned ${httpStatus}${allow} — this route likely requires another HTTP method (e.g. POST) rather than GET.`
        : `Expected 402 Payment Required, got ${httpStatus}${allow}. Check route path or probe with OPTIONS/POST.`;
      f.push(finding("X402-01", "CRITICAL", `Unexpected HTTP ${httpStatus}${allow}`, methodHint, "Verify HTTP method via Allow/OPTIONS before marking route down, or return 402 on unpaid requests."));
    } else f.push(finding("X402-01", "CRITICAL", `Unexpected HTTP ${httpStatus}`, `Expected 402 Payment Required, got ${httpStatus}.`, "Return HTTP 402 with PAYMENT-REQUIRED base64 header."));
  } else {
    f.push(finding("X402-01", "PASS", "Payload audit mode", "Live HTTP 402 check skipped (paste mode)."));
  }

  if (live) {
    if (h["payment-required"] && headerPayload) f.push(finding("X402-02", "PASS", "Valid base64 PAYMENT-REQUIRED header", "v2 header decoded cleanly."));
    else if (h["payment-required"] && headerError) f.push(finding("X402-02", "CRITICAL", "Malformed PAYMENT-REQUIRED header", headerError, "Base64-encode the exact x402 v2 JSON payload."));
    else if (h["x-payment-required"]) f.push(finding("X402-02", "WARN", "Legacy v1 X-PAYMENT-REQUIRED only", "Missing v2 PAYMENT-REQUIRED header.", "Emit v2 PAYMENT-REQUIRED base64 header."));
    else f.push(finding("X402-02", "CRITICAL", "Missing PAYMENT-REQUIRED header", "v2 SDKs and Bazaar indexers require PAYMENT-REQUIRED.", "Add base64 PAYMENT-REQUIRED header alongside JSON body."));
  } else {
    f.push(finding("X402-02", "PASS", "Header check skipped", "Use Live URL mode to test response headers."));
  }

  const active = headerPayload || payload;
  if (!active || typeof active !== "object") {
    f.push(finding("X402-03", "CRITICAL", "No decodable x402 JSON challenge", "Could not parse a challenge object from header or body.", "Return valid x402 v2 JSON challenge."));
    return summarize(f, buildFix(null, url), url);
  }

  const ver = active.x402Version;
  const hdrVer = headerPayload ? headerPayload.x402Version : undefined;
  const bodyVer = payload && typeof payload === "object" ? payload.x402Version : undefined;
  const bodyAccepts = payload && typeof payload === "object" && Array.isArray(payload.accepts) ? payload.accepts : null;
  const hdrAccepts = headerPayload && Array.isArray(headerPayload.accepts) ? headerPayload.accepts : [];
  if (headerPayload && payload && typeof payload === "object" && bodyVer !== undefined && bodyVer !== hdrVer) {
    f.push(finding("X402-03", "CRITICAL", "Header/body version split", `PAYMENT-REQUIRED header declares x402Version=${hdrVer} while JSON body declares x402Version=${bodyVer}.`, "Serialize one canonical challenge object to both header and body."));
  } else if (headerPayload && bodyAccepts && bodyAccepts.length !== hdrAccepts.length) {
    f.push(finding("X402-03", "CRITICAL", "Header/body accepts[] desynchronization", `Header has ${hdrAccepts.length} accepts[] entries while body has ${bodyAccepts.length}.`, "Serialize one canonical challenge object to both header and body."));
  } else if (headerPayload && payload && typeof payload === "object" && bodyVer === undefined && bodyAccepts === null && hdrVer === 2) {
    f.push(finding("X402-03", "WARN", "Header-authoritative v2 (body omits x402Version)", "Allowed in strict v2, but may break legacy/body-fallback clients.", "Mirror the challenge JSON in the 402 response body for maximum compatibility."));
  } else if (ver === 2) {
    f.push(finding("X402-03", "PASS", "x402Version is 2", "Matches current v2 specification."));
  } else if (ver === 1) {
    f.push(finding("X402-03", "WARN", "Legacy x402Version=1", "Upgrade to v2 for CAIP-2 networks and extensions.bazaar.", "Set x402Version: 2."));
  } else {
    f.push(finding("X402-03", "CRITICAL", "Missing top-level x402Version", `Got ${JSON.stringify(ver)}. Facilitators return HTTP 400 when omitted.`, "Add \"x402Version\": 2 at root."));
  }

  const accepts = active.accepts;
  if (!Array.isArray(accepts) || accepts.length === 0) {
    f.push(finding("X402-04", "CRITICAL", "Missing or empty accepts[]", "Challenge must list at least one payment option.", "Add accepts[0] with scheme, network, amount, asset, payTo, extra."));
    return summarize(f, buildFix(active, url), url);
  }

  const a0 = accepts[0] && typeof accepts[0] === "object" ? accepts[0] : {};
  const net = a0.network;
  const nnet = normNet(net);
  const amtKey = a0.amount !== undefined ? "amount" : (a0.maxAmountRequired !== undefined ? "maxAmountRequired" : "");
  const missing = ["scheme", "network", "asset", "payTo"].filter((k) => !a0[k]);
  if (!amtKey) missing.push("amount");
  if (missing.length) {
    f.push(finding("X402-04", "CRITICAL", "Missing accepts[0] fields", `Missing: ${missing.join(", ")}`, "Populate all required fields in accepts[0]."));
  } else if (ver === 2 && !CAIP2_RE.test(String(net))) {
    f.push(finding("X402-04", "CRITICAL", `Non-CAIP-2 network: ${net}`, "v2 requires CAIP-2 (e.g. eip155:8453).", `Change network to "${nnet || "eip155:8453"}".`));
  } else if (ver === 2 && a0.maxAmountRequired !== undefined && a0.amount === undefined) {
    f.push(finding("X402-04", "WARN", "v1 maxAmountRequired inside v2", "v2 standardizes on 'amount'.", "Rename maxAmountRequired -> amount."));
  } else {
    f.push(finding("X402-04", "PASS", `accepts[0] valid (${net})`, "Required fields & network format verified."));
  }

  const pt = String(a0.payTo || "").trim();
  if (!pt) f.push(finding("X402-05", "CRITICAL", "Missing payTo", "No recipient wallet configured.", "Set payTo to a controlled wallet."));
  else if (BURN_SET.has(pt.toLowerCase()) || pt.toLowerCase().includes("your")) f.push(finding("X402-05", "CRITICAL", `Placeholder/burn payTo: ${pt}`, "Funds would be burned or rejected.", "Set your real Base EVM (0x...) or Solana wallet."));
  else if (EVM_RE.test(pt) || SOL_RE.test(pt)) f.push(finding("X402-05", "PASS", "payTo address valid", `${pt.slice(0, 10)}...${pt.slice(-4)}`));
  else f.push(finding("X402-05", "CRITICAL", `Invalid payTo format: ${pt}`, "Expected EVM 0x40-hex or Solana base58.", "Fix wallet address formatting."));

  const acceptsSummary = accepts.map((entry, idx) => {
    const item = entry && typeof entry === "object" ? entry : {};
    const enet = normNet(item.network);
    const easset = String(item.asset || "").trim();
    const eextra = item.extra && typeof item.extra === "object" ? item.extra : {};
    const eknown = KNOWN_USDC[enet];
    if (eknown && easset.toLowerCase() === eknown.address) {
      const okDomain = eextra.name === eknown.name && String(eextra.version) === eknown.version;
      return {
        index: idx,
        network: String(item.network || ""),
        asset: easset,
        asset_label: `${eknown.label} USDC`,
        status: okDomain ? "valid_usdc" : "eip712_mismatch",
        note: okDomain
          ? `extra.name="${eextra.name}", version="${eextra.version}"`
          : `Expected name="${eknown.name}", version="${eknown.version}"; got name=${JSON.stringify(eextra.name)}, version=${JSON.stringify(eextra.version)}`,
      };
    }
    const label = eextra.name ? String(eextra.name) : (enet.startsWith("solana:") ? "Solana asset" : "alt-asset/chain");
    return {
      index: idx,
      network: String(item.network || ""),
      asset: easset,
      asset_label: label,
      status: "alt_asset_ok",
      note: "Non-registry or alt-chain entry respected without false-positive USDC EIP-712 failure.",
    };
  });

  const badUsdc = acceptsSummary.filter((s) => s.status === "eip712_mismatch");
  const goodUsdc = acceptsSummary.filter((s) => s.status === "valid_usdc");
  const altEntries = acceptsSummary.filter((s) => s.status === "alt_asset_ok");

  const asset = String(a0.asset || "").trim();
  const extra = a0.extra && typeof a0.extra === "object" ? a0.extra : {};
  const known = KNOWN_USDC[nnet];
  if (badUsdc.length > 0) {
    const firstBad = badUsdc[0];
    f.push(finding("X402-06", "CRITICAL", `EIP-712 domain mismatch on ${badUsdc.length} known USDC entry(s)`, `accepts[${firstBad.index}] (${firstBad.asset_label}): ${firstBad.note}`, `Set extra: { name: "USD Coin", version: "2" } for Base/Polygon/Arbitrum/BSC mainnet USDC.`));
  } else if (goodUsdc.length > 0) {
    const altNote = altEntries.length ? `; ${altEntries.length} alt-asset/chain entry(s) respected without false positive` : "";
    f.push(finding("X402-06", "PASS", `EIP-712 domain matches across ${acceptsSummary.length} accepts[] entry(s)`, `${goodUsdc[0].asset_label} verified (${goodUsdc[0].note})${altNote}.`));
  } else if (asset.startsWith("0x") && (!extra.name || !extra.version)) {
    f.push(finding("X402-06", "WARN", "Missing EIP-712 extra.name/version", "EIP-3009 signing needs exact token domain metadata.", "Add extra.name and extra.version."));
  } else {
    f.push(finding("X402-06", "PASS", "EIP-712 domain check passed", `Checked ${acceptsSummary.length} accepts[] entry(s); no known USDC domain mismatch.`));
  }

  const rawAmt = amtKey ? a0[amtKey] : undefined;
  const amtStr = rawAmt !== undefined && rawAmt !== null ? String(rawAmt) : "";
  if (!amtStr) f.push(finding("X402-07", "CRITICAL", "Missing amount", "Provide atomic units string.", "Use '10000' for $0.01 Base USDC."));
  else if (amtStr.includes(".")) f.push(finding("X402-07", "CRITICAL", `Decimal string amount: "${amtStr}"`, "Must be integer atomic token units, not dollars.", "Multiply by 10^6 for Base USDC (e.g. $0.01 -> '10000')."));
  else if (!/^\d+$/.test(amtStr) || BigInt(amtStr) <= 0n) f.push(finding("X402-07", "CRITICAL", `Invalid atomic amount: "${amtStr}"`, "Must be a positive integer string.", "Use integer atomic units."));
  else if (known && known.decimals === 6 && BigInt(amtStr) >= 1000000000000000n) f.push(finding("X402-07", "CRITICAL", "18-decimal error on 6-decimal USDC", `${known.label} USDC uses 6 decimals, not 18!`, "Divide by 10^12 (e.g. '10000' = $0.01)."));
  else {
    const usd = known ? ` (~$${(Number(amtStr) / 10 ** known.decimals).toPrecision(3)} on ${known.label})` : "";
    f.push(finding("X402-07", "PASS", `Atomic amount valid: ${amtStr}${usd}`, "Positive integer atomic unit string."));
  }

  const nonce = extra.nonce !== undefined ? extra.nonce : a0.nonce;
  const timeout = a0.maxTimeoutSeconds;
  const nIssues = [];
  let nCrit = false;
  if (nonce !== undefined) {
    if (typeof nonce !== "string" || nonce.startsWith("b'") || nonce.startsWith('b"') || !HEX_NONCE_RE.test(nonce)) {
      nCrit = true;
      nIssues.push(`Malformed nonce (${JSON.stringify(nonce)}); CDP/facilitators expect 0x-hex string.`);
    }
  }
  const rawExpiry = extra.expires ?? active.expires ?? extra.validBefore ?? a0.validBefore;
  if (rawExpiry !== undefined && rawExpiry !== null) {
    let expSec = NaN;
    if (typeof rawExpiry === "number" && Number.isFinite(rawExpiry)) {
      expSec = rawExpiry > 1e12 ? rawExpiry / 1000 : rawExpiry;
    } else if (typeof rawExpiry === "string" && /^\d+$/.test(rawExpiry.trim())) {
      const n = Number(rawExpiry.trim());
      expSec = n > 1e12 ? n / 1000 : n;
    } else if (typeof rawExpiry === "string") {
      const ms = Date.parse(rawExpiry);
      if (Number.isFinite(ms)) expSec = ms / 1000;
    }
    const nowSec = Date.now() / 1000;
    if (!Number.isFinite(expSec)) {
      nIssues.push(`Unparseable expiry/validBefore (${JSON.stringify(rawExpiry)}).`);
    } else if (expSec <= nowSec + 10) {
      nCrit = true;
      nIssues.push(`Challenge expires/validBefore (${Math.round(expSec)}) is already expired or <10s away.`);
    } else if (expSec > nowSec + 86400) {
      nIssues.push(`Challenge expiry/validBefore is >24h ahead (${Math.round((expSec - nowSec) / 3600)}h) — tighten replay window.`);
    }
  }
  if (!Number.isInteger(timeout) || timeout < 10 || timeout > 3600) {
    nIssues.push(`maxTimeoutSeconds=${JSON.stringify(timeout)} outside [10, 3600].`);
  }
  if (nIssues.length) f.push(finding("X402-08", nCrit ? "CRITICAL" : "WARN", "Nonce / timeout / expiry issue", nIssues.join(" "), "Cast nonces to 0x hex string, keep validBefore/expires inside [10s, 24h], and set maxTimeoutSeconds: 300."));
  else f.push(finding("X402-08", "PASS", "Nonce, timeout & expiry window valid", `maxTimeoutSeconds=${timeout}`));

  const bazaar = active.extensions && active.extensions.bazaar;
  if (!bazaar || typeof bazaar !== "object") {
    f.push(finding("X402-09", "CRITICAL", "Missing extensions.bazaar schema", "Agents & CDP Bazaar cannot auto-index this route.", "Add extensions.bazaar with info.input, info.output, and Draft 2020-12 JSON Schema."));
  } else {
    const miss = [];
    if (!bazaar.info || typeof bazaar.info.input !== "object") miss.push("info.input");
    if (!bazaar.info || typeof bazaar.info.output !== "object") miss.push("info.output");
    if (!bazaar.schema || bazaar.schema.type !== "object") miss.push("schema");
    if (miss.length) f.push(finding("X402-09", "WARN", "Incomplete extensions.bazaar", `Missing: ${miss.join(", ")}`, "Include info.input, info.output, and JSON Schema object."));
    else f.push(finding("X402-09", "PASS", "extensions.bazaar discovery ready", "info.input, info.output, and schema verified."));
  }

  if (live) {
    const cc = (h["cache-control"] || "").toLowerCase();
    const cfCache = (h["cf-cache-status"] || "").toUpperCase();
    const ageNum = h["age"] !== undefined && /^\d+$/.test(String(h["age"]).trim()) ? Number(h["age"]) : 0;
    if (cfCache === "HIT" || cfCache === "STALE" || cfCache === "REVALIDATED" || ageNum > 0) {
      f.push(finding("X402-10", "CRITICAL", "CDN cache hit on 402 response", `CF-Cache-Status=${cfCache || "(none)"}, Age=${ageNum}, Cache-Control=${h["cache-control"] || "(missing)"}. Cached challenges can serve stale quotes or leak paid 200s.`, "Bypass edge cache and set Cache-Control: no-store on all x402-gated routes."));
    } else if (cc.includes("no-store") || cc.includes("private")) {
      const cfNote = cfCache ? ` (CF-Cache-Status: ${cfCache})` : "";
      f.push(finding("X402-10", "PASS", "Cache-Control & edge cache safe", `Cache-Control: ${h["cache-control"]}${cfNote}`));
    } else {
      f.push(finding("X402-10", "WARN", "Missing Cache-Control: no-store", `Got Cache-Control: ${h["cache-control"] || "(missing)"}${cfCache ? `, CF-Cache-Status: ${cfCache}` : ""}. CDNs could cache 402 or paid responses.`, "Set Cache-Control: no-store on gated routes."));
    }

    const exTokens = new Set((h["access-control-expose-headers"] || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean));
    if ((exTokens.has("payment-required") && exTokens.has("payment-response")) || exTokens.has("*")) {
      f.push(finding("X402-11", "PASS", "CORS exposes x402 v2 headers", h["access-control-expose-headers"]));
    } else if (exTokens.has("payment-required")) {
      f.push(finding("X402-11", "WARN", "CORS missing PAYMENT-RESPONSE in exposed headers", `Got: ${h["access-control-expose-headers"]}. Browser agents cannot read settlement receipt headers.`, "Include both PAYMENT-REQUIRED and PAYMENT-RESPONSE in Access-Control-Expose-Headers."));
    } else {
      f.push(finding("X402-11", "WARN", "CORS does not expose PAYMENT-REQUIRED / PAYMENT-RESPONSE", `Got: ${h["access-control-expose-headers"] || "(missing)"}. Browser agents cannot read x402 v2 headers (substrings like X-PAYMENT-REQUIRED do not match).`, "Set Access-Control-Expose-Headers: PAYMENT-REQUIRED, PAYMENT-RESPONSE."));
    }
  } else {
    f.push(finding("X402-10", "PASS", "Cache-Control check skipped", "Run Live URL mode to inspect HTTP headers."));
    f.push(finding("X402-11", "PASS", "CORS check skipped", "Run Live URL mode to inspect HTTP headers."));
  }

  const resUrl = active.resource && typeof active.resource.url === "string" ? active.resource.url : "";
  const wkCount = wellKnown && Array.isArray(wellKnown.resources) ? wellKnown.resources.length : 0;
  if (live) {
    if (wkCount > 0 && resUrl.startsWith("https://")) f.push(finding("X402-12", "PASS", "/.well-known/x402.json discovered", `${wkCount} resource(s) listed.`));
    else if (wkCount === 0) f.push(finding("X402-12", "WARN", "Missing /.well-known/x402.json manifest", "Directories crawl /.well-known/x402.json for auto-listing.", "Expose /.well-known/x402.json and /llms.txt."));
    else f.push(finding("X402-12", "WARN", "Missing HTTPS resource.url", "Bind challenge canonically to your https:// URL.", "Add resource.url."));
  } else if (resUrl.startsWith("https://")) {
    f.push(finding("X402-12", "PASS", "resource.url uses HTTPS", resUrl));
  } else {
    f.push(finding("X402-12", "WARN", "Missing HTTPS resource.url", "Add canonical https:// resource.url.", "Populate resource.url."));
  }

  return summarize(f, buildFix(active, url), url, acceptsSummary);
}

function summarize(findings, fixed, target, acceptsSummary = []) {
  const counts = { PASS: 0, WARN: 0, CRITICAL: 0 };
  let score = 100;
  for (const item of findings) {
    counts[item.severity] = (counts[item.severity] || 0) + 1;
    if (item.severity === "CRITICAL") score -= 18;
    if (item.severity === "WARN") score -= 6;
  }
  score = Math.max(0, minScore(score));
  return {
    ok: true,
    tool: `arma-x402-audit/${VERSION}`,
    target: target || "inline-payload",
    score,
    grade: score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : "F",
    bazaar_ready: counts.CRITICAL === 0 && score >= 85,
    counts,
    accepts_summary: acceptsSummary,
    findings,
    fixed_challenge: fixed,
    pro_kit_url: GUMROAD_URL,
    github_url: GITHUB_URL,
  };
}

function minScore(score) {
  return Math.min(100, score);
}

async function safeFetch(rawUrl) {
  const check = isBlockedHost(rawUrl);
  if (!check.ok) return { ok: false, error: check.error };
  let cur = check.url;
  for (let hop = 0; hop <= 3; hop++) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 8000);
    let resp;
    try {
      resp = await fetch(cur, {
        method: "GET",
        redirect: "manual",
        signal: ac.signal,
        headers: {
          "User-Agent": `arma-x402-audit/${VERSION}`,
          Accept: "application/json, text/plain, */*",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      return { ok: false, error: `Fetch error: ${err.message}` };
    }
    clearTimeout(timer);
    if (resp.status >= 300 && resp.status < 400 && resp.headers.get("location")) {
      const next = new URL(resp.headers.get("location"), cur).toString();
      const nc = isBlockedHost(next);
      if (!nc.ok) return { ok: false, error: `Redirect blocked: ${nc.error}` };
      cur = nc.url;
      continue;
    }
    const headers = {};
    for (const [k, v] of resp.headers.entries()) headers[k.toLowerCase()] = v;
    const text = (await resp.text()).slice(0, 131072);
    return { ok: true, url: cur, origin: new URL(cur).origin, status: resp.status, headers, body: text };
  }
  return { ok: false, error: "Too many redirects." };
}

function makeDeepAuditChallenge(origin, payTo) {
  return {
    x402Version: 2,
    error: "Payment Required",
    resource: {
      url: `${origin}/api/v1/deep-audit`,
      description: "Batch x402 v2 & Bazaar deep audit + remediated JSON & middleware snippet ($0.01 Base USDC).",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network: "eip155:8453",
        amount: "10000",
        asset: BASE_USDC,
        payTo: payTo || "0x0000000000000000000000000000000000000000",
        maxTimeoutSeconds: 300,
        extra: {
          name: "USD Coin",
          version: "2",
        },
      },
    ],
    extensions: {
      bazaar: {
        info: {
          input: {
            type: "http",
            method: "POST",
            bodyType: "json",
            body: { urls: ["https://api.example.com/paid"] },
          },
          output: {
            type: "json",
            example: {
              ok: true,
              audited: 1,
              results: [{ target: "https://api.example.com/paid", score: 100, bazaar_ready: true }],
            },
          },
        },
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          properties: {
            input: {
              type: "object",
              properties: {
                type: { const: "http" },
                method: { enum: ["POST"] },
                bodyType: { const: "json" },
                body: {
                  type: "object",
                  properties: {
                    urls: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 5 },
                  },
                  required: ["urls"],
                },
              },
              required: ["type", "method", "body"],
            },
          },
          required: ["input"],
        },
      },
    },
  };
}

function wellKnownDoc(origin, env) {
  const payTo = (env.PAY_TO_ADDRESS && EVM_RE.test(env.PAY_TO_ADDRESS)) ? env.PAY_TO_ADDRESS : DEFAULT_PAY_TO;
  return {
    x402Version: 2,
    provider: {
      name: "arma-x402-audit",
      url: origin,
      repository: GITHUB_URL,
      proKit: GUMROAD_URL,
    },
    facilitator: env.FACILITATOR_URL || DEFAULT_FACILITATOR,
    resources: [
      {
        url: `${origin}/api/audit`,
        method: "GET",
        description: "Free x402 v2 & Bazaar readiness audit for one HTTPS endpoint URL or pasted JSON/base64 header (POST).",
        priceUsd: "0",
      },
      {
        url: `${origin}/api/v1/deep-audit`,
        method: "POST",
        description: "Batch deep audit (up to 5 endpoints or payloads) with remediated Bazaar JSON & CF Worker snippet.",
        priceUsd: "0.01",
        network: "eip155:8453",
        asset: BASE_USDC,
        payTo,
        amount: "10000",
        status: "active",
      },
    ],
    mcp: {
      transport: "streamable-http",
      url: `${origin}/mcp`,
      tools: ["audit_x402_endpoint", "audit_x402_payload", "get_x402_fix_snippets", "deep_audit_x402_batch"],
    },
  };
}

function llmsTxt(origin, env) {
  const payTo = (env.PAY_TO_ADDRESS && EVM_RE.test(env.PAY_TO_ADDRESS)) ? env.PAY_TO_ADDRESS : DEFAULT_PAY_TO;
  return `# arma-x402-audit

> Live free x402 v2, PayAI, 402index & Bazaar readiness auditor and auto-fixer. Zero login, zero storage.

## Free Endpoints
- GET ${origin}/api/audit?url=https://YOUR_ENDPOINT — Probes a public HTTPS x402 endpoint (SSRF-guarded) against 12 traps and returns score, findings, and remediated x402 v2 JSON.
- POST ${origin}/api/audit — Body: { "payload": {...} } or { "header": "<base64>" } or { "url": "https://..." }.
- GET ${origin}/.well-known/x402.json — Machine-readable x402 discovery manifest (also at /.well-known/x402).
- POST ${origin}/mcp — Stateless Streamable HTTP MCP server exposing audit_x402_endpoint (free), audit_x402_payload (free), and deep_audit_x402_batch ($0.01 Base USDC via x402 v2).
- GET ${origin}/health — Service health check.

## Paid x402 v2 Endpoint (ACTIVE — $0.01 Base USDC)
- POST ${origin}/api/v1/deep-audit — $0.01 USDC on Base (eip155:8453), payTo ${payTo}, facilitator PayAI. Body: { "urls": ["https://..."] }.

## Links
- Open-source MIT CLI & examples: ${GITHUB_URL}
- Pro Production Kit ($9, CF Worker + FastAPI + Express/Hono + EIP-3009 verifier + replay store + 25 vectors + python3 -I receipt checker): ${GUMROAD_URL}
`;
}

function renderHtml(origin, payToReady) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>arma-x402-audit — Live x402 v2 &amp; Bazaar Readiness Auditor</title>
<meta name="description" content="Catch all 12 silent x402 v2, Coinbase CDP Bazaar, and EIP-3009 traps in seconds and generate copy-paste remediated JSON. Free, zero login.">
<style>
  :root { color-scheme: dark; --bg:#090d14; --panel:#111827; --border:#1f2937; --fg:#e5e7eb; --muted:#9ca3af; --accent:#22d3ee; --ok:#34d399; --warn:#fbbf24; --crit:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:radial-gradient(circle at top,#111d30,#090d14 55%); color:var(--fg); line-height:1.5; }
  .wrap { max-width:960px; margin:0 auto; padding:32px 20px 64px; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px; border-bottom:1px solid var(--border); padding-bottom:20px; margin-bottom:28px; }
  .brand { font-weight:800; font-size:20px; letter-spacing:-0.02em; }
  .brand span { color:var(--accent); }
  .badge { font-size:12px; padding:4px 10px; border-radius:999px; border:1px solid rgba(34,211,238,.4); color:var(--accent); background:rgba(34,211,238,.08); }
  h1 { font-size:clamp(28px,4vw,40px); line-height:1.15; margin:0 0 10px; letter-spacing:-0.03em; }
  .sub { color:var(--muted); margin:0 0 24px; max-width:720px; }
  .tabs { display:flex; gap:8px; margin-bottom:16px; }
  .tab { background:var(--panel); border:1px solid var(--border); color:var(--muted); padding:9px 16px; border-radius:8px; cursor:pointer; font-weight:600; font-size:14px; }
  .tab.active { border-color:var(--accent); color:var(--fg); background:rgba(34,211,238,.12); }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:22px; }
  label { display:block; font-size:13px; color:var(--muted); margin-bottom:6px; font-weight:600; }
  input[type=text], textarea { width:100%; background:#060a10; border:1px solid #334155; border-radius:8px; color:var(--fg); padding:11px 12px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; }
  textarea { min-height:170px; resize:vertical; }
  .row { display:flex; flex-wrap:wrap; gap:10px; margin-top:12px; align-items:center; }
  button.primary { background:var(--accent); color:#041118; border:0; border-radius:8px; padding:10px 18px; font-weight:700; cursor:pointer; font-size:14px; }
  button.secondary { background:transparent; color:var(--fg); border:1px solid #334155; border-radius:8px; padding:9px 14px; cursor:pointer; font-size:13px; }
  .cta-bar { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px; background:linear-gradient(135deg,rgba(34,211,238,.12),rgba(52,211,153,.09)); border:1px solid rgba(34,211,238,.35); border-radius:14px; padding:20px; margin-top:24px; }
  .cta-btn { display:inline-block; background:#34d399; color:#04150e; text-decoration:none; font-weight:800; padding:12px 20px; border-radius:9px; font-size:14px; }
  .score-box { display:flex; flex-wrap:wrap; gap:18px; align-items:center; margin-bottom:16px; padding-bottom:14px; border-bottom:1px solid var(--border); }
  .score-num { font-size:44px; font-weight:900; line-height:1; }
  .pill { font-size:12px; font-weight:700; padding:3px 9px; border-radius:999px; }
  .PASS { background:rgba(52,211,153,.15); color:var(--ok); }
  .WARN { background:rgba(251,191,36,.15); color:var(--warn); }
  .CRITICAL { background:rgba(248,113,113,.15); color:var(--crit); }
  .finding { border-top:1px solid #1e293b; padding:11px 0; }
  .finding-head { display:flex; gap:10px; align-items:center; font-weight:700; font-size:14px; }
  .finding-detail { color:var(--muted); font-size:13px; margin:4px 0 0 2px; }
  .finding-fix { color:var(--accent); font-size:12px; margin:3px 0 0 2px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
  pre { background:#060a10; border:1px solid #1e293b; border-radius:8px; padding:12px; overflow:auto; font-size:12px; max-height:360px; }
  .links a { color:var(--accent); text-decoration:none; margin-left:14px; font-size:14px; }
  .hidden { display:none; }
  footer { color:var(--muted); font-size:12px; margin-top:34px; border-top:1px solid var(--border); padding-top:16px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <span class="brand">arma<span>-x402-</span>audit</span>
      <span class="badge">v${VERSION} · Free · Zero Storage</span>
    </div>
    <nav class="links">
      <a href="${GITHUB_URL}" target="_blank" rel="noopener">GitHub (MIT CLI)</a>
      <a href="/.well-known/x402.json" target="_blank">x402.json</a>
      <a href="/llms.txt" target="_blank">llms.txt</a>
      <a href="${GUMROAD_URL}" target="_blank" rel="noopener">Pro Kit · $9</a>
    </nav>
  </header>

  <h1>Pass 402index, PayAI &amp; Bazaar probes on the first try.</h1>
  <p class="sub">Probe any live HTTPS endpoint or paste a <code>PAYMENT-REQUIRED</code> header / JSON payload. Catches 12 real x402 v2 traps (EIP-712 <code>"USD Coin"</code> v2 mismatch, Python bytes nonces, 6-vs-18 decimals, missing <code>extensions.bazaar</code>, header/body desync, CDN 200 leaks, CORS) and outputs remediated v2 JSON.</p>

  <div class="tabs">
    <button class="tab active" id="tab-url" type="button">Live URL Probe</button>
    <button class="tab" id="tab-paste" type="button">Paste Header / JSON</button>
  </div>

  <div class="card" id="panel-url">
    <label for="url-input">Public HTTPS endpoint URL (SSRF-guarded, unpaid GET)</label>
    <input type="text" id="url-input" placeholder="https://api.example.com/v1/sentiment" value="">
    <div class="row">
      <button class="primary" id="btn-audit-url" type="button">Audit Live Endpoint</button>
      <button class="secondary" id="btn-load-self" type="button">Audit this Worker's /api/v1/deep-audit</button>
    </div>
  </div>

  <div class="card hidden" id="panel-paste">
    <label for="paste-input">Paste raw base64 <code>PAYMENT-REQUIRED</code> header or x402 JSON challenge</label>
    <textarea id="paste-input" placeholder='{"x402Version":2,"accepts":[...]}'></textarea>
    <div class="row">
      <button class="primary" id="btn-audit-paste" type="button">Audit Payload</button>
      <button class="secondary" id="btn-sample-broken" type="button">Load Broken CDP Sample (6 bugs)</button>
      <button class="secondary" id="btn-sample-valid" type="button">Load Valid Bazaar v2 Sample</button>
    </div>
  </div>

  <div class="card hidden" id="results-card">
    <div class="score-box">
      <div class="score-num" id="score-num">—</div>
      <div>
        <div id="score-title" style="font-weight:700;font-size:17px;"></div>
        <div id="score-counts" style="color:var(--muted);font-size:13px;"></div>
      </div>
    </div>
    <div id="findings-list"></div>
    <h3 style="margin:20px 0 8px;font-size:15px;">Auto-Generated Remediated x402 v2 Challenge JSON</h3>
    <button class="secondary" id="btn-copy-fix" type="button" style="margin-bottom:8px;">Copy Fixed JSON</button>
    <pre id="fix-json"></pre>
  </div>

  <div class="cta-bar">
    <div style="max-width:600px;">
      <div style="font-weight:800;font-size:17px;margin-bottom:4px;">Need drop-in production middleware? Grab the $9 Pro Kit.</div>
      <div style="color:var(--muted);font-size:13px;">Tested CF Workers (Web Crypto), FastAPI + SQLite replay store, Express &amp; Hono adapters, EIP-3009 verifier (Base/Polygon/Arbitrum/BSC safe), Bazaar generator, 25 regression vectors, and a <code>python3 -I</code> receipt checker. One-time $9 vs $19–$29 elsewhere.</div>
    </div>
    <a class="cta-btn" href="${GUMROAD_URL}" target="_blank" rel="noopener">Get Pro Kit — $9 →</a>
  </div>

  <footer>
    API: <code>GET ${origin}/api/audit?url=https://...</code> · <code>POST ${origin}/api/audit</code> · x402 v2 paid batch route: <code>POST ${origin}/api/v1/deep-audit</code> (${payToReady ? "active · $0.01 Base USDC" : "route wired · awaiting public receiving wallet"}). Zero server logging or storage.
  </footer>
</div>
<script>
const ORIGIN = ${JSON.stringify(origin)};
const SAMPLE_BROKEN = {
  accepts: [{
    scheme: "exact",
    network: "base",
    maxAmountRequired: "0.01",
    asset: "${BASE_USDC}",
    payTo: "0x0000000000000000000000000000000000000000",
    maxTimeoutSeconds: 5,
    extra: { name: "USDC", version: "1", nonce: "b'\\\\xde\\\\xad\\\\xbe\\\\xef'" }
  }]
};
const SAMPLE_VALID = {
  x402Version: 2,
  error: "Payment Required",
  resource: { url: "https://api.example.com/v1/sentiment", description: "Sentiment scoring", mimeType: "application/json" },
  accepts: [{
    scheme: "exact", network: "eip155:8453", amount: "10000", asset: "${BASE_USDC}",
    payTo: "0x1111111111111111111111111111111111111111", maxTimeoutSeconds: 300,
    extra: { name: "USD Coin", version: "2" }
  }],
  extensions: {
    bazaar: {
      info: { input: { type: "http", method: "POST", bodyType: "json", body: { text: "hello" } }, output: { type: "json", example: { sentiment: "positive", score: 0.9 } } },
      schema: { "$schema": "https://json-schema.org/draft/2020-12/schema", type: "object", properties: { input: { type: "object" } }, required: ["input"] }
    }
  }
};
const el = (id) => document.getElementById(id);
el("tab-url").onclick = () => { el("tab-url").classList.add("active"); el("tab-paste").classList.remove("active"); el("panel-url").classList.remove("hidden"); el("panel-paste").classList.add("hidden"); };
el("tab-paste").onclick = () => { el("tab-paste").classList.add("active"); el("tab-url").classList.remove("active"); el("panel-paste").classList.remove("hidden"); el("panel-url").classList.add("hidden"); };
el("btn-load-self").onclick = () => { el("url-input").value = ORIGIN + "/api/v1/deep-audit"; };
el("btn-sample-broken").onclick = () => { el("paste-input").value = JSON.stringify(SAMPLE_BROKEN, null, 2); };
el("btn-sample-valid").onclick = () => { el("paste-input").value = JSON.stringify(SAMPLE_VALID, null, 2); };

function showResult(data) {
  el("results-card").classList.remove("hidden");
  if (!data.ok) {
    el("score-num").textContent = "ERR";
    el("score-num").style.color = "var(--crit)";
    el("score-title").textContent = data.error || "Audit failed";
    el("score-counts").textContent = "";
    el("findings-list").textContent = "";
    el("fix-json").textContent = "";
    return;
  }
  el("score-num").textContent = String(data.score);
  el("score-num").style.color = data.score >= 85 ? "var(--ok)" : data.score >= 55 ? "var(--warn)" : "var(--crit)";
  el("score-title").textContent = "Grade " + data.grade + " — " + (data.bazaar_ready ? "Bazaar Ready" : "Not Bazaar Ready");
  el("score-counts").textContent = "PASS: " + data.counts.PASS + " · WARN: " + data.counts.WARN + " · CRITICAL: " + data.counts.CRITICAL;
  const list = el("findings-list");
  list.innerHTML = "";
  for (const item of data.findings) {
    const d = document.createElement("div");
    d.className = "finding";
    const h = document.createElement("div");
    h.className = "finding-head";
    const p = document.createElement("span");
    p.className = "pill " + item.severity;
    p.textContent = item.severity;
    const t = document.createElement("span");
    t.textContent = item.id + " · " + item.title;
    h.append(p, t);
    const det = document.createElement("div");
    det.className = "finding-detail";
    det.textContent = item.detail;
    d.append(h, det);
    if (item.fix) {
      const fx = document.createElement("div");
      fx.className = "finding-fix";
      fx.textContent = "Fix: " + item.fix;
      d.append(fx);
    }
    list.append(d);
  }
  el("fix-json").textContent = JSON.stringify(data.fixed_challenge, null, 2);
}

el("btn-audit-url").onclick = async () => {
  const url = el("url-input").value.trim();
  if (!url) return;
  el("results-card").classList.remove("hidden");
  el("score-title").textContent = "Probing...";
  const r = await fetch("/api/audit?url=" + encodeURIComponent(url));
  showResult(await r.json());
};

el("btn-audit-paste").onclick = async () => {
  const raw = el("paste-input").value.trim();
  if (!raw) return;
  const body = raw.startsWith("{") ? { payload: (() => { try { return JSON.parse(raw); } catch { return null; } })(), raw } : { header: raw };
  const r = await fetch("/api/audit", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  showResult(await r.json());
};

el("btn-copy-fix").onclick = async () => {
  const txt = el("fix-json").textContent;
  if (txt && navigator.clipboard) {
    await navigator.clipboard.writeText(txt);
    el("btn-copy-fix").textContent = "Copied!";
    setTimeout(() => { el("btn-copy-fix").textContent = "Copy Fixed JSON"; }, 1200);
  }
};
</script>
</body>
</html>`;
}

async function handleLiveAuditUrl(rawUrl, selfOrigin = "", env = {}) {
  const check = isBlockedHost(rawUrl);
  if (!check.ok) return jsonResp({ ok: false, error: check.error, target: rawUrl }, 400);
  const parsed = new URL(check.url);
  const isSelfHost =
    (selfOrigin && parsed.origin === selfOrigin) ||
    parsed.hostname === "arma-x402-audit.fastmesh.dev" ||
    parsed.hostname === "arma-x402-audit.panjinrun.workers.dev";
  let res;
  let wellKnown = null;
  if (isSelfHost) {
    // Avoid Cloudflare same-zone subrequest 522 loop by auditing the live local handler response.
    const selfResp = parsed.pathname === "/api/v1/deep-audit"
      ? await handleDeepAuditPaid(new Request(parsed.toString(), { method: "GET" }), parsed.origin, env)
      : parsed.pathname === "/health"
        ? jsonResp({ ok: true, service: "arma-x402-audit", version: VERSION })
        : parsed.pathname === "/.well-known/x402.json" || parsed.pathname === "/.well-known/x402"
          ? jsonResp(wellKnownDoc(parsed.origin, env), 200)
          : new Response("Not Found", { status: 404 });
    const sHeaders = {};
    for (const [k, v] of selfResp.headers.entries()) sHeaders[k.toLowerCase()] = v;
    res = { ok: true, url: parsed.toString(), origin: parsed.origin, status: selfResp.status, headers: sHeaders, body: await selfResp.text() };
    wellKnown = wellKnownDoc(parsed.origin, env);
  } else {
    res = await safeFetch(rawUrl);
    if (!res.ok) return jsonResp({ ok: false, error: res.error, target: rawUrl }, 400);
    for (const wkPath of ["/.well-known/x402.json", "/.well-known/x402"]) {
      const wk = await safeFetch(`${res.origin}${wkPath}`);
      if (wk.ok && wk.status === 200) {
        try {
          const p = JSON.parse(wk.body);
          if (p && typeof p === "object" && (Array.isArray(p.resources) || Array.isArray(p.endpoints) || p.x402Version)) {
            wellKnown = p;
            break;
          }
        } catch {}
      }
    }
  }
  let headerPayload = null;
  let headerError = null;
  if (res.headers["payment-required"]) {
    const dec = b64DecodeJson(res.headers["payment-required"]);
    headerPayload = dec.data;
    headerError = dec.error;
  }
  let bodyPayload = null;
  try {
    const p = JSON.parse(res.body);
    if (p && typeof p === "object" && !Array.isArray(p)) bodyPayload = p;
  } catch {}
  const out = runAudit({ payload: bodyPayload, httpStatus: res.status, headers: res.headers, headerPayload, headerError, wellKnown, url: res.url });
  out.http_status = res.status;
  out.well_known_found = Boolean(wellKnown);
  if (isSelfHost) out.audit_mode = "local_self_short_circuit";
  return jsonResp(out, 200);
}

async function handleDeepAuditPaid(request, origin, env) {
  const payTo = (env.PAY_TO_ADDRESS && EVM_RE.test(env.PAY_TO_ADDRESS)) ? env.PAY_TO_ADDRESS : DEFAULT_PAY_TO;
  const facilitator = (env.FACILITATOR_URL || DEFAULT_FACILITATOR).replace(/\/$/, "");
  const challenge = makeDeepAuditChallenge(origin, payTo);
  const chalB64 = b64EncodeJson(challenge);
  const hdrs = { "PAYMENT-REQUIRED": chalB64, "X-PAYMENT-REQUIRED": chalB64 };

  const sig = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
  if (!sig) {
    return jsonResp(challenge, 402, hdrs);
  }

  const decoded = b64DecodeJson(sig);
  if (!decoded.data) {
    return jsonResp({ ok: false, error: `Invalid PAYMENT-SIGNATURE: ${decoded.error}` }, 402, hdrs);
  }

  // Delegate cryptographic EIP-3009 verification & settlement to facilitator (no private keys in Worker!)
  const reqPayload = {
    x402Version: decoded.data.x402Version || 2,
    paymentPayload: decoded.data,
    paymentRequirements: challenge.accepts[0],
  };
  let settleResp;
  try {
    const vRes = await fetch(`${facilitator}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload),
    });
    const vJson = await vRes.json();
    if (!vRes.ok || !vJson.isValid) {
      return jsonResp({ ok: false, error: "Payment verification failed", detail: vJson }, 402, hdrs);
    }
    const sRes = await fetch(`${facilitator}/settle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload),
    });
    settleResp = await sRes.json();
    if (!sRes.ok || !settleResp.success) {
      return jsonResp({ ok: false, error: "Payment settlement failed", detail: settleResp }, 402, hdrs);
    }
  } catch (err) {
    return jsonResp({ ok: false, error: `Facilitator error: ${err.message}` }, 502);
  }

  let body = {};
  try { body = await request.json(); } catch {}
  const urls = Array.isArray(body.urls) ? body.urls.slice(0, 5) : [];
  const results = [];
  for (const u of urls) {
    if (typeof u === "string") {
      const r = await handleLiveAuditUrl(u);
      results.push(await r.json());
    }
  }
  const receiptB64 = b64EncodeJson(settleResp);
  return jsonResp(
    { ok: true, audited: results.length, settlement: settleResp, results, pro_kit_url: GUMROAD_URL },
    200,
    { "PAYMENT-RESPONSE": receiptB64, "X-PAYMENT-RESPONSE": receiptB64 }
  );
}

const MCP_TOOLS = [
  {
    name: "audit_x402_endpoint",
    description: "Probe a live public HTTPS x402 v1/v2 endpoint (SSRF-guarded, unpaid GET) against 12 PayAI, 402index & Coinbase CDP Bazaar readiness rules and return score, findings, and remediated x402 v2 JSON.",
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Public https:// x402 endpoint URL to audit." } },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "audit_x402_payload",
    description: "Audit a base64 PAYMENT-REQUIRED header or raw x402 v1/v2 JSON challenge object offline against 12 rules (EIP-712 USD Coin v2, Python bytes nonce, 6-vs-18 decimals, extensions.bazaar) and return remediated JSON.",
    inputSchema: {
      type: "object",
      properties: {
        header: { type: "string", description: "Raw base64 PAYMENT-REQUIRED header value." },
        payload: { type: "object", description: "Decoded x402 JSON challenge object." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "get_x402_fix_snippets",
    description: "Return copy-paste CI snippets for canonical header-vs-body JSON diff verification, CF-Cache-Status / Cache-Control: no-store safety, Allow/OPTIONS method checking, and Base USDC EIP-712 domain config.",
    inputSchema: {
      type: "object",
      properties: {
        runtime: { type: "string", enum: ["all", "python", "js"], description: "Filter snippet runtime (default: all)." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "deep_audit_x402_batch",
    description: "Batch-audit up to 5 public HTTPS x402 endpoints in one call with remediated JSON challenges. Paid x402 v2 tool ($0.01 USDC on Base eip155:8453 via PayAI); unpaid calls return HTTP 402 with PAYMENT-REQUIRED header.",
    inputSchema: {
      type: "object",
      properties: {
        urls: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 5, description: "Up to 5 public https:// x402 endpoint URLs." },
      },
      required: ["urls"],
      additionalProperties: false,
    },
  },
];

async function handleMcpRpc(msg, origin, env, requestHeaders = null) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return { jsonrpc: "2.0", id: msg?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
  }
  const { id, method, params = {} } = msg;
  if (method === "notifications/initialized" || method.startsWith("notifications/")) return null;
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: typeof params.protocolVersion === "string" ? params.protocolVersion : "2025-03-26",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "arma-x402-audit", version: VERSION },
      },
    };
  }
  if (method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  if (method === "tools/call") {
    const name = params.name;
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    try {
      let data;
      if (name === "audit_x402_endpoint") {
        if (typeof args.url !== "string" || !args.url.trim()) {
          return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: "Missing required argument: url" }] } };
        }
        const resp = await handleLiveAuditUrl(args.url.trim(), origin, env);
        data = await resp.json();
      } else if (name === "audit_x402_payload") {
        if (typeof args.header === "string" && args.header.trim()) {
          const dec = b64DecodeJson(args.header);
          if (!dec.data) {
            return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: dec.error }] } };
          }
          data = runAudit({ payload: dec.data, headerPayload: dec.data });
        } else if (args.payload && typeof args.payload === "object") {
          data = runAudit({ payload: args.payload });
        } else {
          return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: "Supply either header (base64 string) or payload (JSON object)." }] } };
        }
      } else if (name === "get_x402_fix_snippets") {
        const rt = args.runtime || "all";
        const snippets = {
          ok: true,
          version: VERSION,
          github_url: GITHUB_URL,
          pro_kit_url: GUMROAD_URL,
          paid_batch_endpoint: `${origin}/api/v1/deep-audit`,
          base_usdc_eip712_extra: { name: "USD Coin", version: "2" },
          required_response_headers: {
            "Cache-Control": "no-store",
            "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
          },
        };
        if (rt === "all" || rt === "python") {
          snippets.python_canonical_diff_ci = "import base64, json\nhdr = json.loads(base64.b64decode(resp.headers['PAYMENT-REQUIRED']))\nbody = resp.json()\ncan = lambda o: json.dumps(o, sort_keys=True, separators=(',', ':'))\nassert can(hdr) == can(body), f'Header/body drift:\\n{can(hdr)}\\n{can(body)}'";
        }
        if (rt === "all" || rt === "js") {
          snippets.js_canonical_diff_ci = "const canon = (o) => JSON.stringify(o, Object.keys(o).sort());\nconst hdr = JSON.parse(atob(res.headers.get('PAYMENT-REQUIRED')));\nconst body = await res.json();\nif (hdr.x402Version !== body.x402Version || JSON.stringify(hdr.accepts) !== JSON.stringify(body.accepts)) throw new Error('x402 header/body drift');";
          snippets.cf_cache_and_options_check = "curl -sI -X OPTIONS https://your-api.example.com/paid | grep -iE 'allow:|access-control-expose|cache-control|cf-cache-status|age:'";
        }
        data = snippets;
      } else if (name === "deep_audit_x402_batch") {
        const payTo = (env.PAY_TO_ADDRESS && EVM_RE.test(env.PAY_TO_ADDRESS)) ? env.PAY_TO_ADDRESS : DEFAULT_PAY_TO;
        const challenge = makeDeepAuditChallenge(origin, payTo);
        const chalB64 = b64EncodeJson(challenge);
        const metaSig = params._meta && (params._meta["x402/payment"] || params._meta["payment-signature"]);
        const hdrSig = requestHeaders ? (requestHeaders.get("PAYMENT-SIGNATURE") || requestHeaders.get("X-PAYMENT")) : null;
        const sigRaw = typeof metaSig === "string" ? metaSig : (metaSig && typeof metaSig === "object" ? b64EncodeJson(metaSig) : hdrSig);
        if (!sigRaw) {
          return {
            _httpStatus: 402,
            _headers: { "PAYMENT-REQUIRED": chalB64, "X-PAYMENT-REQUIRED": chalB64 },
            jsonrpc: "2.0",
            id,
            error: { code: -32002, message: "Payment Required: $0.01 USDC on Base (eip155:8453)", data: challenge },
          };
        }
        const fakeReq = new Request(`${origin}/api/v1/deep-audit`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sigRaw },
          body: JSON.stringify({ urls: Array.isArray(args.urls) ? args.urls.slice(0, 5) : [] }),
        });
        const paidResp = await handleDeepAuditPaid(fakeReq, origin, env);
        const paidJson = await paidResp.json();
        if (paidResp.status !== 200) {
          return {
            _httpStatus: paidResp.status,
            _headers: { "PAYMENT-REQUIRED": chalB64, "X-PAYMENT-REQUIRED": chalB64 },
            jsonrpc: "2.0",
            id,
            error: { code: -32002, message: paidJson.error || "Payment verification failed", data: paidJson },
          };
        }
        return {
          _httpStatus: 200,
          _headers: {
            "PAYMENT-RESPONSE": paidResp.headers.get("PAYMENT-RESPONSE") || "",
            "X-PAYMENT-RESPONSE": paidResp.headers.get("X-PAYMENT-RESPONSE") || "",
          },
          jsonrpc: "2.0",
          id,
          result: { isError: false, content: [{ type: "text", text: JSON.stringify(paidJson, null, 2) }], structuredContent: paidJson },
        };
      } else {
        return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: data.ok === false,
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        },
      };
    } catch (err) {
      return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `Tool error: ${err.message}` }] } };
    }
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

async function handleMcpRequest(request, origin, env) {
  if (request.method === "GET") {
    return jsonResp({ ok: true, server: "arma-x402-audit", version: VERSION, transport: "streamable-http", mcp_endpoint: `${origin}/mcp`, tools: MCP_TOOLS.map((t) => t.name) }, 200);
  }
  if (request.method === "DELETE") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  if (request.method !== "POST") {
    return jsonResp({ ok: false, error: "Method not allowed. Use POST JSON-RPC 2.0." }, 405);
  }
  let body;
  try { body = await request.json(); } catch {
    return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  if (Array.isArray(body)) {
    const out = [];
    for (const item of body.slice(0, 10)) {
      const r = await handleMcpRpc(item, origin, env, request.headers);
      if (r) {
        const clean = { ...r };
        delete clean._httpStatus;
        delete clean._headers;
        out.push(clean);
      }
    }
    return out.length ? jsonResp(out, 200) : new Response(null, { status: 202, headers: corsHeaders() });
  }
  const res = await handleMcpRpc(body, origin, env, request.headers);
  if (res === null) return new Response(null, { status: 202, headers: corsHeaders() });
  const httpStatus = res._httpStatus || 200;
  const extraHeaders = res._headers || {};
  const clean = { ...res };
  delete clean._httpStatus;
  delete clean._headers;
  return jsonResp(clean, httpStatus, extraHeaders);
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const origin = url.origin;
    const payTo = (env.PAY_TO_ADDRESS && EVM_RE.test(env.PAY_TO_ADDRESS)) ? env.PAY_TO_ADDRESS : DEFAULT_PAY_TO;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }
    if (url.pathname === "/health") {
      return jsonResp({
        ok: true,
        service: "arma-x402-audit",
        version: VERSION,
        x402_paid_route_active: true,
        pay_to: payTo,
        network: "eip155:8453",
        price_usd: "0.01",
        facilitator: env.FACILITATOR_URL || DEFAULT_FACILITATOR,
      });
    }
    if (url.pathname === "/.well-known/x402.json" || url.pathname === "/.well-known/x402") {
      return jsonResp(wellKnownDoc(origin, env), 200);
    }
    if (url.pathname === "/.well-known/402index-verify.txt") {
      return new Response("86f54eab29faf2c7d476533ff09f5c8eb0322dc1ba965323fd7f58ea5617422e", {
        status: 200,
        headers: corsHeaders({ "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }),
      });
    }
    if (url.pathname === "/llms.txt") {
      return new Response(llmsTxt(origin, env), {
        status: 200,
        headers: corsHeaders({ "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }),
      });
    }
    if (url.pathname === "/api/audit") {
      if (request.method === "GET") {
        const target = url.searchParams.get("url") || "";
        if (!target) return jsonResp({ ok: false, error: "Provide ?url=https://... or POST JSON body." }, 400);
        return handleLiveAuditUrl(target, origin, env);
      }
      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return jsonResp({ ok: false, error: "Invalid JSON body." }, 400); }
        if (typeof body.url === "string" && body.url.trim()) return handleLiveAuditUrl(body.url.trim(), origin, env);
        if (typeof body.header === "string" && body.header.trim()) {
          const dec = b64DecodeJson(body.header);
          if (!dec.data) return jsonResp({ ok: false, error: dec.error }, 400);
          return jsonResp(runAudit({ payload: dec.data, headerPayload: dec.data }), 200);
        }
        if (body.payload && typeof body.payload === "object") {
          return jsonResp(runAudit({ payload: body.payload }), 200);
        }
        return jsonResp({ ok: false, error: "Supply { url }, { header }, or { payload }." }, 400);
      }
      return jsonResp({ ok: false, error: "Method not allowed." }, 405);
    }
    if (url.pathname === "/api/v1/deep-audit") {
      return handleDeepAuditPaid(request, origin, env);
    }
    if (url.pathname === "/mcp") {
      return handleMcpRequest(request, origin, env);
    }
    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(renderHtml(origin, true), {
        status: 200,
        headers: corsHeaders({ "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=60" }),
      });
    }
    return jsonResp({ ok: false, error: "Not found", endpoints: ["/", "/health", "/api/audit", "/api/v1/deep-audit", "/mcp", "/.well-known/x402.json", "/.well-known/x402", "/llms.txt"] }, 404);
  },
};
