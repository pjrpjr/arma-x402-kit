# arma-x402-kit

![arma-x402-kit banner](assets/cover.png)

**Catch all 12 silent x402 v2, Coinbase CDP Bazaar, and EIP-3009 traps before autonomous agents drop your API.**

- **Live Free Web Auditor & Auto-Fixer:** https://arma-x402-audit.fastmesh.dev
- **Live x402 v2 Paid Batch Endpoint ($0.01 Base USDC via PayAI):** `POST https://arma-x402-audit.fastmesh.dev/api/v1/deep-audit`
- **Open-Source MIT CLI (this repo):** zero dependencies, runs cleanly under `python3 -I`
- **Production Multi-Runtime Pro Kit ($9, one-time):** https://panjinrun.gumroad.com/l/arma-x402-kit

---

## Why x402 v2 Endpoints Silently Fail Bazaar & Facilitators

| Rule | Trap | Impact |
|---|---|---|
| `X402-01` | Unpaid probe returns HTTP `200` / `404` / `5xx` | Free data leak or CDN cache bypass |
| `X402-02` | Missing or invalid base64 `PAYMENT-REQUIRED` header | v2 SDKs & Bazaar indexers drop the route |
| `X402-03` | Missing top-level `x402Version` or header/body desync | Facilitators return HTTP `400` |
| `X402-04` | Legacy `"base"` inside v2 instead of CAIP-2 `"eip155:8453"` | Clients fail chain matching |
| `X402-05` | Placeholder or burn `payTo` address | Funds lost or rejected |
| `X402-06` | EIP-712 `extra.name: "USDC"` / `version: "1"` on Base USDC | Silent `invalid_signature`! Must be `"USD Coin"` / `"2"` |
| `X402-07` | Decimal string `"0.01"` or 18-dec value on 6-dec USDC | `INVALID_INPUT` or billion-dollar quote |
| `X402-08` | Python `bytes` repr nonce (`b'...'`) or bad `maxTimeoutSeconds` | Signature rejection / replay window risk |
| `X402-09` | Missing `extensions.bazaar` Draft 2020-12 JSON Schema | Invisible to autonomous agent discovery |
| `X402-10` | Missing `Cache-Control: no-store` on 402 responses | Stale challenges or leaked paid responses |
| `X402-11` | Missing CORS `Access-Control-Expose-Headers` | Browser agents cannot read payment headers |
| `X402-12` | Missing `/.well-known/x402.json` or HTTPS `resource.url` | Crawlers & registries skip your service |

## Quickstart (Zero Dependencies, `python3 -I` Safe)

```bash
# Audit a live public HTTPS endpoint (SSRF-guarded)
python3 -I cli/x402_audit.py --url https://api.example.com/v1/sentiment

# Audit a raw base64 PAYMENT-REQUIRED header
python3 -I cli/x402_audit.py --header "$PAYMENT_REQUIRED_B64"

# Audit a local JSON challenge and emit remediated x402 v2 JSON
python3 -I cli/x402_audit.py --file examples/broken-cdp-eip712.json --fix

# Strict CI gate (exit 1 if any CRITICAL finding)
python3 -I cli/x402_audit.py --file examples/valid-bazaar-v2.json --strict
```

Run the unit tests:

```bash
python3 -I -m unittest discover -s tests -v
```

## HTTP API (Live Free Edge Worker)

```bash
# GET live endpoint probe
curl "https://arma-x402-audit.fastmesh.dev/api/audit?url=https://api.example.com/paid"

# POST inline challenge JSON
curl -X POST https://arma-x402-audit.fastmesh.dev/api/audit \
  -H "Content-Type: application/json" \
  -d '{"payload":{"accepts":[{"scheme":"exact","network":"base","maxAmountRequired":"0.01"}]}}'
```

## Canonical Header-vs-Body CI Check (v1.1.0)

Prevent silent header/body version splits (and check `CF-Cache-Status`, `Age`, and `Allow` on `404`/`405` before flagging endpoints down — credit to `@obsidianstudio` on Dev.to):

```python
import base64, json

hdr = json.loads(base64.b64decode(resp.headers["PAYMENT-REQUIRED"]))
body = resp.json()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"))
assert canon(hdr) == canon(body), f"x402 header/body drift:\n{canon(hdr)}\n{canon(body)}"
assert resp.headers.get("CF-Cache-Status", "").upper() not in ("HIT", "STALE", "REVALIDATED")
assert int(resp.headers.get("Age", "0") or 0) == 0
```

## Hosted Streamable HTTP MCP Server (`/mcp`)

Point any MCP client (Claude Code, Codex, Cursor) at **`https://arma-x402-audit.fastmesh.dev/mcp`** (official registry: `io.github.pjrpjr/arma-x402-audit`):
- `audit_x402_endpoint` (free) — live 12-rule probe + multi-`accepts[]` summary
- `audit_x402_payload` (free) — offline base64 header / JSON audit
- `get_x402_fix_snippets` (free) — canonical JSON diff, `CF-Cache-Status`, and `OPTIONS`/`Allow` CI snippets
- `deep_audit_x402_batch` (`$0.01` Base USDC via x402 v2) — batch audit up to 5 endpoints

## Pro Kit ($9, One-Time)

Need production-hardened drop-in code instead of wiring middleware and replay stores by hand?

**[Get `arma-x402-kit` Pro ($9 on Gumroad)](https://panjinrun.gumroad.com/l/arma-x402-kit)** includes:
- **Cloudflare Worker middleware** (zero-dep Web Crypto, dual v1+v2 headers, `extensions.bazaar`, KV/Durable-Object replay guard)
- **FastAPI / Starlette middleware** + WAL-safe **SQLite replay store** + **EIP-3009 verifier** (auto-casts `bytes -> 0x hex`, validates Base/Polygon/Arbitrum/BSC decimals & EIP-712 domains)
- **Express & Hono middlewares** (zero-dep ESM, works on Node/Bun/Deno/CF Workers)
- **`generate_bazaar.py`** generator for `/.well-known/x402.json`, `extensions.bazaar`, and `llms.txt`
- **`verify_x402_receipt.py`** (`python3 -I` isolated receipt & live endpoint auditor)
- **25 regression test vectors** covering every real x402 v1/v2, Bazaar, and EIP-3009 failure mode
- Step-by-step **CDP Bazaar / PayAI / x402scan / awesome-x402** listing checklist

*Refund policy: 14-day no-questions-asked refund if the kit does not run as documented.*

## License

This repository (`cli/`, `worker/`, `examples/`, `tests/`) is released under the **MIT License**.
