#!/usr/bin/env python3
"""
arma-x402-kit | MIT Open-Source x402 v1/v2 & Bazaar Readiness Auditor.

Zero third-party dependencies. Runs cleanly under `python3 -I x402_audit.py`.
Checks 12 real interoperability, cryptographic-domain, replay, caching, CORS,
and Bazaar discovery traps across x402 v1 and v2 challenges.
"""

from __future__ import annotations

import argparse
import base64
import copy
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

VERSION = "1.1.0"

# Known USDC contracts & decimals (atomic units per 1.00 USDC).
KNOWN_USDC_CONTRACTS: Dict[str, Dict[str, Any]] = {
    "eip155:8453": {
        "name": "USD Coin",
        "version": "2",
        "decimals": 6,
        "address": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "label": "Base Mainnet",
    },
    "eip155:84532": {
        "name": "USDC",
        "version": "2",
        "decimals": 6,
        "address": "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
        "label": "Base Sepolia",
    },
    "eip155:137": {
        "name": "USD Coin",
        "version": "2",
        "decimals": 6,
        "address": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
        "label": "Polygon",
    },
    "eip155:42161": {
        "name": "USD Coin",
        "version": "2",
        "decimals": 6,
        "address": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
        "label": "Arbitrum One",
    },
    "eip155:56": {
        "name": "USD Coin",
        "version": "2",
        "decimals": 18,
        "address": "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d",
        "label": "BNB Smart Chain",
    },
}

LEGACY_TO_CAIP2: Dict[str, str] = {
    "base": "eip155:8453",
    "base-sepolia": "eip155:84532",
    "polygon": "eip155:137",
    "arbitrum": "eip155:42161",
    "avalanche": "eip155:43114",
    "bsc": "eip155:56",
    "solana": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
}

EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
SOL_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
HEX_NONCE_RE = re.compile(r"^0x[0-9a-fA-F]{16,128}$")
INT_STR_RE = re.compile(r"^[0-9]+$")
PLACEHOLDER_PAYTO = {
    "0x0000000000000000000000000000000000000000",
    "0xdead000000000000000000000000000000000000",
}

CAIP2_RE = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9_-]+$")
MAX_FETCH_BYTES = 262144
REQUEST_TIMEOUT_S = 8
MAX_REDIRECTS = 3


def is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_public_https_url(raw_url: str) -> Tuple[bool, str]:
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme != "https":
        return False, "Only https:// URLs are permitted for live probing."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Missing hostname."
    if host in ("localhost", "localhost.localdomain") or host.endswith(
        (".local", ".internal", ".localhost")
    ):
        return False, f"Blocked private/local hostname: {host}"
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, f"DNS resolution failed for {host}: {exc}"
    if not infos:
        return False, f"No DNS records returned for {host}"
    for info in infos:
        ip_str = info[4][0]
        if is_private_ip(ip_str):
            return False, f"Blocked non-public IP {ip_str} resolved for {host}"
    return True, ""


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        self.redirects = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirects += 1
        if self.redirects > MAX_REDIRECTS:
            raise urllib.error.HTTPError(
                newurl, code, "Too many redirects", headers, fp
            )
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        ok, err = validate_public_https_url(resolved)
        if not ok:
            raise urllib.error.URLError(f"Redirect blocked by SSRF guard: {err}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def safe_fetch(url: str) -> Dict[str, Any]:
    ok, err = validate_public_https_url(url)
    if not ok:
        return {"ok": False, "error": err, "url": url}
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": f"arma-x402-audit/{VERSION}",
            "Accept": "application/json, text/plain, */*",
        },
    )
    status = 0
    headers_map: Dict[str, str] = {}
    body_bytes = b""
    final_url = url
    try:
        with opener.open(req, timeout=REQUEST_TIMEOUT_S) as resp:
            status = int(resp.getcode() or 0)
            final_url = resp.geturl() or url
            headers_map = {k.lower(): v for k, v in resp.headers.items()}
            body_bytes = resp.read(MAX_FETCH_BYTES)
    except urllib.error.HTTPError as exc:
        status = int(exc.code or 0)
        final_url = exc.geturl() or url
        headers_map = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        try:
            body_bytes = exc.read(MAX_FETCH_BYTES)
        except Exception:
            body_bytes = b""
    except Exception as exc:
        return {"ok": False, "error": str(exc), "url": url}
    return {
        "ok": True,
        "url": final_url,
        "status": status,
        "headers": headers_map,
        "body": body_bytes.decode("utf-8", errors="replace"),
    }


def decode_b64_json(raw: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    text = raw.strip()
    if not text:
        return None, "Empty header value"
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    try:
        decoded = base64.b64decode(padded, validate=False).decode("utf-8")
    except Exception as exc:
        return None, f"Base64 decode failed: {exc}"
    try:
        data = json.loads(decoded)
    except Exception as exc:
        return None, f"JSON parse failed after base64 decode: {exc}"
    if not isinstance(data, dict):
        return None, "Decoded challenge must be a JSON object"
    return data, None


def _finding(rule_id: str, severity: str, title: str, detail: str, fix: str = "") -> Dict[str, str]:
    return {
        "id": rule_id,
        "severity": severity,  # PASS | WARN | CRITICAL
        "title": title,
        "detail": detail,
        "fix": fix,
    }


def _normalize_network(net: Any) -> str:
    if not isinstance(net, str):
        return ""
    low = net.strip()
    return LEGACY_TO_CAIP2.get(low.lower(), low)


def _generate_fix(payload: Optional[Dict[str, Any]], url: str = "") -> Dict[str, Any]:
    fixed: Dict[str, Any] = copy.deepcopy(payload) if isinstance(payload, dict) else {}
    fixed["x402Version"] = 2
    fixed.setdefault("error", "Payment Required")

    resource = fixed.get("resource")
    if not isinstance(resource, dict):
        resource = {}
    resource["url"] = resource.get("url") or url or "https://api.example.com/v1/endpoint"
    resource.setdefault("description", "Pay-per-call HTTP API secured by x402 v2.")
    resource.setdefault("mimeType", "application/json")
    fixed["resource"] = resource

    accepts = fixed.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        accepts = [{}]
    out_accepts: List[Dict[str, Any]] = []
    for entry in accepts:
        item = dict(entry) if isinstance(entry, dict) else {}
        item.setdefault("scheme", "exact")
        raw_net = item.get("network") or "eip155:8453"
        caip_net = _normalize_network(raw_net) or "eip155:8453"
        item["network"] = caip_net

        # Migrate v1 maxAmountRequired -> v2 amount; convert decimal USD strings to 6-dec atomic units.
        raw_amount = item.get("amount")
        if raw_amount is None:
            raw_amount = item.pop("maxAmountRequired", None)
        else:
            item.pop("maxAmountRequired", None)
        known = KNOWN_USDC_CONTRACTS.get(caip_net)
        decimals = int(known["decimals"]) if known else 6
        if raw_amount is None:
            item["amount"] = str(10 ** (decimals - 2))  # $0.01 default
        elif isinstance(raw_amount, str) and "." in raw_amount:
            try:
                val = float(raw_amount)
                item["amount"] = str(int(round(val * (10 ** decimals))))
            except ValueError:
                item["amount"] = str(10 ** (decimals - 2))
        else:
            item["amount"] = str(raw_amount)

        if known:
            item["asset"] = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" if caip_net == "eip155:8453" else item.get("asset", known["address"])
        else:
            item.setdefault("asset", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")

        pay_to = str(item.get("payTo", "")).strip()
        if not pay_to or pay_to.lower() in PLACEHOLDER_PAYTO or not (EVM_ADDR_RE.match(pay_to) or SOL_ADDR_RE.match(pay_to)):
            item["payTo"] = "0xYOUR_BASE_USDC_RECEIVING_ADDRESS"

        timeout = item.get("maxTimeoutSeconds")
        if not isinstance(timeout, int) or timeout < 10 or timeout > 3600:
            item["maxTimeoutSeconds"] = 300

        extra = dict(item.get("extra")) if isinstance(item.get("extra"), dict) else {}
        if known:
            extra["name"] = known["name"]
            extra["version"] = known["version"]
        else:
            extra.setdefault("name", "USD Coin")
            extra.setdefault("version", "2")
        if "nonce" in extra and (
            not isinstance(extra["nonce"], str)
            or extra["nonce"].startswith(("b'", 'b"'))
            or not HEX_NONCE_RE.match(extra["nonce"])
        ):
            extra.pop("nonce", None)
        item["extra"] = extra
        out_accepts.append(item)
    fixed["accepts"] = out_accepts

    ext = fixed.get("extensions")
    if not isinstance(ext, dict):
        ext = {}
    if not isinstance(ext.get("bazaar"), dict):
        ext["bazaar"] = {
            "info": {
                "input": {
                    "type": "http",
                    "method": "GET",
                    "queryParams": {"example": "value"},
                },
                "output": {
                    "type": "json",
                    "example": {"ok": True},
                },
            },
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "input": {
                        "type": "object",
                        "properties": {
                            "type": {"const": "http"},
                            "method": {"enum": ["GET", "POST"]},
                        },
                        "required": ["type", "method"],
                    }
                },
                "required": ["input"],
            },
        }
    fixed["extensions"] = ext
    return fixed


def audit_payload(
    payload: Optional[Dict[str, Any]],
    *,
    http_status: Optional[int] = None,
    headers: Optional[Dict[str, str]] = None,
    header_payload: Optional[Dict[str, Any]] = None,
    header_error: Optional[str] = None,
    well_known: Optional[Dict[str, Any]] = None,
    url: str = "",
) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    is_live = http_status is not None

    # X402-01: Unpaid HTTP status
    if is_live:
        if http_status == 402:
            findings.append(_finding("X402-01", "PASS", "Returns HTTP 402 on unpaid probe", "Unauthenticated request properly returned 402 Payment Required."))
        elif http_status == 200:
            findings.append(_finding("X402-01", "CRITICAL", "Free-leak / cache bypass (returned HTTP 200)", "Unpaid probe returned 200 OK instead of 402. Middleware or CDN cache is bypassing payment gating.", "Ensure payment middleware runs before route handler and set Cache-Control: no-store."))
        elif http_status in (404, 405):
            allow = hdrs.get("allow", "")
            allow_note = f" (Allow: {allow})" if allow else ""
            detail = (
                f"Server returned {http_status}{allow_note} — route likely expects another HTTP method (e.g. POST) rather than GET."
                if allow and "GET" not in allow.upper()
                else f"Expected 402 Payment Required on unpaid request, got {http_status}{allow_note}. Check route path or probe with OPTIONS/POST."
            )
            findings.append(_finding("X402-01", "CRITICAL", f"Unexpected HTTP status {http_status}{allow_note}", detail, "Verify HTTP method via Allow/OPTIONS before marking route down, or return 402 on unpaid requests."))
        else:
            findings.append(_finding("X402-01", "CRITICAL", f"Unexpected HTTP status {http_status}", f"Expected 402 Payment Required on unpaid request, got {http_status}.", "Return HTTP 402 with a base64 PAYMENT-REQUIRED header."))
    else:
        findings.append(_finding("X402-01", "PASS", "Payload-only audit mode", "Skipped live HTTP 402 status check (no URL supplied)."))

    # X402-02: PAYMENT-REQUIRED header
    if is_live:
        pr = hdrs.get("payment-required")
        xpr = hdrs.get("x-payment-required")
        if pr and header_payload is not None:
            findings.append(_finding("X402-02", "PASS", "Valid base64 PAYMENT-REQUIRED header", "v2 PAYMENT-REQUIRED header decoded cleanly to JSON."))
        elif pr and header_error:
            findings.append(_finding("X402-02", "CRITICAL", "Malformed PAYMENT-REQUIRED header", header_error, "Encode the exact x402 v2 JSON payload as standard base64 in the PAYMENT-REQUIRED header."))
        elif xpr:
            findings.append(_finding("X402-02", "WARN", "Legacy v1 X-PAYMENT-REQUIRED header only", "Found v1 header without v2 PAYMENT-REQUIRED header.", "Emit v2 base64 JSON in PAYMENT-REQUIRED header for CDP/v2 clients."))
        else:
            findings.append(_finding("X402-02", "CRITICAL", "Missing PAYMENT-REQUIRED header", "No PAYMENT-REQUIRED header found on 402 response; v2 indexers and SDKs will drop this endpoint.", "Set header PAYMENT-REQUIRED: <base64(JSON)> alongside the JSON body."))
    else:
        findings.append(_finding("X402-02", "PASS", "Header check skipped (payload mode)", "Validate live headers by passing --url or --header."))

    active = header_payload if header_payload is not None else payload
    if not isinstance(active, dict):
        findings.append(_finding("X402-03", "CRITICAL", "No decodable x402 challenge payload", "Could not extract a JSON challenge object from header or body.", "Return a valid x402 v2 JSON object with x402Version, resource, accepts, and extensions.bazaar."))
        return _summarize(findings, None, url)

    # X402-03: Header/body parity & x402Version
    ver = active.get("x402Version")
    parity_issue = ""
    header_only_warn = ""
    if header_payload is not None and isinstance(payload, dict):
        body_ver = payload.get("x402Version")
        body_accepts = payload.get("accepts")
        hdr_accepts = header_payload.get("accepts") if isinstance(header_payload.get("accepts"), list) else []
        if body_ver is not None and body_ver != header_payload.get("x402Version"):
            parity_issue = f"PAYMENT-REQUIRED header declares x402Version={header_payload.get('x402Version')!r} while JSON body declares x402Version={body_ver!r}."
        elif isinstance(body_accepts, list) and len(body_accepts) != len(hdr_accepts):
            parity_issue = f"PAYMENT-REQUIRED header has {len(hdr_accepts)} accepts[] entries while JSON body has {len(body_accepts)}."
        elif body_ver is None and body_accepts is None and header_payload.get("x402Version") == 2:
            header_only_warn = "JSON body omits x402Version/accepts[] while PAYMENT-REQUIRED header is valid v2 (allowed in strict v2, but may break body-fallback clients)."
    if parity_issue:
        findings.append(_finding("X402-03", "CRITICAL", "Header/body desynchronization", parity_issue, "Serialize a single challenge object into both the PAYMENT-REQUIRED header and response body."))
    elif header_only_warn:
        findings.append(_finding("X402-03", "WARN", "Header-authoritative v2 (body omits x402Version)", header_only_warn, "Mirror the challenge JSON in the 402 body for legacy/body-fallback compatibility."))
    elif ver == 2:
        findings.append(_finding("X402-03", "PASS", "x402Version is 2", "Top-level x402Version=2 matches the current spec."))
    elif ver == 1:
        findings.append(_finding("X402-03", "WARN", "Legacy x402Version=1", "v1 still works on older facilitators, but v2 enables CAIP-2 networks and extensions.bazaar.", "Upgrade to x402Version: 2 with CAIP-2 network IDs."))
    else:
        findings.append(_finding("X402-03", "CRITICAL", "Missing or invalid top-level x402Version", f"Got x402Version={ver!r}. Facilitators return HTTP 400 when omitted.", "Add \"x402Version\": 2 at the root of the JSON payload."))

    # X402-04: accepts[] & CAIP-2 network
    accepts = active.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        findings.append(_finding("X402-04", "CRITICAL", "Missing or empty accepts[]", "Challenge must advertise at least one payment option in accepts[].", "Add an accepts[] entry with scheme, network, amount, asset, payTo, and extra."))
        return _summarize(findings, _generate_fix(active, url), url)

    first = accepts[0] if isinstance(accepts[0], dict) else {}
    net = first.get("network")
    norm_net = _normalize_network(net)
    amount_field = "amount" if "amount" in first else ("maxAmountRequired" if "maxAmountRequired" in first else "")
    missing_fields = [k for k in ("scheme", "network", "asset", "payTo") if not first.get(k)]
    if not amount_field:
        missing_fields.append("amount")

    if missing_fields:
        findings.append(_finding("X402-04", "CRITICAL", "Missing required accepts[0] fields", f"Missing: {', '.join(missing_fields)}", "Include scheme, network, amount, asset, payTo, maxTimeoutSeconds, and extra."))
    elif ver == 2 and not CAIP2_RE.match(str(net)):
        findings.append(_finding("X402-04", "CRITICAL", f"Non-CAIP-2 network in v2 payload: {net!r}", "x402 v2 requires CAIP-2 network IDs (e.g. eip155:8453), not legacy names like 'base'.", f"Change network to '{norm_net or 'eip155:8453'}'."))
    elif ver == 2 and "maxAmountRequired" in first and "amount" not in first:
        findings.append(_finding("X402-04", "WARN", "Uses v1 field maxAmountRequired inside v2", "x402 v2 standardizes on 'amount' instead of 'maxAmountRequired'.", "Rename maxAmountRequired to amount."))
    else:
        findings.append(_finding("X402-04", "PASS", f"accepts[0] structure valid ({net})", "Required fields and network format pass checks."))

    # X402-05: payTo validation
    pay_to = str(first.get("payTo", "")).strip()
    if not pay_to:
        findings.append(_finding("X402-05", "CRITICAL", "Missing payTo address", "No receiving wallet address specified.", "Set payTo to your real Base EVM (0x...) or Solana wallet."))
    elif pay_to.lower() in PLACEHOLDER_PAYTO or "your" in pay_to.lower():
        findings.append(_finding("X402-05", "CRITICAL", f"Burn/placeholder payTo address: {pay_to}", "Payments sent to a burn or placeholder address are permanently lost or rejected.", "Replace with a real controlled wallet address."))
    elif EVM_ADDR_RE.match(pay_to) or SOL_ADDR_RE.match(pay_to):
        findings.append(_finding("X402-05", "PASS", "payTo address format valid", f"Valid receiving address format ({pay_to[:10]}...{pay_to[-4:]})."))
    else:
        findings.append(_finding("X402-05", "CRITICAL", f"Invalid payTo address format: {pay_to}", "Expected 0x + 40 hex chars (EVM) or 32-44 char base58 (Solana).", "Fix payTo encoding."))

    # X402-06: Multi-accepts[] EIP-712 domain verification (no false positives on EURC/Gateway/alt chains!)
    accepts_summary: List[Dict[str, Any]] = []
    for idx, entry in enumerate(accepts):
        item = entry if isinstance(entry, dict) else {}
        enet = _normalize_network(item.get("network"))
        easset = str(item.get("asset", "")).strip()
        eextra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        eknown = KNOWN_USDC_CONTRACTS.get(enet)
        if eknown and easset.lower() == eknown["address"].lower():
            ename = eextra.get("name")
            eversion = str(eextra.get("version")) if eextra.get("version") is not None else None
            ok_dom = ename == eknown["name"] and eversion == eknown["version"]
            accepts_summary.append({
                "index": idx,
                "network": str(item.get("network", "")),
                "asset": easset,
                "asset_label": f"{eknown['label']} USDC",
                "status": "valid_usdc" if ok_dom else "eip712_mismatch",
                "note": f"extra.name='{ename}', extra.version='{eversion}'" if ok_dom else f"Expected name='{eknown['name']}', version='{eknown['version']}', got name={ename!r}, version={eversion!r}",
            })
        else:
            label = str(eextra.get("name")) if eextra.get("name") else ("Solana asset" if enet.startswith("solana:") else "alt-asset/chain")
            accepts_summary.append({
                "index": idx,
                "network": str(item.get("network", "")),
                "asset": easset,
                "asset_label": label,
                "status": "alt_asset_ok",
                "note": "Non-registry or alt-chain entry respected without false-positive USDC EIP-712 failure.",
            })

    bad_usdc = [s for s in accepts_summary if s["status"] == "eip712_mismatch"]
    good_usdc = [s for s in accepts_summary if s["status"] == "valid_usdc"]
    alt_entries = [s for s in accepts_summary if s["status"] == "alt_asset_ok"]

    asset = str(first.get("asset", "")).strip()
    extra = first.get("extra") if isinstance(first.get("extra"), dict) else {}
    known = KNOWN_USDC_CONTRACTS.get(norm_net)
    if bad_usdc:
        fb = bad_usdc[0]
        findings.append(_finding("X402-06", "CRITICAL", f"EIP-712 domain mismatch on {len(bad_usdc)} known USDC entry(s)", f"accepts[{fb['index']}] ({fb['asset_label']}): {fb['note']}.", "Set extra: {\"name\": \"USD Coin\", \"version\": \"2\"} for mainnet USDC."))
    elif good_usdc:
        alt_note = f"; {len(alt_entries)} alt-asset/chain entry(s) respected without false positive" if alt_entries else ""
        findings.append(_finding("X402-06", "PASS", f"EIP-712 domain matches across {len(accepts_summary)} accepts[] entry(s)", f"{good_usdc[0]['asset_label']} verified ({good_usdc[0]['note']}){alt_note}."))
    elif asset.startswith("0x") and (not extra.get("name") or not extra.get("version")):
        findings.append(_finding("X402-06", "WARN", "Missing EIP-712 extra.name/version", "EIP-3009 signing clients rely on extra.name and extra.version to compute the domain separator.", "Specify extra.name and extra.version matching the token contract."))
    else:
        findings.append(_finding("X402-06", "PASS", "Asset EIP-712 domain check passed", f"Checked {len(accepts_summary)} accepts[] entry(s); no known USDC domain mismatch."))

    # X402-07: Atomic decimals trap
    raw_amt = first.get(amount_field) if amount_field else None
    amt_str = str(raw_amt) if raw_amt is not None else ""
    if raw_amt is None:
        findings.append(_finding("X402-07", "CRITICAL", "Missing payment amount", "No amount/maxAmountRequired provided.", "Provide integer atomic units string (e.g. '10000' for $0.01 Base USDC)."))
    elif "." in amt_str:
        findings.append(_finding("X402-07", "CRITICAL", f"Decimal string used for atomic amount: {amt_str!r}", "x402 requires integer atomic token units, NOT human-readable dollars like '0.01'.", "Multiply by 10^6 for Base/Polygon/Arbitrum/Solana USDC (e.g. $0.01 -> '10000')."))
    elif not INT_STR_RE.match(amt_str) or int(amt_str) <= 0:
        findings.append(_finding("X402-07", "CRITICAL", f"Invalid atomic amount: {amt_str!r}", "Amount must be a positive base-10 integer string.", "Use e.g. '10000' for $0.01 USDC (6 decimals)."))
    elif known and known["decimals"] == 6 and int(amt_str) >= 10 ** 15:
        findings.append(_finding("X402-07", "CRITICAL", f"Likely 18-decimal scaling error on 6-decimal USDC ({amt_str})", f"{known['label']} USDC uses 6 decimals, not 18. Value would charge over $1 billion!", "Divide by 10^12 (e.g. '10000' for $0.01 USDC)."))
    else:
        usd_hint = ""
        if known:
            usd_hint = f" (~${int(amt_str) / (10 ** known['decimals']):.6g} on {known['label']})"
        findings.append(_finding("X402-07", "PASS", f"Atomic amount format valid: {amt_str}{usd_hint}", "Positive integer atomic unit string."))

    # X402-08: Nonce bytes-vs-hex, timeout & expiry/validBefore bounds
    import datetime as _dt
    import time as _time
    nonce = extra.get("nonce") or first.get("nonce")
    timeout = first.get("maxTimeoutSeconds")
    issues_08: List[str] = []
    crit_08 = False
    if nonce is not None:
        if not isinstance(nonce, str) or nonce.startswith(("b'", 'b"')):
            crit_08 = True
            issues_08.append(f"Nonce looks like Python bytes repr ({nonce!r}); facilitators require a 0x hex string.")
        elif not HEX_NONCE_RE.match(nonce):
            crit_08 = True
            issues_08.append(f"Nonce ({nonce!r}) is not a valid 0x-prefixed hex string (16-128 hex chars).")
    raw_exp = extra.get("expires") if extra.get("expires") is not None else (
        active.get("expires") if active.get("expires") is not None else (
            extra.get("validBefore") if extra.get("validBefore") is not None else first.get("validBefore")
        )
    )
    if raw_exp is not None:
        exp_sec: Optional[float] = None
        if isinstance(raw_exp, (int, float)):
            exp_sec = float(raw_exp) / 1000.0 if float(raw_exp) > 1e12 else float(raw_exp)
        elif isinstance(raw_exp, str) and raw_exp.strip().isdigit():
            val_n = float(raw_exp.strip())
            exp_sec = val_n / 1000.0 if val_n > 1e12 else val_n
        elif isinstance(raw_exp, str):
            try:
                exp_sec = _dt.datetime.fromisoformat(raw_exp.strip().replace("Z", "+00:00")).timestamp()
            except ValueError:
                exp_sec = None
        now_sec = _time.time()
        if exp_sec is None:
            issues_08.append(f"Unparseable expiry/validBefore ({raw_exp!r}).")
        elif exp_sec <= now_sec + 10:
            crit_08 = True
            issues_08.append(f"Challenge expires/validBefore ({int(exp_sec)}) is already expired or <10s away.")
        elif exp_sec > now_sec + 86400:
            issues_08.append(f"Challenge expiry/validBefore is >24h ahead ({int((exp_sec - now_sec) / 3600)}h) — tighten replay window.")
    if timeout is None:
        issues_08.append("maxTimeoutSeconds is omitted (recommended: 60-300).")
    elif not isinstance(timeout, int) or timeout < 10 or timeout > 3600:
        issues_08.append(f"maxTimeoutSeconds={timeout!r} outside safe range [10, 3600].")
    if issues_08:
        findings.append(_finding("X402-08", "CRITICAL" if crit_08 else "WARN", "Nonce / timeout / expiry hardening issue", " ".join(issues_08), "Cast nonces to 0x hex strings, keep expires/validBefore inside [10s, 24h], and set maxTimeoutSeconds: 300."))
    else:
        findings.append(_finding("X402-08", "PASS", "Nonce, timeout & expiry window valid", f"maxTimeoutSeconds={timeout}; no malformed nonce detected."))

    # X402-09: extensions.bazaar schema
    ext = active.get("extensions") if isinstance(active.get("extensions"), dict) else {}
    bazaar = ext.get("bazaar") if isinstance(ext.get("bazaar"), dict) else None
    if not bazaar:
        findings.append(_finding("X402-09", "CRITICAL", "Missing extensions.bazaar discovery block", "Autonomous agents and CDP Bazaar cannot index input/output schemas without extensions.bazaar.", "Add extensions.bazaar with info.input, info.output, and Draft 2020-12 JSON Schema."))
    else:
        info = bazaar.get("info") if isinstance(bazaar.get("info"), dict) else {}
        schema = bazaar.get("schema") if isinstance(bazaar.get("schema"), dict) else {}
        b_missing = []
        if not isinstance(info.get("input"), dict):
            b_missing.append("info.input")
        if not isinstance(info.get("output"), dict):
            b_missing.append("info.output")
        if not schema or schema.get("type") != "object":
            b_missing.append("schema (type=object)")
        if b_missing:
            findings.append(_finding("X402-09", "WARN", "Incomplete extensions.bazaar block", f"Missing: {', '.join(b_missing)}.", "Include info.input, info.output, and Draft 2020-12 schema with required fields."))
        else:
            findings.append(_finding("X402-09", "PASS", "extensions.bazaar discovery schema present", "Contains info.input, info.output, and JSON Schema object."))

    # X402-10: Cache-Control & CF-Cache-Status / Age edge safety
    if is_live:
        cc = hdrs.get("cache-control", "").lower()
        cf_cache = hdrs.get("cf-cache-status", "").upper()
        age_raw = str(hdrs.get("age", "")).strip()
        age_num = int(age_raw) if age_raw.isdigit() else 0
        if cf_cache in ("HIT", "STALE", "REVALIDATED") or age_num > 0:
            findings.append(_finding("X402-10", "CRITICAL", "CDN cache hit on 402 response", f"CF-Cache-Status={cf_cache or '(none)'}, Age={age_num}, Cache-Control={hdrs.get('cache-control') or '(missing)'}. Cached challenges serve stale quotes or leak paid 200s.", "Bypass edge cache and set Cache-Control: no-store on all x402-gated routes."))
        elif "no-store" in cc or "private" in cc:
            cf_note = f" (CF-Cache-Status: {cf_cache})" if cf_cache else ""
            findings.append(_finding("X402-10", "PASS", "Cache-Control & edge cache safe", f"Cache-Control: {hdrs.get('cache-control')}{cf_note}"))
        else:
            cf_note = f", CF-Cache-Status: {cf_cache}" if cf_cache else ""
            findings.append(_finding("X402-10", "WARN", "Missing Cache-Control: no-store on 402", f"Got Cache-Control: {hdrs.get('cache-control') or '(missing)'}{cf_note}. CDNs may cache paid/unpaid responses.", "Add Cache-Control: no-store on all x402-gated routes."))
    else:
        findings.append(_finding("X402-10", "PASS", "Cache-Control check skipped (payload mode)", "Run with --url to verify live response headers."))

    # X402-11: CORS Expose-Headers (exact token match; X-PAYMENT-REQUIRED must NOT match PAYMENT-REQUIRED!)
    if is_live:
        expose_raw = hdrs.get("access-control-expose-headers", "")
        expose_tokens = {tok.strip().lower() for tok in expose_raw.split(",") if tok.strip()}
        if ("payment-required" in expose_tokens and "payment-response" in expose_tokens) or "*" in expose_tokens:
            findings.append(_finding("X402-11", "PASS", "CORS exposes x402 v2 headers", f"Access-Control-Expose-Headers: {expose_raw}"))
        elif "payment-required" in expose_tokens:
            findings.append(_finding("X402-11", "WARN", "CORS missing PAYMENT-RESPONSE in exposed headers", f"Got: {expose_raw}. Browser agents cannot read settlement receipt headers.", "Expose both PAYMENT-REQUIRED and PAYMENT-RESPONSE in Access-Control-Expose-Headers."))
        else:
            findings.append(_finding("X402-11", "WARN", "CORS does not expose PAYMENT-REQUIRED / PAYMENT-RESPONSE", f"Got: {expose_raw or '(missing)'}. Browser/web agents cannot read x402 v2 headers (substrings like X-PAYMENT-REQUIRED do not match).", "Set Access-Control-Expose-Headers: PAYMENT-REQUIRED, PAYMENT-RESPONSE."))
    else:
        findings.append(_finding("X402-11", "PASS", "CORS check skipped (payload mode)", "Run with --url to verify live CORS headers."))

    # X402-12: resource.url & /.well-known/x402.json
    res = active.get("resource") if isinstance(active.get("resource"), dict) else {}
    res_url = str(res.get("url", ""))
    wk_ok = isinstance(well_known, dict) and bool(well_known.get("resources") or well_known.get("endpoints"))
    if is_live:
        if wk_ok and res_url.startswith("https://"):
            findings.append(_finding("X402-12", "PASS", "/.well-known/x402.json & resource.url valid", f"Discovered {len(well_known.get('resources') or well_known.get('endpoints') or [])} resource(s)."))
        elif not wk_ok:
            findings.append(_finding("X402-12", "WARN", "Missing /.well-known/x402.json discovery manifest", "Exposing /.well-known/x402.json helps crawlers, MCP registries, and x402 directories index routes automatically.", "Serve a JSON manifest at /.well-known/x402.json (and /llms.txt)."))
        else:
            findings.append(_finding("X402-12", "WARN", "Missing HTTPS resource.url in v2 challenge", f"Got resource.url={res_url!r}.", "Set resource.url to the canonical https:// endpoint URL."))
    elif res_url.startswith("https://"):
        findings.append(_finding("X402-12", "PASS", "resource.url uses HTTPS", res_url))
    else:
        findings.append(_finding("X402-12", "WARN", "Missing HTTPS resource.url", "Add resource.url (https://...) for v2 canonical resource binding.", "Add \"resource\": {\"url\": \"https://...\", \"description\": \"...\", \"mimeType\": \"application/json\"}."))

    fixed = _generate_fix(active, url)
    return _summarize(findings, fixed, url, accepts_summary)


def _summarize(
    findings: List[Dict[str, str]],
    fixed: Optional[Dict[str, Any]],
    url: str,
    accepts_summary: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    score = 100
    counts = {"PASS": 0, "WARN": 0, "CRITICAL": 0}
    for f in findings:
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        if sev == "CRITICAL":
            score -= 18
        elif sev == "WARN":
            score -= 6
    score = max(0, min(100, score))
    bazaar_ready = counts["CRITICAL"] == 0 and score >= 85
    return {
        "ok": True,
        "tool": f"arma-x402-audit/{VERSION}",
        "target": url or "inline-payload",
        "score": score,
        "grade": "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 55 else "F")),
        "bazaar_ready": bazaar_ready,
        "counts": counts,
        "accepts_summary": accepts_summary or [],
        "findings": findings,
        "fixed_challenge": fixed,
    }


def audit_url(url: str) -> Dict[str, Any]:
    resp = safe_fetch(url)
    if not resp.get("ok"):
        return {"ok": False, "error": resp.get("error", "Fetch failed"), "target": url}
    hdrs = resp["headers"]
    header_payload = None
    header_error = None
    if hdrs.get("payment-required"):
        header_payload, header_error = decode_b64_json(hdrs["payment-required"])
    body_payload = None
    try:
        parsed_body = json.loads(resp["body"])
        if isinstance(parsed_body, dict):
            body_payload = parsed_body
    except Exception:
        body_payload = None

    parsed_url = urllib.parse.urlparse(resp["url"])
    origin = f"{parsed_url.scheme}://{parsed_url.netloc}"
    wk_json = None
    for wk_path in ("/.well-known/x402.json", "/.well-known/x402"):
        wk_resp = safe_fetch(f"{origin}{wk_path}")
        if wk_resp.get("ok") and wk_resp.get("status") == 200:
            try:
                cand = json.loads(wk_resp["body"])
                if isinstance(cand, dict) and (cand.get("resources") or cand.get("endpoints") or cand.get("x402Version")):
                    wk_json = cand
                    break
            except Exception:
                continue

    result = audit_payload(
        body_payload,
        http_status=resp["status"],
        headers=hdrs,
        header_payload=header_payload,
        header_error=header_error,
        well_known=wk_json,
        url=resp["url"],
    )
    result["http_status"] = resp["status"]
    result["well_known_found"] = wk_json is not None
    return result


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit an x402 v1/v2 endpoint URL, PAYMENT-REQUIRED header, or JSON payload."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="Public https:// endpoint URL to probe (SSRF-guarded).")
    group.add_argument("--file", help="Path to a JSON file containing an x402 challenge payload.")
    group.add_argument("--header", help="Raw base64 PAYMENT-REQUIRED header value.")
    parser.add_argument("--fix", action="store_true", help="Print only the remediated x402 v2 JSON.")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any CRITICAL finding exists.")
    args = parser.parse_args(argv)

    if args.url:
        result = audit_url(args.url)
    elif args.header:
        decoded, err = decode_b64_json(args.header)
        if err or decoded is None:
            print(json.dumps({"ok": False, "error": err or "Invalid header"}, indent=2))
            return 2
        result = audit_payload(decoded, header_payload=decoded)
    else:
        with open(args.file, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            print(json.dumps({"ok": False, "error": "Input JSON must be an object"}, indent=2))
            return 2
        result = audit_payload(data)

    if not result.get("ok"):
        print(json.dumps(result, indent=2))
        return 2

    if args.fix:
        print(json.dumps(result["fixed_challenge"], indent=2))
    else:
        print(json.dumps(result, indent=2))

    if args.strict and result["counts"]["CRITICAL"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
