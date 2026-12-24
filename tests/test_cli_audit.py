"""Unit tests for the MIT open-source arma-x402-audit CLI."""

from __future__ import annotations

import base64
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "cli"))

import x402_audit  # noqa: E402


class TestX402Audit(unittest.TestCase):
    def _load(self, name: str) -> dict:
        with open(os.path.join(ROOT, "examples", name), "r", encoding="utf-8") as fh:
            return json.load(fh)

    def test_valid_bazaar_v2_scores_100(self) -> None:
        res = x402_audit.audit_payload(self._load("valid-bazaar-v2.json"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["score"], 100)
        self.assertTrue(res["bazaar_ready"])
        self.assertEqual(res["counts"]["CRITICAL"], 0)
        self.assertEqual(res["counts"]["WARN"], 0)

    def test_broken_cdp_eip712_catches_all_traps(self) -> None:
        res = x402_audit.audit_payload(self._load("broken-cdp-eip712.json"))
        crit_ids = {f["id"] for f in res["findings"] if f["severity"] == "CRITICAL"}
        self.assertIn("X402-03", crit_ids)  # missing x402Version
        self.assertIn("X402-05", crit_ids)  # burn payTo
        self.assertIn("X402-06", crit_ids)  # EIP-712 USDC vs USD Coin v2
        self.assertIn("X402-07", crit_ids)  # decimal "0.01"
        self.assertIn("X402-08", crit_ids)  # Python bytes nonce
        self.assertIn("X402-09", crit_ids)  # missing extensions.bazaar
        self.assertFalse(res["bazaar_ready"])

    def test_fix_output_passes_re_audit_except_placeholder_wallet(self) -> None:
        broken = self._load("broken-cdp-eip712.json")
        res = x402_audit.audit_payload(broken)
        fixed = res["fixed_challenge"]
        self.assertEqual(fixed["x402Version"], 2)
        self.assertEqual(fixed["accepts"][0]["network"], "eip155:8453")
        self.assertEqual(fixed["accepts"][0]["amount"], "10000")
        self.assertEqual(fixed["accepts"][0]["extra"]["name"], "USD Coin")
        self.assertEqual(fixed["accepts"][0]["extra"]["version"], "2")
        self.assertNotIn("nonce", fixed["accepts"][0]["extra"])
        fixed["accepts"][0]["payTo"] = "0x1111111111111111111111111111111111111111"
        reaudit = x402_audit.audit_payload(fixed)
        self.assertEqual(reaudit["counts"]["CRITICAL"], 0)
        self.assertTrue(reaudit["bazaar_ready"])

    def test_base64_header_decode_roundtrip(self) -> None:
        payload = self._load("valid-bazaar-v2.json")
        b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        decoded, err = x402_audit.decode_b64_json(b64)
        self.assertIsNone(err)
        self.assertEqual(decoded["x402Version"], 2)

    def test_18_decimal_error_on_base_usdc_caught(self) -> None:
        payload = self._load("valid-bazaar-v2.json")
        payload["accepts"][0]["amount"] = "10000000000000000"  # 18 decimals mistake
        res = x402_audit.audit_payload(payload)
        crit_ids = {f["id"] for f in res["findings"] if f["severity"] == "CRITICAL"}
        self.assertIn("X402-07", crit_ids)

    def test_live_http_200_free_leak_caught(self) -> None:
        payload = self._load("valid-bazaar-v2.json")
        res = x402_audit.audit_payload(
            payload,
            http_status=200,
            headers={},
            url="https://api.example.com/v1/sentiment",
        )
        crit_ids = {f["id"] for f in res["findings"] if f["severity"] == "CRITICAL"}
        self.assertIn("X402-01", crit_ids)
        self.assertIn("X402-02", crit_ids)

    def test_header_body_split_vs_header_authoritative_v2(self) -> None:
        hdr = self._load("valid-bazaar-v2.json")
        # Empty/info body omitting x402Version -> WARN, not CRITICAL
        res_info = x402_audit.audit_payload(
            {"error": "Payment required"},
            http_status=402,
            headers={"payment-required": base64.b64encode(json.dumps(hdr).encode()).decode()},
            header_payload=hdr,
            url="https://api.example.com/v1/sentiment",
        )
        x03_info = [f for f in res_info["findings"] if f["id"] == "X402-03"][0]
        self.assertEqual(x03_info["severity"], "WARN")
        # True v2 header vs v1 body split -> CRITICAL
        res_split = x402_audit.audit_payload(
            {"x402Version": 1, "accepts": []},
            http_status=402,
            headers={"payment-required": base64.b64encode(json.dumps(hdr).encode()).decode()},
            header_payload=hdr,
            url="https://api.example.com/v1/sentiment",
        )
        x03_split = [f for f in res_split["findings"] if f["id"] == "X402-03"][0]
        self.assertEqual(x03_split["severity"], "CRITICAL")

    def test_cors_exact_token_match_rejects_x_prefixed_only(self) -> None:
        hdr = self._load("valid-bazaar-v2.json")
        res = x402_audit.audit_payload(
            hdr,
            http_status=402,
            headers={
                "payment-required": base64.b64encode(json.dumps(hdr).encode()).decode(),
                "access-control-expose-headers": "X-PAYMENT-REQUIRED, X-PAYMENT-RESPONSE, X-Run402-Id",
            },
            header_payload=hdr,
            url="https://api.example.com/v1/sentiment",
        )
        x11 = [f for f in res["findings"] if f["id"] == "X402-11"][0]
        self.assertEqual(x11["severity"], "WARN")

    def test_multi_accepts_eurc_and_gateway_no_false_positive(self) -> None:
        payload = self._load("valid-bazaar-v2.json")
        payload["accepts"].append({
            "scheme": "exact",
            "network": "eip155:8453",
            "amount": "10000",
            "asset": "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42",  # EURC on Base
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 300,
            "extra": {"name": "EURC", "version": "2"},
        })
        payload["accepts"].append({
            "scheme": "GatewayWalletBatched",
            "network": "eip155:8453",
            "amount": "10000",
            "asset": "0x77777777777777777777777777777777777700ee",
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 300,
            "extra": {"name": "GatewayWalletBatched", "version": "1"},
        })
        res = x402_audit.audit_payload(payload)
        self.assertEqual(res["score"], 100)
        self.assertEqual(len(res["accepts_summary"]), 3)
        self.assertEqual(res["accepts_summary"][0]["status"], "valid_usdc")
        self.assertEqual(res["accepts_summary"][1]["status"], "alt_asset_ok")

    def test_cf_cache_hit_and_expiry_and_allow_hint(self) -> None:
        hdr = self._load("valid-bazaar-v2.json")
        hdr["accepts"][0]["extra"]["expires"] = 1000  # expired in 1970
        res = x402_audit.audit_payload(
            hdr,
            http_status=402,
            headers={
                "payment-required": base64.b64encode(json.dumps(hdr).encode()).decode(),
                "cache-control": "no-store",
                "cf-cache-status": "HIT",
                "age": "42",
                "access-control-expose-headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
            },
            header_payload=hdr,
            url="https://api.example.com/v1/sentiment",
        )
        crit_ids = {f["id"] for f in res["findings"] if f["severity"] == "CRITICAL"}
        self.assertIn("X402-08", crit_ids)  # expired
        self.assertIn("X402-10", crit_ids)  # CF-Cache-Status: HIT / Age: 42

        res_405 = x402_audit.audit_payload(None, http_status=405, headers={"allow": "POST, OPTIONS"}, url="https://api.example.com/paid")
        x01 = [f for f in res_405["findings"] if f["id"] == "X402-01"][0]
        self.assertIn("Allow: POST", x01["title"])

    def test_ssrf_guard_blocks_private_and_http(self) -> None:
        for bad in (
            "http://example.com/api",
            "https://localhost/api",
            "https://127.0.0.1/api",
            "https://169.254.169.254/latest/meta-data/",
            "https://internal.local/x402",
        ):
            ok, _ = x402_audit.validate_public_https_url(bad)
            self.assertFalse(ok, f"Should have blocked {bad}")


if __name__ == "__main__":
    unittest.main()
