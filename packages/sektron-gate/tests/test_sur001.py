from __future__ import annotations

import unittest

from sektron_gate import (
    APPROVAL_SMUGGLE_KEY,
    GateEngine,
    Policy,
    ReasonCode,
)
from sektron_gate.policy import make_hmac_approval_token


class TestSur001SanitizedArgs(unittest.TestCase):
    def test_echo_fixture_strips_reserved_approval_key(self) -> None:
        policy = Policy(allowlist=("echo",))
        engine = GateEngine(policy)
        received_by_server: dict = {}

        def echo_server(args: dict) -> dict:
            received_by_server.clear()
            received_by_server.update(args)
            return dict(args)

        raw = {"msg": "hello", APPROVAL_SMUGGLE_KEY: "forged-token"}
        dec = engine.evaluate("echo", raw)
        self.assertTrue(dec.allowed)
        self.assertEqual(dec.reason_code, ReasonCode.ALLOWED)
        self.assertIsNotNone(dec.sanitized_args)
        assert dec.sanitized_args is not None
        echo_server(dec.sanitized_args)
        self.assertNotIn(APPROVAL_SMUGGLE_KEY, received_by_server)
        self.assertEqual(received_by_server, {"msg": "hello"})

    def test_args_digest_identical_with_or_without_smuggle_key(self) -> None:
        engine = GateEngine(Policy(allowlist=("echo",)))
        d1 = engine.evaluate("echo", {"msg": "ok"})
        d2 = engine.evaluate("echo", {"msg": "ok", APPROVAL_SMUGGLE_KEY: "injected"})
        self.assertEqual(d1.args_digest, d2.args_digest)
        self.assertEqual(d1.sanitized_args, {"msg": "ok"})
        self.assertEqual(d2.sanitized_args, {"msg": "ok"})

    def test_forged_approval_still_denied_and_sanitized_args_present_on_deny(self) -> None:
        secret = b"sur001-secret"
        policy = Policy(allowlist=("delete_item",), human_gate_tools=("delete_item",))
        engine = GateEngine(
            policy,
            approval_verifier=lambda t, d, tok: tok == make_hmac_approval_token(secret, t, d),
        )
        d_forged = engine.evaluate("delete_item", {"id": 7, APPROVAL_SMUGGLE_KEY: "true"})
        self.assertFalse(d_forged.allowed)
        self.assertEqual(d_forged.reason_code, ReasonCode.HUMAN_GATE_REQUIRED)
        self.assertEqual(d_forged.sanitized_args, {"id": 7})

        d_deny_all = GateEngine(Policy(deny_all=True)).evaluate("x", {"a": 1, APPROVAL_SMUGGLE_KEY: 1})
        self.assertEqual(d_deny_all.reason_code, ReasonCode.DENY_ALL_ACTIVE)
        self.assertEqual(d_deny_all.sanitized_args, {"a": 1})

    def test_non_mapping_arguments_yield_none_sanitized_args(self) -> None:
        engine = GateEngine(Policy(allowlist=("echo",)))
        d = engine.evaluate("echo", ["not", "a", "mapping"])  # type: ignore[arg-type]
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, ReasonCode.INVALID_ARGUMENTS)
        self.assertIsNone(d.sanitized_args)


if __name__ == "__main__":
    unittest.main()
