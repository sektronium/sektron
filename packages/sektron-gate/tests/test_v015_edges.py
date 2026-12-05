from __future__ import annotations

import unittest

from sektron_gate import (
    APPROVAL_SMUGGLE_KEY,
    ArgConstraint,
    GateEngine,
    Policy,
    ReasonCode,
)


class TestV015HardeningEdges(unittest.TestCase):
    def test_p1_path_required_rejects_missing_leaf_and_empty_list(self) -> None:
        c = ArgConstraint(path="observations[].contents", value_types=("string",), path_required=True)
        eng = GateEngine(Policy(allowlist=("t",), arg_constraints={"t": {"payload": c}}))

        d_missing = eng.evaluate("t", {"payload": {"observations": [{"entityName": "u"}]}})
        self.assertFalse(d_missing.allowed)
        self.assertEqual(d_missing.reason_code, ReasonCode.ARG_POLICY_VIOLATION)

        d_empty = eng.evaluate("t", {"payload": {"observations": []}})
        self.assertFalse(d_empty.allowed)
        self.assertEqual(d_empty.reason_code, ReasonCode.ARG_POLICY_VIOLATION)

        d_ok = eng.evaluate("t", {"payload": {"observations": [{"contents": "ok"}]}})
        self.assertTrue(d_ok.allowed)

        # Round-trip & compose
        rebuilt = ArgConstraint.from_dict(c.to_dict())
        self.assertTrue(rebuilt.path_required)
        c_opt = ArgConstraint(path="observations[].contents", value_types=("string",))
        self.assertTrue(c_opt.compose(c).path_required)

        with self.assertRaises(ValueError):
            ArgConstraint(path_required=True)

    def test_p2b_nested_list_brackets_matrix(self) -> None:
        c = ArgConstraint(path="matrix[][].v", value_types=("integer",))
        self.assertIsNone(c.validate({"matrix": [[{"v": 1}, {"v": 2}], [{"v": 3}]]}))
        err = c.validate({"matrix": [[{"v": 1}], [{"v": "bad"}]]})
        self.assertIsNotNone(err)
        err_shape = c.validate({"matrix": [{"v": 1}]})
        self.assertIsNotNone(err_shape)

    def test_p3_items_bound_rejects_incompatible_value_types(self) -> None:
        with self.assertRaises(ValueError):
            ArgConstraint(path="observations[].contents", max_items=5, value_types=("string",))
        # Compatible when value_types includes array
        c_ok = ArgConstraint(path="groups[].tags", max_items=3, value_types=("array",))
        self.assertIsNone(c_ok.validate({"groups": [{"tags": ["a", "b"]}]}))
        self.assertIsNotNone(c_ok.validate({"groups": [{"tags": ["a", "b", "c", "d"]}]}))

    def test_p4_sanitized_args_is_deep_copied(self) -> None:
        eng = GateEngine(Policy(allowlist=("t",)))
        orig = {"nested": {"k": "v"}, APPROVAL_SMUGGLE_KEY: "x"}
        dec = eng.evaluate("t", orig)
        self.assertTrue(dec.allowed)
        assert dec.sanitized_args is not None
        dec.sanitized_args["nested"]["k"] = "MUTATED"
        self.assertEqual(orig["nested"]["k"], "v")

    def test_p12_unknown_keys_rejected_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            Policy.from_json('{"allow_list": ["git_status"]}')
        with self.assertRaises(ValueError):
            ArgConstraint.from_dict({"max_len": 10})

    def test_p13_max_payload_bytes_must_be_positive(self) -> None:
        for bad in (0, -1, True):
            with self.assertRaises(ValueError):
                Policy(allowlist=("t",), max_payload_bytes=bad)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            Policy.from_json('{"allowlist": ["t"], "max_payload_bytes": 0}')

    def test_p15_policy_coerces_tuples_and_compose_detects_diff_paths(self) -> None:
        p_a = Policy(
            allowlist=("t",),
            arg_constraints={"t": {"payload": ArgConstraint(path="a[].x", value_types=("string",))}},
        )
        p_b = Policy(
            allowlist=("t",),
            arg_constraints={"t": {"payload": ArgConstraint(path="b[].y", value_types=("string",))}},
        )
        self.assertIsInstance(p_a.allowlist, frozenset)
        with self.assertRaises(ValueError):
            p_a.compose(p_b)
        with self.assertRaises(ValueError):
            Policy(allowlist="git_status")  # type: ignore[arg-type]

    def test_p20_canonical_json_normalizes_negative_zero(self) -> None:
        from sektron_gate.canonical import canonical_json, sha256_canonical

        self.assertEqual(canonical_json({"x": -0.0}), canonical_json({"x": 0.0}))
        self.assertEqual(
            sha256_canonical({"nested": [-0.0, {"z": -0.0}]}),
            sha256_canonical({"nested": [0.0, {"z": 0.0}]}),
        )

    def test_p21_allowed_prefixes_blocks_backslash_traversal(self) -> None:
        c = ArgConstraint(allowed_prefixes=("/safe/",), value_types=("string",))
        self.assertIsNotNone(c.validate("/safe/..\\..\\etc\\passwd"))
        self.assertIsNotNone(c.validate("/safe/sub\\..\\..\\etc\\passwd"))
        self.assertIsNone(c.validate("/safe/sub/ok.txt"))


if __name__ == "__main__":
    unittest.main()
