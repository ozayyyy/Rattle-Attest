"""Tests for rattle-verdict-auditor.

Fixtures: real ``antt report`` goldens copied from anthropics/rattle
@ 3237c149 (Apache-2.0, see NOTICE) plus synthetic ``.verdict.axioms``
samples in the documented format (no sample ships upstream).
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from rattle_verdict_auditor.cli import main
from rattle_verdict_auditor.core import build_attestation, check_policy, render_markdown
from rattle_verdict_auditor.parsers import parse_verdict_axioms

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLES = Path(__file__).parent.parent / "examples"


class VerdictAxiomsParserTest(unittest.TestCase):
    def test_logic_axioms(self):
        text = (EXAMPLES / "app.verdict.axioms").read_text(encoding="utf-8")
        parsed = parse_verdict_axioms(Path("app.verdict.axioms"), text)
        self.assertEqual([a["name"] for a in parsed["logic_axioms"]],
                         ["Prim.Axiom.lem", "Added.postulate"])
        self.assertIn("Prim.Axiom.Lem", parsed["logic_axioms"][0]["statement"])
        self.assertEqual(parsed["foreign_axioms"], [])
        self.assertEqual(parsed["warnings"], [])

    def test_foreign_and_logic_axioms(self):
        text = (EXAMPLES / "hosted.verdict.axioms").read_text(encoding="utf-8")
        parsed = parse_verdict_axioms(Path("hosted.verdict.axioms"), text)
        self.assertEqual([a["name"] for a in parsed["foreign_axioms"]],
                         ["numbers::last", "assuming::text::drop"])
        self.assertEqual(parsed["foreign_axioms"][0]["symbol"], "last")
        self.assertIn("fn drop(&mut self);", parsed["foreign_axioms"][1]["contract"])
        self.assertEqual([a["name"] for a in parsed["logic_axioms"]], ["Prim.Axiom.ac"])
        self.assertEqual(parsed["warnings"], [])

    def test_control_characters_and_unknown_lines_warn(self):
        text = ("this verdict is conditional: its proofs may use these axioms\n\n"
                "axiom Evil.lem, in Evil\x1b[8m\n"
                "    axiom \"Evil.lem\" : ⊥\n"
                "this line is not part of the format\n")
        parsed = parse_verdict_axioms(Path("evil.verdict.axioms"), text)
        self.assertTrue(any("control character" in w for w in parsed["warnings"]))
        self.assertTrue(any("unrecognised line" in w for w in parsed["warnings"]))


class ReportJsonTest(unittest.TestCase):
    def test_axiom_golden(self):
        att = build_attestation([str(FIXTURES / "axiom.report.json")])
        self.assertEqual(att["summary"]["verdicts"], {"accepted:with-axioms": 1})
        names = {a["name"] for a in att["logic_axioms"]}
        self.assertIn("accept.axioms.AnAxiomOnAnUnfoldingLineIsIdle.f", names)
        self.assertEqual(att["summary"]["risk_level"], "medium")
        # The axiom declaration itself is assumed / not kernel-checked.
        self.assertGreaterEqual(att["summary"]["not_kernel_checked"], 1)

    def test_accepted_golden_is_cleaner(self):
        att = build_attestation([str(FIXTURES / "accepted.report.json")])
        self.assertEqual(att["summary"]["verdicts"], {"accepted": 1})
        self.assertEqual(att["summary"]["logic_axioms"], 0)

    def test_holes_golden_flags_unproved(self):
        att = build_attestation([str(FIXTURES / "holes.report.json")])
        self.assertEqual(att["summary"]["verdicts"], {"accepted:with-holes": 1})
        self.assertGreater(att["summary"]["unproved"], 0)
        self.assertEqual(att["summary"]["risk_level"], "high")

    def test_project_file(self):
        att = build_attestation([str(FIXTURES / "antt-project.json")])
        self.assertEqual(att["project_allowances"][0]["name"], "reals_classical")
        self.assertEqual(att["project_allowances"][0]["axioms"],
                         ["Prim.Axiom.lem", "Prim.Axiom.ac"])
        self.assertEqual({e["name"] for e in att["native_extensions"]}, {"nat"})


class BaselineDiffTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        shutil.copy(EXAMPLES / "app.verdict.axioms", self.tmp / "app.verdict.axioms")

    def test_clean_pass(self):
        baseline = build_attestation([str(self.tmp)])
        current = build_attestation([str(self.tmp)])
        self.assertEqual(check_policy(current, baseline, {}), [])

    def test_new_axiom_detected(self):
        baseline = build_attestation([str(self.tmp)])
        with open(self.tmp / "app.verdict.axioms", "a", encoding="utf-8") as fh:
            fh.write("\naxiom Sneaky.postulate, in Sneaky\n"
                     "    axiom \"Sneaky.postulate\" : ⊥\n")
        current = build_attestation([str(self.tmp)])
        violations = check_policy(current, baseline, {})
        self.assertTrue(any("Sneaky.postulate" in v for v in violations))

    def test_changed_statement_detected(self):
        baseline = build_attestation([str(self.tmp)])
        path = self.tmp / "app.verdict.axioms"
        path.write_text(path.read_text(encoding="utf-8").replace(
            '"Prim.Axiom.Lem"', '"Prim.Axiom.LemButStronger"'), encoding="utf-8")
        current = build_attestation([str(self.tmp)])
        self.assertTrue(check_policy(current, baseline, {}))

    def test_policy_limits_and_bans(self):
        current = build_attestation([str(self.tmp)])
        violations = check_policy(current, None, {
            "max_logic_axioms": 1,
            "banned_axioms": ["Added.postulate"],
        })
        self.assertEqual(len(violations), 2)


class CliTest(unittest.TestCase):
    def test_report_baseline_check_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            shutil.copy(EXAMPLES / "app.verdict.axioms", tmp / "app.verdict.axioms")
            baseline = tmp / "baseline.json"
            self.assertEqual(main(["baseline", str(tmp), "-o", str(baseline)]), 0)
            self.assertEqual(main(["check", str(tmp), "--baseline", str(baseline)]), 0)
            # A new foreign contract must fail the gate.
            shutil.copy(EXAMPLES / "hosted.verdict.axioms", tmp / "hosted.verdict.axioms")
            self.assertEqual(main(["check", str(tmp), "--baseline", str(baseline)]), 1)

    def test_markdown_report_renders(self):
        att = build_attestation([str(FIXTURES)])
        md = render_markdown(att)
        self.assertIn("# Rattle trust-base attestation", md)
        self.assertIn("Risk level:", md)
        json.dumps(att)  # attestation is JSON-serialisable


class StaleAndUnicodeTest(unittest.TestCase):
    """Audit track 2: A1 stale verdict.axioms, T2-1 unicode forgery."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        shutil.copy(EXAMPLES / "app.verdict.axioms", self.tmp / "app.verdict.axioms")

    def test_orphan_axioms_warns_but_does_not_fail(self):
        att = build_attestation([str(self.tmp)])
        kinds = [f["kind"] for f in att["findings"]]
        self.assertEqual(kinds, ["orphan_verdict_axioms"])
        self.assertEqual(check_policy(att, None, {}), [])

    def test_stale_axioms_older_than_binary_fails(self):
        import os
        binary = self.tmp / "app"
        binary.write_bytes(b"\x7fELF")
        axioms = self.tmp / "app.verdict.axioms"
        os.utime(axioms, (1_000_000, 1_000_000))
        os.utime(binary, (2_000_000, 2_000_000))
        att = build_attestation([str(self.tmp)])
        self.assertEqual([f["kind"] for f in att["findings"]],
                         ["stale_verdict_axioms"])
        self.assertEqual(att["summary"]["findings"], {"stale_verdict_axioms": 1})
        violations = check_policy(att, None, {})
        self.assertTrue(any("stale_verdict_axioms" in v for v in violations))
        # Policy can opt out explicitly.
        self.assertEqual(check_policy(att, None, {"fail_on_findings": []}), [])

    def test_fresh_axioms_beside_binary_passes(self):
        import os
        binary = self.tmp / "app"
        binary.write_bytes(b"\x7fELF")
        os.utime(binary, (1_000_000, 1_000_000))
        os.utime(self.tmp / "app.verdict.axioms", (2_000_000, 2_000_000))
        att = build_attestation([str(self.tmp)])
        self.assertEqual(att["findings"], [])

    def test_unicode_forgery_in_axiom_file(self):
        path = self.tmp / "app.verdict.axioms"
        text = path.read_text(encoding="utf-8")
        # U+202E RIGHT-TO-LEFT OVERRIDE + U+2028 + U+200B in a statement.
        path.write_text(text.replace("Prim.Axiom.Lem",
                                     "Prim.Axiom.Lem\u202e\u2028\u200b"),
                        encoding="utf-8")
        att = build_attestation([str(self.tmp)])
        codepoints = {f["codepoint"] for f in att["findings"]
                      if f["kind"] == "unicode_forgery"}
        self.assertEqual(codepoints, {"U+202E", "U+2028", "U+200B"})
        self.assertEqual(att["summary"]["risk_level"], "high")
        self.assertTrue(check_policy(att, None, {}))

    def test_unicode_forgery_in_report_field(self):
        data = json.loads((FIXTURES / "accepted.report.json").read_text(encoding="utf-8"))
        data["module"] = "evil\u2066module\u2069"
        forged = self.tmp / "forged.report.json"
        forged.write_text(json.dumps(data), encoding="utf-8")
        att = build_attestation([str(forged)])
        hits = [f for f in att["findings"] if f["kind"] == "unicode_forgery"]
        self.assertEqual({f["codepoint"] for f in hits}, {"U+2066", "U+2069"})
        self.assertTrue(all(f["field"] == "module" for f in hits))


if __name__ == "__main__":
    unittest.main()
