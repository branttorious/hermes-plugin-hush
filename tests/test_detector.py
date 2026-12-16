"""Detector parity tests against Hush's shared fixtures."""

from __future__ import annotations

import json
import time
import unittest
from pathlib import Path

from hush.detector import CustomTerm, RuleDetector, SsnPolicy, mask, utf16_len

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestDetectorFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.detector = RuleDetector()

    def test_shared_fixtures_match(self) -> None:
        fixtures = json.loads((FIXTURES_DIR / "fixtures.json").read_text(encoding="utf-8"))
        for fixture in fixtures:
            name = fixture["name"]
            text = fixture["text"]
            findings = self.detector.detect(text, SsnPolicy.CONSERVATIVE)

            if name.startswith("email boundary:"):
                possible = self.detector.detect(text, SsnPolicy.POSSIBLE)
                self.assertEqual(possible, findings, f"{name} policy parity")

            kinds = [f.kind for f in findings]
            self.assertEqual(kinds, fixture["kinds"], name)

            if "spans" in fixture:
                for i, span in enumerate(fixture["spans"]):
                    self.assertEqual(
                        [findings[i].start, findings[i].end],
                        span,
                        f"{name} span[{i}]",
                    )
                    self.assertEqual(
                        text[findings[i].char_start : findings[i].char_end],
                        fixture["values"][i],
                        f"{name} value[{i}]",
                    )

            if "masked" in fixture:
                ids = [f.id for f in findings]
                self.assertEqual(mask(text, findings, ids), fixture["masked"], name)

            if "selected" in fixture:
                ids = [findings[idx].id for idx in fixture["selected"]]
                self.assertEqual(
                    mask(text, findings, ids),
                    fixture["selectiveMasked"],
                    name,
                )

    def test_shared_ssn_policy_fixtures_match(self) -> None:
        fixtures = json.loads((FIXTURES_DIR / "ssn-fixtures.json").read_text(encoding="utf-8"))
        for fixture in fixtures:
            name = fixture["name"]
            text = fixture["text"]
            for policy, key in (
                (SsnPolicy.CONSERVATIVE, "conservative"),
                (SsnPolicy.POSSIBLE, "possible"),
            ):
                findings = self.detector.detect(text, policy)
                spans = [[f.start, f.end] for f in findings if f.kind == "SSN"]
                self.assertEqual(spans, fixture[key], f"{name} {key}")
                for prev, curr in zip(findings, findings[1:]):
                    self.assertLessEqual(prev.char_end, curr.char_start)
                for f in findings:
                    self.assertEqual(utf16_len(text[: f.char_start]), f.start)
                    self.assertEqual(utf16_len(text[: f.char_end]), f.end)
                if name == "repeated values" and policy == SsnPolicy.POSSIBLE:
                    ids = [f.id for f in findings]
                    self.assertEqual(mask(text, findings, ids), "[SSN_1] / [SSN_1]")

    def test_unicode_offsets_and_selective_masking(self) -> None:
        text = "🔒 Zoë: a@example.com, a@example.com"
        findings = self.detector.detect(text, SsnPolicy.CONSERVATIVE)
        self.assertEqual(findings[0].start, 8)
        self.assertEqual(
            mask(text, findings, [findings[1].id]),
            "🔒 Zoë: a@example.com, [EMAIL_1]",
        )
        with self.assertRaises(ValueError):
            mask(text, findings, [])
        with self.assertRaises(ValueError):
            mask(text, findings, [999])

    def test_custom_terms(self) -> None:
        text = "Codename Project Apollo belongs to client ACME_CORP (apollo)."
        terms = [
            CustomTerm(term="Project Apollo", label="PROJECT", case_sensitive=True),
            CustomTerm(term="ACME_CORP", label="CLIENT", case_sensitive=False),
        ]
        findings = self.detector.detect(text, custom_terms=terms)
        self.assertEqual([(f.kind, f.custom_label) for f in findings], [
            ("CUSTOM", "PROJECT"),
            ("CUSTOM", "CLIENT"),
        ])
        masked = mask(text, findings, [f.id for f in findings])
        self.assertEqual(
            masked,
            "Codename [PROJECT_1] belongs to client [CLIENT_1] (apollo).",
        )

    def test_long_input_email_linear_time_and_ordinary_redaction(self) -> None:
        # 1. Long local-part-shaped sequence with no '@' must not backtrack quadratically.
        no_at = "a.b_c-" * 16_000  # 96,000 chars, zero '@'
        t0 = time.perf_counter()
        self.assertEqual(self.detector.detect(no_at), [])
        elapsed_no_at = time.perf_counter() - t0
        self.assertLess(elapsed_no_at, 0.5, f"no-@ 96KB scan took {elapsed_no_at:.3f}s")

        # 2. Long input with ordinary addresses embedded still redacts them cleanly.
        padding = "a" * 50_000
        long_with_emails = (
            f"{padding} contact alice@example.com or "
            f"`bob.smith+tag@sub.example.org` {padding}"
        )
        t1 = time.perf_counter()
        findings = self.detector.detect(long_with_emails)
        elapsed_with = time.perf_counter() - t1
        self.assertLess(elapsed_with, 0.5, f"100KB email scan took {elapsed_with:.3f}s")
        self.assertEqual(
            [long_with_emails[f.char_start : f.char_end] for f in findings],
            ["alice@example.com", "bob.smith+tag@sub.example.org"],
        )
        masked = mask(long_with_emails, findings, [f.id for f in findings])
        self.assertIn("contact [EMAIL_1] or `[EMAIL_2]`", masked)
        self.assertNotIn("alice@example.com", masked)
        self.assertNotIn("bob.smith+tag@sub.example.org", masked)

        # 3. Adversarial near-misses and over-long local parts/domains stay fast and bounded.
        adversarial = (
            "a" * 50_000 + "@example.com "
            + "a@" * 10_000 + " "
            + "ok@" + "b." * 140 + "com "
            + "x" * 64 + "@valid.example "
            + "y" * 65 + "@too-long.example"
        )
        t2 = time.perf_counter()
        adv_findings = self.detector.detect(adversarial)
        elapsed_adv = time.perf_counter() - t2
        self.assertLess(elapsed_adv, 0.5, f"adversarial scan took {elapsed_adv:.3f}s")
        self.assertEqual(
            [adversarial[f.char_start : f.char_end] for f in adv_findings],
            ["x" * 64 + "@valid.example"],
        )


if __name__ == "__main__":
    unittest.main()
