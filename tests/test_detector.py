"""Detector parity tests against Hush's shared fixtures."""

from __future__ import annotations

import json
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


if __name__ == "__main__":
    unittest.main()
