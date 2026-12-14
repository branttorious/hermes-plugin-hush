"""Tests for memory-only exact-identity AliasSession and rehydration."""

from __future__ import annotations

import unittest

from hush.aliases import AliasError, AliasSession, AliasSessionManager
from hush.detector import Finding, RuleDetector, utf16_len


def _whole_finding(text: str, kind: str, label: str | None = None) -> Finding:
    u16 = utf16_len(text)
    return Finding(
        id=0,
        kind=kind,
        custom_label=label,
        start=0,
        end=u16,
        reason="manual",
        char_start=0,
        char_end=len(text),
    )


class TestAliasSession(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = RuleDetector()
        self.now = 1000.0
        self.clock = lambda: self.now

    def _mask(self, session: AliasSession, text: str, *, strict: bool = False) -> str:
        findings = self.detector.detect(text)
        if strict:
            return session.mask_text_strict(text, findings)
        return session.mask_text(text, findings)

    def test_exact_identity_and_session_lifecycle(self) -> None:
        s = AliasSession(clock=self.clock, active=False)
        # Inactive stateless fallback
        self.assertEqual(self._mask(s, "a@example.test", strict=True), "[EMAIL_1]")
        self.assertEqual(self._mask(s, "b@example.test", strict=True), "[EMAIL_1]")
        self.assertEqual(s.mapping_count, 0)

        s.transition(True)
        self.assertEqual(self._mask(s, "a@example.test"), "[EMAIL_1]")
        self.assertEqual(self._mask(s, "b@example.test"), "[EMAIL_2]")
        self.assertEqual(self._mask(s, "a@example.test"), "[EMAIL_1]")
        self.assertEqual(self._mask(s, "A@example.test"), "[EMAIL_3]")

        for val, kind, label, expected in (
            ("Zoë", "NAME", None, "[NAME_1]"),
            ("zoë", "NAME", None, "[NAME_2]"),
            ("Zoë", "CUSTOM", "PROJECT", "[PROJECT_1]"),
            ("Zoë", "CUSTOM", "CLIENT", "[CLIENT_1]"),
        ):
            self.assertEqual(
                s.mask_text(val, [_whole_finding(val, kind, label)]),
                expected,
            )

        s.transition(False)
        self.assertEqual(s.mapping_count, 0)
        s.transition(True)
        self.assertEqual(self._mask(s, "b@example.test"), "[EMAIL_1]")

    def test_collision_skipping_and_strict_collision_error(self) -> None:
        s = AliasSession(clock=self.clock, active=True)
        self.assertEqual(
            self._mask(s, "[EMAIL_1] a@example.test", strict=True),
            "[EMAIL_1] [EMAIL_2]",
        )
        with self.assertRaisesRegex(AliasError, "aliasCollision"):
            self._mask(s, "[EMAIL_2] b@example.test", strict=True)
        self.assertEqual(s.mapping_count, 1)
        self.assertEqual(self._mask(s, "b@example.test", strict=True), "[EMAIL_3]")

    def test_atomic_limit_failure(self) -> None:
        s = AliasSession(clock=self.clock, max_mappings=1, active=True)
        with self.assertRaisesRegex(AliasError, "aliasLimit"):
            self._mask(s, "a@example.test b@example.test")
        # Atomic: first email must not have been committed either.
        self.assertEqual(s.mapping_count, 0)

    def test_idle_expiry_wipes_mappings(self) -> None:
        s = AliasSession(idle_seconds=60, clock=self.clock, active=True)
        self.assertEqual(self._mask(s, "alice@example.com"), "[EMAIL_1]")
        self.assertEqual(s.mapping_count, 1)

        self.now += 61.0
        status = s.status()
        self.assertFalse(status.active)
        self.assertEqual(status.mapping_count, 0)

        rehydrated = s.rehydrate_text("Send to [EMAIL_1]")
        self.assertEqual(rehydrated.replaced_count, 0)
        self.assertEqual(rehydrated.unknown_tokens, ("[EMAIL_1]",))

    def test_rehydrate_roundtrip_and_unknown_tokens(self) -> None:
        s = AliasSession(clock=self.clock, active=True)
        masked = self._mask(s, "Contact alice@example.com and bob@example.com")
        self.assertEqual(masked, "Contact [EMAIL_1] and [EMAIL_2]")

        res = s.rehydrate_text("To: [EMAIL_1], CC: [EMAIL_2]")
        self.assertEqual(res.text, "To: alice@example.com, CC: bob@example.com")
        self.assertEqual(res.replaced_count, 2)
        self.assertEqual(res.unknown_tokens, ())

        partial = s.rehydrate_text("To: [EMAIL_1], Bad: [EMAIL_99]")
        self.assertEqual(partial.replaced_count, 1)
        self.assertEqual(partial.unknown_tokens, ("[EMAIL_99]",))

    def test_manager_isolates_sessions(self) -> None:
        mgr = AliasSessionManager(clock=self.clock)
        s1 = mgr.get("sess-1")
        s2 = mgr.get("sess-2")
        self.assertEqual(self._mask(s1, "alice@example.com"), "[EMAIL_1]")
        self.assertEqual(self._mask(s2, "bob@example.com"), "[EMAIL_1]")
        self.assertEqual(s1.rehydrate_text("[EMAIL_1]").text, "alice@example.com")
        self.assertEqual(s2.rehydrate_text("[EMAIL_1]").text, "bob@example.com")
        self.assertTrue(mgr.delete("sess-1"))
        self.assertEqual(mgr.get("sess-1").mapping_count, 0)


if __name__ == "__main__":
    unittest.main()
