"""Tests for batch file and directory privacy auditing (`hush_audit`)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hush.batch import audit_path


class TestBatchAudit(unittest.TestCase):
    def test_directory_audit_respects_gitignore_binary_and_never_leaks_secrets(self) -> None:
        gh_token = "ghp_1234567890abcdef1234567890abcdef1234"
        db_pass = "postgres://admin:SuperSecretPass99@db.internal:5432/prod"
        pem_key = (
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk\n"
            "-----END PRIVATE KEY-----\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text("ignored.txt\nsecrets_dir/\n", encoding="utf-8")
            (root / "ignored.txt").write_text(f"TOKEN={gh_token}\n", encoding="utf-8")
            (root / "secrets_dir").mkdir()
            (root / "secrets_dir" / "leak.txt").write_text("a@example.com\n", encoding="utf-8")
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("email = dev@example.com\n", encoding="utf-8")

            (root / "app.env").write_text(
                f"GITHUB_TOKEN={gh_token}\nDATABASE_URL={db_pass}\nCONTACT=alice@acme.com\n",
                encoding="utf-8",
            )
            (root / "key.pem").write_text(pem_key, encoding="utf-8")
            (root / "clean.py").write_text("print('hello world')\n", encoding="utf-8")
            (root / "blob.bin").write_bytes(b"\x00\x01\x02ghp_1234567890abcdef1234567890abcdef1234")
            (root / "huge.log").write_text("x" * 5000, encoding="utf-8")

            report = audit_path(root, max_file_bytes=2048)

            self.assertEqual(report["scanned_files"], 4)  # .gitignore, app.env, clean.py, key.pem
            self.assertEqual(report["skipped_binary"], 1)
            self.assertEqual(report["skipped_too_large"], 1)
            self.assertEqual(report["files_with_findings"], 2)
            self.assertEqual(report["totals_by_kind"], {"EMAIL": 1, "SECRET": 3})

            # Guarantee ZERO raw secrets appear anywhere in serialized output.
            serialized = json.dumps(report)
            self.assertNotIn(gh_token, serialized)
            self.assertNotIn("SuperSecretPass99", serialized)
            self.assertNotIn("MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk", serialized)
            self.assertNotIn("alice@acme.com", serialized)

            # Verify masked context is present and useful.
            app_findings = [f for f in report["findings"] if f["file"] == "app.env"]
            self.assertEqual(len(app_findings), 3)
            self.assertIn("[SECRET_1]", app_findings[0]["masked_line"])

    def test_secrets_only_profile_and_single_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "notes.txt"
            f.write_text(
                "Contact alice@acme.com\nToken: ghp_1234567890abcdef1234567890abcdef1234\n",
                encoding="utf-8",
            )
            report = audit_path(f, profile="secrets_only")
            self.assertEqual(report["scanned_files"], 1)
            self.assertEqual(report["totals_by_kind"], {"SECRET": 1})
            self.assertEqual(report["findings"][0]["line"], 2)


if __name__ == "__main__":
    unittest.main()
