#!/usr/bin/env python3
"""Keyhound unit tests — stdlib only: python3 -m unittest -v"""
import unittest
from datetime import date

import server


class ScanText(unittest.TestCase):
    def test_aws_key_masked(self):
        f = server.scan_text("key = AKIAIOSFODNN7EXAMPLE1\n")
        # placeholder filter: EXAMPLE lines are skipped
        self.assertEqual(f, [])
        f = server.scan_text("aws: AKIAZZZZZZZZZZZZZZZZ\n")
        self.assertEqual(f[0]["pattern"], "aws-access-key")
        self.assertNotIn("ZZZZZZZZZZ", f[0]["masked"])

    def test_private_key_header(self):
        f = server.scan_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n")
        self.assertEqual(f[0]["pattern"], "private-key")
        self.assertEqual(f[0]["line"], 1)

    def test_github_token(self):
        f = server.scan_text("t=ghp_" + "a" * 36)
        self.assertEqual(f[0]["pattern"], "github-token")

    def test_env_reference_not_flagged(self):
        self.assertEqual(
            server.scan_text("api_key = os.environ['API_KEY']\n"), [])


class RiskyPath(unittest.TestCase):
    def test_risky(self):
        for p in (".env", "config/.env.production", "id_rsa",
                  "certs/server.pem", "credentials.json"):
            self.assertTrue(server.risky_path(p), p)

    def test_safe(self):
        for p in (".env.example", "README.md", "src/main.py",
                  "docs/secrets.md"):
            self.assertFalse(server.risky_path(p), p)


class Brief(unittest.TestCase):
    def test_overdue_wins(self):
        state = {"notes": [], "scans": [], "tasks": [
            {"text": "old", "due": "2026-12-01", "done": False},
            {"text": "today", "due": "2026-12-30", "done": False}]}
        b = server.brief(state, today=date(2026, 12, 30))
        self.assertIn("overdue", b["next_move"])
        self.assertEqual(len(b["due_today"]), 1)

    def test_new_finding_next(self):
        state = {"notes": [], "tasks": [], "scans": [
            {"ts": "t", "findings": [1], "fixed": [],
             "new": [{"kind": "aws-access-key", "repo": "o/r",
                      "path": ".env", "severity": "high"}]}]}
        b = server.brief(state, today=date(2026, 12, 30))
        self.assertIn("Rotate", b["next_move"])


class Severity(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(server.severity(
            {"kind": "aws-access-key", "path": "app.py"}, False), "high")
        self.assertEqual(server.severity(
            {"kind": "aws-access-key", "path": "testdata/x.py"}, False), "low")
        self.assertEqual(server.severity(
            {"kind": "risky-filename", "path": ".env"}, False), "medium")
        self.assertEqual(server.severity(
            {"kind": "risky-filename", "path": "helm/templates/secret.yaml"},
            True), "low")


if __name__ == "__main__":
    unittest.main()
