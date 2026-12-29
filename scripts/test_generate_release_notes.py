#!/usr/bin/env python3
"""Unit tests for scripts/generate-release-notes.py."""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).with_name("generate-release-notes.py")
SPEC = importlib.util.spec_from_file_location("generate_release_notes", SCRIPT_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


def _git(cwd: pathlib.Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def _commit(cwd: pathlib.Path, message: str, filename: str, content: str) -> None:
    (cwd / filename).write_text(content, encoding="utf-8")
    _git(cwd, "add", filename)
    _git(cwd, "commit", "-m", message)


class TestParseAndRender(unittest.TestCase):
    def test_parse_conventional_variants_and_breaking_changes(self) -> None:
        feat = MOD.parse_commit("aaa1111", "aaa1111", "feat(core): add org cipher endpoint")
        self.assertEqual(feat.section, MOD.SECTION_FEATURES)
        self.assertEqual(feat.scope, "core")
        self.assertFalse(feat.breaking)

        multi_scope = MOD.parse_commit("bbb2222", "bbb2222", "fix(api,core): route org creates")
        self.assertEqual(multi_scope.section, MOD.SECTION_FIXES)
        self.assertEqual(multi_scope.scope, "api,core")

        bang = MOD.parse_commit("ccc3333", "ccc3333", "feat(cli)!: drop legacy flag")
        self.assertTrue(bang.breaking)
        self.assertEqual(bang.breaking_description, "drop legacy flag")

        footer = MOD.parse_commit(
            "ddd4444",
            "ddd4444",
            "refactor(frb): reshape bridge dto",
            "Details\n\nBREAKING CHANGE: removed legacy DTO field",
        )
        self.assertTrue(footer.breaking)
        self.assertEqual(footer.section, MOD.SECTION_PERF_REFACTOR)
        self.assertEqual(footer.breaking_description, "removed legacy DTO field")

        other = MOD.parse_commit("eee5555", "eee5555", "Misc cleanup commit")
        self.assertEqual(other.section, MOD.SECTION_OTHER)
        self.assertIsNone(other.scope)

    def test_render_groups_deduplicates_and_links(self) -> None:
        entries = [
            MOD.parse_commit("1111111", "1111111", "feat(app)!: redesign lock screen"),
            MOD.parse_commit("2222222", "2222222", "fix(core): prevent downgrade"),
            MOD.parse_commit("3333333", "3333333", "fix(core): prevent downgrade"),
            MOD.parse_commit("4444444", "4444444", "docs: update guide"),
            MOD.parse_commit("5555555", "5555555", "Unscoped misc update"),
        ]
        md = MOD.render_release_notes(
            tag="v0.4.1",
            prev_tag="v0.4.0",
            entries=entries,
            repo="yswtrue/freshwarden",
        )
        self.assertIn("## What's Changed in v0.4.1", md)
        self.assertIn("5 commits since `v0.4.0`", md)
        self.assertIn(MOD.SECTION_BREAKING, md)
        self.assertIn(MOD.SECTION_FEATURES, md)
        self.assertIn(MOD.SECTION_FIXES, md)
        self.assertIn(MOD.SECTION_DOCS_TESTS, md)
        self.assertIn(MOD.SECTION_OTHER, md)
        self.assertNotIn(MOD.SECTION_PERF_REFACTOR, md)
        self.assertNotIn(MOD.SECTION_PACKAGING_CI, md)
        self.assertEqual(md.count("prevent downgrade"), 1)
        self.assertIn("https://github.com/yswtrue/freshwarden/commit/2222222", md)
        self.assertIn(
            "**Full Changelog**: https://github.com/yswtrue/freshwarden/compare/v0.4.0...v0.4.1",
            md,
        )
        self.assertIn("SHA256SUMS.txt", md)
        self.assertLess(md.index(MOD.SECTION_BREAKING), md.index(MOD.SECTION_FEATURES))
        self.assertLess(md.index(MOD.SECTION_FEATURES), md.index(MOD.SECTION_FIXES))


class TestGitIntegration(unittest.TestCase):
    def _init_repo(self, path: pathlib.Path) -> None:
        _git(path, "init", "-b", "main")
        _git(path, "config", "user.email", "test@example.com")
        _git(path, "config", "user.name", "Test User")

    def test_previous_tag_resolution_stable_vs_prerelease_and_initial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            self._init_repo(repo)
            _commit(repo, "feat: initial commit", "a.txt", "1")
            self.assertIsNone(MOD.resolve_previous_tag("v0.1.0", "HEAD", repo))

            _git(repo, "tag", "v0.1.0")
            _commit(repo, "feat: beta work", "a.txt", "2")
            _git(repo, "tag", "v0.2.0-beta.1")
            _commit(repo, "fix(core): final tweak", "a.txt", "3")

            # Previewing stable v0.2.0 before tagging skips prerelease v0.2.0-beta.1
            self.assertEqual(MOD.resolve_previous_tag("v0.2.0", "HEAD", repo), "v0.1.0")
            # Previewing prerelease v0.2.0-beta.2 picks v0.2.0-beta.1
            self.assertEqual(
                MOD.resolve_previous_tag("v0.2.0-beta.2", "HEAD", repo), "v0.2.0-beta.1"
            )
            # After tagging final v0.2.0, prerelease v0.2.1-beta.1 picks v0.2.0 (not v0.2.0-beta.1)
            _git(repo, "tag", "v0.2.0")
            self.assertEqual(
                MOD.resolve_previous_tag("v0.2.1-beta.1", "HEAD", repo), "v0.2.0"
            )

    def test_cli_end_to_end_and_empty_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            self._init_repo(repo)
            _commit(repo, "feat: initial release", "app.txt", "v1")
            _git(repo, "tag", "v1.0.0")
            _commit(repo, "feat(ui): add dark badge", "ui.txt", "dark")
            _commit(repo, "fix(api,core): handle org cipher create", "api.txt", "org")
            _commit(repo, "ci: speed up cache", "ci.txt", "cache")
            _git(repo, "tag", "v1.1.0")

            out_file = repo / "out" / "notes.md"
            rc = MOD.main(
                [
                    "--tag",
                    "v1.1.0",
                    "--repo",
                    "acme/freshwarden",
                    "--repo-dir",
                    str(repo),
                    "--output",
                    str(out_file),
                ]
            )
            self.assertEqual(rc, 0)
            notes = out_file.read_text(encoding="utf-8")
            self.assertIn("3 commits since `v1.0.0`", notes)
            self.assertIn("- **ui**: add dark badge", notes)
            self.assertIn("- **api,core**: handle org cipher create", notes)
            self.assertIn("- speed up cache", notes)
            self.assertNotIn("initial release", notes)
            self.assertIn("https://github.com/acme/freshwarden/compare/v1.0.0...v1.1.0", notes)

            empty_notes = MOD.generate_release_notes(
                tag="v1.1.1",
                prev_tag="v1.1.0",
                repo="acme/freshwarden",
                repo_dir=repo,
            )
            self.assertIn("0 commits since `v1.1.0`", empty_notes)
            self.assertIn("No code changes since `v1.1.0`.", empty_notes)


if __name__ == "__main__":
    unittest.main()
