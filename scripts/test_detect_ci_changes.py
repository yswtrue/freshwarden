import contextlib
import importlib.util
import io
import pathlib
import tempfile
import unittest

MODULE_PATH = pathlib.Path(__file__).resolve().parent / "detect-ci-changes.py"
SPEC = importlib.util.spec_from_file_location("detect_ci_changes", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
det = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(det)


class DetectCiChangesTests(unittest.TestCase):
    def test_pure_readme_and_docs_skip_all_jobs(self):
        flags = det.classify_paths(
            [
                "README.md",
                "README.zh-CN.md",
                "docs/DEVELOPMENT.md",
                "docs/nixos-flake-and-cache.md",
                "docs/screenshots/desktop-login.png",
                "docs/superpowers/plans/example.md",
                "AGENTS.md",
                ".gitignore",
            ]
        )
        self.assertEqual(
            flags,
            {
                "lint": False,
                "rust": False,
                "license": False,
                "flutter": False,
                "browser": False,
                "nix": False,
            },
        )

    def test_browser_only_change(self):
        flags = det.classify_paths(["browser/src/popup.mjs"])
        self.assertEqual(
            flags,
            {
                "lint": True,
                "rust": False,
                "license": False,
                "flutter": False,
                "browser": True,
                "nix": True,
            },
        )

    def test_rust_core_only_change(self):
        flags = det.classify_paths(["core/crates/fw-core/src/lib.rs"])
        self.assertEqual(
            flags,
            {
                "lint": True,
                "rust": True,
                "license": False,
                "flutter": False,
                "browser": False,
                "nix": True,
            },
        )

    def test_fw_frb_change_triggers_rust_and_flutter(self):
        flags = det.classify_paths(["core/crates/fw-frb/src/api.rs"])
        self.assertEqual(
            flags,
            {
                "lint": True,
                "rust": True,
                "license": False,
                "flutter": True,
                "browser": False,
                "nix": True,
            },
        )

    def test_cargo_lock_and_deny_toml_trigger_license(self):
        lock_flags = det.classify_paths(["Cargo.lock"])
        self.assertTrue(lock_flags["license"])
        self.assertTrue(lock_flags["rust"])
        self.assertTrue(lock_flags["lint"])
        self.assertTrue(lock_flags["nix"])
        self.assertFalse(lock_flags["flutter"])
        self.assertFalse(lock_flags["browser"])

        deny_flags = det.classify_paths(["deny.toml"])
        self.assertEqual(
            deny_flags,
            {
                "lint": True,
                "rust": False,
                "license": True,
                "flutter": False,
                "browser": False,
                "nix": False,
            },
        )

        crate_cargo = det.classify_paths(["core/crates/fw-api/Cargo.toml"])
        self.assertTrue(crate_cargo["license"])
        self.assertTrue(crate_cargo["rust"])

    def test_flutter_only_change(self):
        flags = det.classify_paths(["app/lib/main.dart"])
        self.assertEqual(
            flags,
            {
                "lint": True,
                "rust": False,
                "license": False,
                "flutter": True,
                "browser": False,
                "nix": True,
            },
        )

    def test_validated_docs_trigger_lint_only(self):
        for doc in ("docs/compatibility-matrix.md", "PRIVACY.md", "docs/browser-store-publishing.md"):
            flags = det.classify_paths([doc])
            self.assertEqual(
                flags,
                {
                    "lint": True,
                    "rust": False,
                    "license": False,
                    "flutter": False,
                    "browser": False,
                    "nix": False,
                },
                msg=doc,
            )

    def test_flake_nix_triggers_nix_only(self):
        flags = det.classify_paths(["flake.nix"])
        self.assertEqual(
            flags,
            {
                "lint": False,
                "rust": False,
                "license": False,
                "flutter": False,
                "browser": False,
                "nix": True,
            },
        )

    def test_ci_yml_triggers_all_ci_jobs_but_not_nix(self):
        flags = det.classify_paths([".github/workflows/ci.yml"])
        self.assertEqual(
            flags,
            {
                "lint": True,
                "rust": True,
                "license": True,
                "flutter": True,
                "browser": True,
                "nix": False,
            },
        )

    def test_mise_and_lefthook_changes_trigger_expected_jobs(self):
        for path in ("mise.toml", "mise.lock"):
            flags = det.classify_paths([path])
            self.assertEqual(
                flags,
                {
                    "lint": True,
                    "rust": True,
                    "license": True,
                    "flutter": True,
                    "browser": True,
                    "nix": False,
                },
                msg=path,
            )
        lh = det.classify_paths(["lefthook.yml"])
        self.assertTrue(lh["lint"])
        self.assertFalse(lh["rust"])

    def test_all_flag_and_zero_sha_fail_safe(self):
        self.assertIsNone(det.resolve_changed_paths(det.ZERO_SHA, "HEAD"))
        self.assertIsNone(det.resolve_changed_paths("", "HEAD"))
        with tempfile.TemporaryDirectory() as tmp:
            out_file = pathlib.Path(tmp) / "github_output.txt"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = det.main(["--all", "--github-output", str(out_file)])
            self.assertEqual(code, 0)
            written = out_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                written,
                [
                    "lint=true",
                    "rust=true",
                    "license=true",
                    "flutter=true",
                    "browser=true",
                    "nix=true",
                ],
            )


if __name__ == "__main__":
    unittest.main()
