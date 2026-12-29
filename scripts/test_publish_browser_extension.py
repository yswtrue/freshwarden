import contextlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
import urllib.parse
import zipfile

MODULE_PATH = pathlib.Path(__file__).resolve().parent / "publish-browser-extension.py"
SPEC = importlib.util.spec_from_file_location("publish_browser_extension", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
pub = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pub)


class FakeResponse:
    def __init__(self, body: bytes = b"{}", status: int = 200, headers: dict[str, str] | None = None):
        self._body = body
        self.status = status
        self.headers = headers or {}

    def read(self) -> bytes:
        return self._body

    def getcode(self) -> int:
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def make_extension_zip(directory: pathlib.Path, *, nested: bool = False, version: str = "0.4.0") -> pathlib.Path:
    zip_path = directory / ("nested.zip" if nested else "extension.zip")
    manifest = json.dumps({"manifest_version": 3, "name": "FreshWarden", "version": version})
    prefix = "chrome/" if nested else ""
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(f"{prefix}manifest.json", manifest)
        zf.writestr(f"{prefix}background.mjs", "// worker")
    return zip_path


def get_header(request, name: str) -> str | None:
    for key, value in request.header_items():
        if key.lower() == name.lower():
            return value
    return None


class PublishBrowserExtensionTests(unittest.TestCase):
    def test_validate_extension_zip_accepts_root_manifest_and_rejects_nested(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            valid_zip = make_extension_zip(tmp_dir, nested=False, version="0.4.0")
            manifest = pub.validate_extension_zip(valid_zip)
            self.assertEqual(manifest["manifest_version"], 3)
            self.assertEqual(manifest["version"], "0.4.0")

            nested_zip = make_extension_zip(tmp_dir, nested=True)
            with self.assertRaisesRegex(pub.PublishError, "manifest.json at the ZIP root"):
                pub.validate_extension_zip(nested_zip)

    def test_validate_extension_zip_rejects_traversal_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            manifest = json.dumps({"manifest_version": 3, "name": "FW", "version": "0.4.2"})

            traversal_zip = tmp_dir / "traversal.zip"
            with zipfile.ZipFile(traversal_zip, "w") as zf:
                zf.writestr("manifest.json", manifest)
                zf.writestr("../evil.js", "// bad")
            with self.assertRaisesRegex(pub.PublishError, "unsafe path"):
                pub.validate_extension_zip(traversal_zip)

            symlink_zip = tmp_dir / "symlink.zip"
            with zipfile.ZipFile(symlink_zip, "w") as zf:
                zf.writestr("manifest.json", manifest)
                info = zipfile.ZipInfo("link.js")
                info.external_attr = (0o120777 << 16)
                zf.writestr(info, "/etc/passwd")
            with self.assertRaisesRegex(pub.PublishError, "symlinks"):
                pub.validate_extension_zip(symlink_zip)

    def test_chrome_skips_when_secrets_missing_and_fails_when_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = make_extension_zip(pathlib.Path(tmp))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = pub.publish_chrome(zip_path, env={})
            self.assertEqual(code, 0)
            self.assertIn("SKIP:", out.getvalue())

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = pub.publish_chrome(zip_path, env={}, require_credentials=True)
            self.assertEqual(code, 2)
            self.assertIn("CHROME_EXTENSION_ID", err.getvalue())

    def test_chrome_upload_and_publish_success(self):
        calls = []

        def fake_opener(req, timeout=60.0):
            calls.append(req)
            if req.full_url == pub.CHROME_TOKEN_URL:
                return FakeResponse(json.dumps({"access_token": "tok_secret_123"}).encode())
            if "/upload/chromewebstore/v1.1/items/" in req.full_url:
                return FakeResponse(json.dumps({"uploadState": "SUCCESS"}).encode())
            if req.full_url.endswith("/publish?publishTarget=trustedTesters"):
                return FakeResponse(json.dumps({"status": ["OK"]}).encode())
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        env = {
            "CHROME_EXTENSION_ID": "abcdefghijklmnopqrstuvwxyzabcdef",
            "CHROME_CLIENT_ID": "client-id",
            "CHROME_CLIENT_SECRET": "client-secret",
            "CHROME_REFRESH_TOKEN": "refresh-token",
            "CHROME_PUBLISH_TARGET": "trustedTesters",
        }
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = make_extension_zip(pathlib.Path(tmp))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = pub.publish_chrome(zip_path, env=env, opener=fake_opener)

        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 3)

        token_req, upload_req, publish_req = calls
        token_params = urllib.parse.parse_qs(token_req.data.decode("utf-8"))
        self.assertEqual(token_params["grant_type"], ["refresh_token"])
        self.assertEqual(token_params["client_id"], ["client-id"])

        self.assertEqual(upload_req.get_method(), "PUT")
        self.assertEqual(
            upload_req.full_url,
            "https://www.googleapis.com/upload/chromewebstore/v1.1/items/abcdefghijklmnopqrstuvwxyzabcdef",
        )
        self.assertEqual(get_header(upload_req, "Authorization"), "Bearer tok_secret_123")
        self.assertEqual(get_header(upload_req, "x-goog-api-version"), "2")

        self.assertEqual(publish_req.get_method(), "POST")
        self.assertEqual(
            publish_req.full_url,
            "https://www.googleapis.com/chromewebstore/v1.1/items/abcdefghijklmnopqrstuvwxyzabcdef/publish?publishTarget=trustedTesters",
        )
        self.assertEqual(get_header(publish_req, "Authorization"), "Bearer tok_secret_123")
        self.assertEqual(get_header(publish_req, "x-goog-api-version"), "2")
        self.assertNotIn("tok_secret_123", out.getvalue())

    def test_chrome_upload_failure_raises_without_leaking_token(self):
        secret_token = "super_secret_access_token_xyz"

        def fake_opener(req, timeout=60.0):
            if req.full_url == pub.CHROME_TOKEN_URL:
                return FakeResponse(json.dumps({"access_token": secret_token}).encode())
            return FakeResponse(
                json.dumps(
                    {
                        "uploadState": "FAILURE",
                        "itemError": [{"error_detail": f"bad {secret_token}"}],
                    }
                ).encode()
            )

        env = {
            "CHROME_EXTENSION_ID": "abcdefghijklmnopqrstuvwxyzabcdef",
            "CHROME_CLIENT_ID": "client-id",
            "CHROME_CLIENT_SECRET": "client-secret",
            "CHROME_REFRESH_TOKEN": "refresh-token",
        }
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = make_extension_zip(pathlib.Path(tmp))
            with self.assertRaises(pub.PublishError) as ctx:
                pub.publish_chrome(zip_path, env=env, opener=fake_opener)

        self.assertIn("FAILURE", str(ctx.exception))
        self.assertNotIn(secret_token, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

    def test_edge_skips_when_secrets_missing_and_fails_when_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = make_extension_zip(pathlib.Path(tmp))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = pub.publish_edge(zip_path, env={})
            self.assertEqual(code, 0)
            self.assertIn("SKIP:", out.getvalue())

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = pub.publish_edge(zip_path, env={}, require_credentials=True)
            self.assertEqual(code, 2)
            self.assertIn("EDGE_PRODUCT_ID", err.getvalue())

    def test_edge_v1_1_upload_poll_and_publish_success(self):
        calls = []
        sleeps = []
        upload_polls = 0

        def fake_opener(req, timeout=60.0):
            nonlocal upload_polls
            calls.append(req)
            if req.full_url.endswith("/submissions/draft/package"):
                return FakeResponse(
                    b"",
                    status=202,
                    headers={"Location": "https://api.addons.microsoftedge.microsoft.com/v1/products/prod-123/submissions/draft/package/operations/up-op-1/"},
                )
            if req.full_url.endswith("/submissions/draft/package/operations/up-op-1"):
                upload_polls += 1
                state = "InProgress" if upload_polls == 1 else "Succeeded"
                return FakeResponse(json.dumps({"status": state}).encode())
            if req.full_url.endswith("/submissions"):
                return FakeResponse(
                    b"",
                    status=202,
                    headers={"Location": "https://api.addons.microsoftedge.microsoft.com/v1/products/prod-123/submissions/operations/pub-op-9"},
                )
            if req.full_url.endswith("/submissions/operations/pub-op-9"):
                return FakeResponse(json.dumps({"status": "Succeeded"}).encode())
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        env = {
            "EDGE_PRODUCT_ID": "prod-123",
            "EDGE_CLIENT_ID": "edge-client-id",
            "EDGE_API_KEY": "edge-secret-key",
        }
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = make_extension_zip(pathlib.Path(tmp), version="0.4.0")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = pub.publish_edge(
                    zip_path,
                    env=env,
                    poll_interval=0.25,
                    poll_timeout=10.0,
                    opener=fake_opener,
                    sleep_fn=sleeps.append,
                )

        self.assertEqual(code, 0)
        self.assertEqual(sleeps, [0.25])
        self.assertEqual(len(calls), 5)

        upload_req = calls[0]
        self.assertEqual(upload_req.get_method(), "POST")
        self.assertEqual(get_header(upload_req, "Authorization"), "ApiKey edge-secret-key")
        self.assertEqual(get_header(upload_req, "X-ClientID"), "edge-client-id")
        self.assertEqual(get_header(upload_req, "Content-Type"), "application/zip")

        submit_req = calls[3]
        self.assertEqual(submit_req.get_method(), "POST")
        self.assertEqual(json.loads(submit_req.data.decode("utf-8")), {"notes": "Automated release v0.4.0"})
        self.assertNotIn("edge-secret-key", out.getvalue())

    def test_edge_operation_failed_raises(self):
        def fake_opener(req, timeout=60.0):
            if req.full_url.endswith("/submissions/draft/package"):
                return FakeResponse(
                    b"",
                    status=202,
                    headers={"Location": "https://example.invalid/operations/op-fail"},
                )
            return FakeResponse(
                json.dumps(
                    {
                        "status": "Failed",
                        "errorCode": "BadManifest",
                        "message": "Invalid manifest field",
                    }
                ).encode()
            )

        env = {
            "EDGE_PRODUCT_ID": "prod-123",
            "EDGE_CLIENT_ID": "edge-client-id",
            "EDGE_API_KEY": "edge-secret-key",
        }
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = make_extension_zip(pathlib.Path(tmp))
            with self.assertRaisesRegex(pub.PublishError, "BadManifest"):
                pub.publish_edge(
                    zip_path,
                    env=env,
                    poll_interval=0.0,
                    poll_timeout=1.0,
                    opener=fake_opener,
                    sleep_fn=lambda _: None,
                )


if __name__ == "__main__":
    unittest.main()
