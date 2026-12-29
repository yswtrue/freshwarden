#!/usr/bin/env python3
"""Publish FreshWarden MV3 browser extension bundles to Chrome Web Store and Edge Add-ons.

Uses Python standard library only. When required credentials are missing, exits 0
with a clear SKIP line unless `--require-credentials` is passed.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import posixpath
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any, Callable, Mapping

CHROME_TOKEN_URL = "https://oauth2.googleapis.com/token"
CHROME_UPLOAD_URL = "https://www.googleapis.com/upload/chromewebstore/v1.1/items/{extension_id}"
CHROME_PUBLISH_URL = "https://www.googleapis.com/chromewebstore/v1.1/items/{extension_id}/publish"

EDGE_BASE_URL = "https://api.addons.microsoftedge.microsoft.com/v1"

CHROME_REQUIRED_ENV = (
    "CHROME_EXTENSION_ID",
    "CHROME_CLIENT_ID",
    "CHROME_CLIENT_SECRET",
    "CHROME_REFRESH_TOKEN",
)
EDGE_REQUIRED_ENV = (
    "EDGE_PRODUCT_ID",
    "EDGE_CLIENT_ID",
    "EDGE_API_KEY",
)

ALLOWED_CHROME_PUBLISH_TARGETS = ("default", "trustedTesters")
CHROME_ACCEPTED_PUBLISH_STATUSES = {"OK", "ITEM_PENDING_REVIEW", "PUBLISHED"}


class PublishError(RuntimeError):
    """Raised when archive validation or store publishing fails."""


def _missing_env(keys: tuple[str, ...], env: Mapping[str, str]) -> list[str]:
    return [key for key in keys if not env.get(key, "").strip()]


def _redact(text: str, secrets: tuple[str, ...]) -> str:
    result = text
    for secret in secrets:
        if secret:
            result = result.replace(secret, "[REDACTED]")
    return result


def validate_extension_zip(zip_path: pathlib.Path) -> dict[str, Any]:
    """Validate that `zip_path` is a ZIP archive containing `manifest.json` at its root."""
    if not zip_path.is_file():
        raise PublishError(f"Extension archive not found: {zip_path}")
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            names = [info.filename for info in infos]
            for info in infos:
                name = info.filename
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise PublishError(f"Extension archive must not contain symlinks: {name}")
                normalized = name.replace("\\", "/")
                parts = normalized.split("/")
                if normalized.startswith("/") or ".." in parts or posixpath.normpath(normalized).startswith(".."):
                    raise PublishError(f"Extension archive contains unsafe path: {name}")
            if "manifest.json" not in names:
                nested = [n for n in names if n.endswith("/manifest.json")]
                hint = f" (found nested: {nested[0]})" if nested else ""
                raise PublishError(
                    f"Extension archive must contain manifest.json at the ZIP root: {zip_path}{hint}"
                )
            raw_manifest = zf.read("manifest.json").decode("utf-8")
    except zipfile.BadZipFile as exc:
        raise PublishError(f"Invalid ZIP archive {zip_path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise PublishError(f"manifest.json in {zip_path} is not valid UTF-8: {exc}") from exc

    try:
        manifest = json.loads(raw_manifest)
    except json.JSONDecodeError as exc:
        raise PublishError(f"manifest.json in {zip_path} is not valid JSON: {exc}") from exc

    if not isinstance(manifest, dict):
        raise PublishError(f"manifest.json root must be a JSON object: {zip_path}")
    if manifest.get("manifest_version") != 3:
        raise PublishError(
            f"manifest.json must declare manifest_version 3, got {manifest.get('manifest_version')!r}"
        )
    if not isinstance(manifest.get("version"), str) or not manifest["version"].strip():
        raise PublishError("manifest.json must declare a non-empty string version")
    return manifest


def _http_request(
    url: str,
    *,
    method: str,
    headers: Mapping[str, str],
    data: bytes | None = None,
    opener: Callable[..., Any] | None = None,
    secrets: tuple[str, ...] = (),
    timeout: float = 60.0,
) -> tuple[int, Mapping[str, str], bytes]:
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers))
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            resp_headers = resp.headers
            body = resp.read()
            return int(status), resp_headers, body
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            err_body = ""
        safe_body = _redact(err_body.strip()[:500], secrets)
        detail = f": {safe_body}" if safe_body else ""
        raise PublishError(f"HTTP {exc.code} from {method} {url}{detail}") from exc
    except urllib.error.URLError as exc:
        safe_reason = _redact(str(exc.reason), secrets)
        raise PublishError(f"Network error calling {method} {url}: {safe_reason}") from exc


def _parse_json_bytes(body: bytes, context: str, secrets: tuple[str, ...] = ()) -> dict[str, Any]:
    text = body.decode("utf-8", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        snippet = _redact(text.strip()[:300], secrets)
        raise PublishError(f"Invalid JSON response from {context}: {snippet}") from exc
    if not isinstance(data, dict):
        raise PublishError(f"Expected JSON object from {context}")
    return data


def _extract_location_op_id(headers: Mapping[str, str], context: str) -> str:
    location = headers.get("Location") or headers.get("location") or ""
    if not location:
        raise PublishError(f"Missing Location header in {context} response")
    cleaned = location.rstrip("/")
    op_id = cleaned.rsplit("/", 1)[-1].strip()
    if not op_id:
        raise PublishError(f"Could not extract operation ID from Location header in {context}")
    return op_id


def publish_chrome(
    zip_path: pathlib.Path,
    *,
    env: Mapping[str, str] | None = None,
    publish_target: str | None = None,
    require_credentials: bool = False,
    dry_run: bool = False,
    opener: Callable[..., Any] | None = None,
) -> int:
    """Upload and publish a Chrome MV3 ZIP package using Chrome Web Store API v1.1."""
    environ = os.environ if env is None else env
    target = (
        publish_target
        if publish_target is not None
        else environ.get("CHROME_PUBLISH_TARGET", "default").strip() or "default"
    )
    if target not in ALLOWED_CHROME_PUBLISH_TARGETS:
        raise PublishError(
            f"Invalid publish target {target!r}; expected one of {ALLOWED_CHROME_PUBLISH_TARGETS}"
        )

    missing = _missing_env(CHROME_REQUIRED_ENV, environ)
    if missing:
        msg = f"SKIP: Chrome Web Store publishing skipped (missing: {', '.join(missing)})"
        if require_credentials:
            print(msg, file=sys.stderr)
            return 2
        print(msg)
        return 0

    manifest = validate_extension_zip(zip_path)
    extension_id = environ["CHROME_EXTENSION_ID"].strip()
    client_id = environ["CHROME_CLIENT_ID"].strip()
    client_secret = environ["CHROME_CLIENT_SECRET"].strip()
    refresh_token = environ["CHROME_REFRESH_TOKEN"].strip()
    secrets = (client_secret, refresh_token)

    if dry_run:
        print(
            f"DRY-RUN: would upload and publish Chrome Web Store item {extension_id} "
            f"v{manifest['version']} from {zip_path} (publishTarget={target})"
        )
        return 0

    token_form = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
    ).encode("utf-8")
    _, _, token_body = _http_request(
        CHROME_TOKEN_URL,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data=token_form,
        opener=opener,
        secrets=secrets,
    )
    token_data = _parse_json_bytes(token_body, "OAuth2 token endpoint", secrets=secrets)
    access_token = token_data.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise PublishError("OAuth2 token response did not contain access_token")
    all_secrets = (client_secret, refresh_token, access_token)

    zip_bytes = zip_path.read_bytes()
    upload_url = CHROME_UPLOAD_URL.format(extension_id=urllib.parse.quote(extension_id, safe=""))
    _, _, upload_body = _http_request(
        upload_url,
        method="PUT",
        headers={
            "Authorization": f"Bearer {access_token}",
            "x-goog-api-version": "2",
            "Content-Type": "application/zip",
        },
        data=zip_bytes,
        opener=opener,
        secrets=all_secrets,
    )
    upload_data = _parse_json_bytes(upload_body, "Chrome Web Store upload", secrets=all_secrets)
    upload_state = upload_data.get("uploadState")
    if upload_state != "SUCCESS":
        item_error = _redact(json.dumps(upload_data.get("itemError", [])), all_secrets)
        raise PublishError(
            f"Chrome Web Store upload failed (uploadState={upload_state!r}, itemError={item_error})"
        )

    query = urllib.parse.urlencode({"publishTarget": target})
    publish_url = (
        f"{CHROME_PUBLISH_URL.format(extension_id=urllib.parse.quote(extension_id, safe=''))}?{query}"
    )
    _, _, publish_body = _http_request(
        publish_url,
        method="POST",
        headers={
            "Authorization": f"Bearer {access_token}",
            "x-goog-api-version": "2",
            "Content-Length": "0",
        },
        data=b"",
        opener=opener,
        secrets=all_secrets,
    )
    publish_data = _parse_json_bytes(publish_body, "Chrome Web Store publish", secrets=all_secrets)
    statuses = publish_data.get("status", [])
    if not isinstance(statuses, list) or not any(
        s in CHROME_ACCEPTED_PUBLISH_STATUSES for s in statuses
    ):
        safe_status = _redact(json.dumps(statuses), all_secrets)
        safe_detail = _redact(json.dumps(publish_data.get("statusDetail", [])), all_secrets)
        raise PublishError(
            f"Chrome Web Store publish rejected (status={safe_status}, statusDetail={safe_detail})"
        )

    print(
        f"Chrome Web Store published item {extension_id} v{manifest['version']} "
        f"(publishTarget={target}, status={', '.join(str(s) for s in statuses)})"
    )
    return 0


def _poll_edge_operation(
    url: str,
    *,
    headers: Mapping[str, str],
    context: str,
    poll_interval: float,
    poll_timeout: float,
    opener: Callable[..., Any] | None,
    sleep_fn: Callable[[float], None],
    secrets: tuple[str, ...],
) -> None:
    deadline = time.monotonic() + max(0.0, poll_timeout)
    while True:
        _, _, body = _http_request(
            url,
            method="GET",
            headers=headers,
            opener=opener,
            secrets=secrets,
        )
        payload = _parse_json_bytes(body, context, secrets=secrets)
        status = payload.get("status")
        if status == "Succeeded":
            return
        if status == "Failed":
            detail_parts = []
            for key in ("errorCode", "message", "errors"):
                if payload.get(key):
                    detail_parts.append(f"{key}={payload[key]!r}")
            detail = _redact(", ".join(detail_parts)[:500], secrets)
            raise PublishError(f"Edge Add-ons {context} failed: {detail or 'unknown error'}")
        if time.monotonic() >= deadline:
            raise PublishError(
                f"Edge Add-ons {context} timed out after {poll_timeout}s (last status={status!r})"
            )
        sleep_fn(poll_interval)


def publish_edge(
    zip_path: pathlib.Path,
    *,
    env: Mapping[str, str] | None = None,
    version: str | None = None,
    poll_interval: float = 5.0,
    poll_timeout: float = 300.0,
    require_credentials: bool = False,
    dry_run: bool = False,
    opener: Callable[..., Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    """Upload and publish a ZIP package using Microsoft Edge Add-ons Publish API v1.1."""
    environ = os.environ if env is None else env
    missing = _missing_env(EDGE_REQUIRED_ENV, environ)
    if missing:
        msg = f"SKIP: Microsoft Edge Add-ons publishing skipped (missing: {', '.join(missing)})"
        if require_credentials:
            print(msg, file=sys.stderr)
            return 2
        print(msg)
        return 0

    manifest = validate_extension_zip(zip_path)
    release_version = (version or manifest["version"]).strip()
    product_id = environ["EDGE_PRODUCT_ID"].strip()
    client_id = environ["EDGE_CLIENT_ID"].strip()
    api_key = environ["EDGE_API_KEY"].strip()
    secrets = (api_key,)

    if dry_run:
        print(
            f"DRY-RUN: would upload and publish Edge Add-ons product {product_id} "
            f"v{release_version} from {zip_path}"
        )
        return 0

    auth_headers = {
        "Authorization": f"ApiKey {api_key}",
        "X-ClientID": client_id,
    }
    quoted_product_id = urllib.parse.quote(product_id, safe="")

    upload_url = f"{EDGE_BASE_URL}/products/{quoted_product_id}/submissions/draft/package"
    _, upload_headers, _ = _http_request(
        upload_url,
        method="POST",
        headers={
            **auth_headers,
            "Content-Type": "application/zip",
        },
        data=zip_path.read_bytes(),
        opener=opener,
        secrets=secrets,
    )
    upload_op_id = _extract_location_op_id(upload_headers, "Edge package upload")
    upload_status_url = (
        f"{EDGE_BASE_URL}/products/{quoted_product_id}/submissions/draft/package/operations/"
        f"{urllib.parse.quote(upload_op_id, safe='')}"
    )
    _poll_edge_operation(
        upload_status_url,
        headers=auth_headers,
        context="package upload",
        poll_interval=poll_interval,
        poll_timeout=poll_timeout,
        opener=opener,
        sleep_fn=sleep_fn,
        secrets=secrets,
    )

    submit_url = f"{EDGE_BASE_URL}/products/{quoted_product_id}/submissions"
    notes_payload = json.dumps({"notes": f"Automated release v{release_version}"}).encode("utf-8")
    _, submit_headers, _ = _http_request(
        submit_url,
        method="POST",
        headers={
            **auth_headers,
            "Content-Type": "application/json",
        },
        data=notes_payload,
        opener=opener,
        secrets=secrets,
    )
    submit_op_id = _extract_location_op_id(submit_headers, "Edge submission publish")
    submit_status_url = (
        f"{EDGE_BASE_URL}/products/{quoted_product_id}/submissions/operations/"
        f"{urllib.parse.quote(submit_op_id, safe='')}"
    )
    _poll_edge_operation(
        submit_status_url,
        headers=auth_headers,
        context="submission publish",
        poll_interval=poll_interval,
        poll_timeout=poll_timeout,
        opener=opener,
        sleep_fn=sleep_fn,
        secrets=secrets,
    )

    print(
        f"Microsoft Edge Add-ons published product {product_id} v{release_version} "
        f"(uploadOp={upload_op_id}, publishOp={submit_op_id})"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Publish FreshWarden MV3 browser extension packages to store APIs."
    )
    sub = parser.add_subparsers(dest="store", required=True)

    chrome = sub.add_parser("chrome", help="Publish to Chrome Web Store (API v1.1 + OAuth2)")
    chrome.add_argument("--zip", required=True, type=pathlib.Path, help="Path to Chrome MV3 ZIP")
    chrome.add_argument(
        "--publish-target",
        choices=ALLOWED_CHROME_PUBLISH_TARGETS,
        default=None,
        help="Override CHROME_PUBLISH_TARGET (default: default)",
    )
    chrome.add_argument(
        "--require-credentials",
        action="store_true",
        help="Exit non-zero instead of skipping when credentials are unset",
    )
    chrome.add_argument("--dry-run", action="store_true", help="Validate ZIP without calling APIs")

    edge = sub.add_parser("edge", help="Publish to Microsoft Edge Add-ons (Publish API v1.1)")
    edge.add_argument("--zip", required=True, type=pathlib.Path, help="Path to Edge/Chrome MV3 ZIP")
    edge.add_argument("--version", default=None, help="Release version label for submission notes")
    edge.add_argument(
        "--poll-interval", type=float, default=5.0, help="Seconds between status polls"
    )
    edge.add_argument("--poll-timeout", type=float, default=300.0, help="Max poll wait seconds")
    edge.add_argument(
        "--require-credentials",
        action="store_true",
        help="Exit non-zero instead of skipping when credentials are unset",
    )
    edge.add_argument("--dry-run", action="store_true", help="Validate ZIP without calling APIs")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.store == "chrome":
            return publish_chrome(
                args.zip,
                publish_target=args.publish_target,
                require_credentials=args.require_credentials,
                dry_run=args.dry_run,
            )
        if args.store == "edge":
            return publish_edge(
                args.zip,
                version=args.version,
                poll_interval=args.poll_interval,
                poll_timeout=args.poll_timeout,
                require_credentials=args.require_credentials,
                dry_run=args.dry_run,
            )
        parser.error(f"Unknown store subcommand: {args.store}")
    except PublishError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
