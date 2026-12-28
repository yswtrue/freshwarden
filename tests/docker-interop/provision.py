#!/usr/bin/env python3
"""Ephemeral account and V2 organization provisioning helper for Dual-Docker interop tests."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_KDF_ITERATIONS = 600_000


def load_client_version(protocol_json_path: str) -> str:
    env_ver = os.environ.get("FW_BITWARDEN_CLIENT_VERSION")
    if env_ver:
        return env_ver
    with open(protocol_json_path, encoding="utf-8") as fh:
        return json.load(fh)["client_version"]


def req_json(
    method: str,
    url: str,
    payload: dict | None = None,
    *,
    token: str | None = None,
    form: bool = False,
    client_ver: str,
    label: str = "interop",
) -> tuple[int, dict | list | str]:
    headers = {
        "Bitwarden-Client-Name": "desktop",
        "Bitwarden-Client-Version": client_ver,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if payload is None:
        data = None
    elif form:
        data = urllib.parse.urlencode(payload).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw.strip().startswith(("{", "[")) else raw
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{label} {method} {url} failed HTTP {exc.code}: {body}") from exc


def extract_token_from_mailpit(mailpit_url: str, target_email: str, label: str) -> str:
    target_lower = target_email.lower()
    for _ in range(30):
        with urllib.request.urlopen(f"{mailpit_url}/api/v1/messages", timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for msg in data.get("messages", []):
            to_list = [t.get("Address", "").lower() for t in msg.get("To", [])]
            if target_lower not in to_list:
                continue
            mid = msg["ID"]
            with urllib.request.urlopen(f"{mailpit_url}/api/v1/message/{mid}", timeout=10) as mresp:
                body = json.loads(mresp.read().decode("utf-8"))
            text = (body.get("Text") or "") + "\n" + (body.get("HTML") or "")
            match = re.search(r"token=([A-Za-z0-9._\-~%+]+)", text)
            if match:
                return urllib.parse.unquote(match.group(1))
        time.sleep(1)
    raise RuntimeError(f"{label}: token not found in Mailpit for {target_email}")


def _aes256_cbc_encrypt_pkcs7(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Minimal pure-Python FIPS 197 AES-256-CBC + PKCS#7 (zero external deps)."""
    sbox = [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
    ]
    rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

    def xtime(a: int) -> int:
        return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)

    def expand(k: bytes) -> list[list[int]]:
        w = [list(k[i : i + 4]) for i in range(0, 32, 4)]
        for i in range(8, 60):
            t = w[i - 1][:]
            if i % 8 == 0:
                t = [sbox[b] for b in t[1:] + t[:1]]
                t[0] ^= rcon[i // 8 - 1]
            elif i % 8 == 4:
                t = [sbox[b] for b in t]
            w.append([a ^ b for a, b in zip(w[i - 8], t)])
        return [[b for word in w[r * 4 : (r + 1) * 4] for b in word] for r in range(15)]

    def enc_block(rk: list[list[int]], blk: bytes) -> bytes:
        s = [a ^ b for a, b in zip(blk, rk[0])]
        for r in range(1, 15):
            s = [sbox[b] for b in s]
            s = [
                s[0], s[5], s[10], s[15],
                s[4], s[9], s[14], s[3],
                s[8], s[13], s[2], s[7],
                s[12], s[1], s[6], s[11],
            ]
            if r < 14:
                ns = [0] * 16
                for c in range(4):
                    a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
                    t = a0 ^ a1 ^ a2 ^ a3
                    ns[4 * c + 0] = a0 ^ t ^ xtime(a0 ^ a1)
                    ns[4 * c + 1] = a1 ^ t ^ xtime(a1 ^ a2)
                    ns[4 * c + 2] = a2 ^ t ^ xtime(a2 ^ a3)
                    ns[4 * c + 3] = a3 ^ t ^ xtime(a3 ^ a0)
                s = ns
            s = [a ^ b for a, b in zip(s, rk[r])]
        return bytes(s)

    rk = expand(key)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    prev = iv
    out = bytearray()
    for i in range(0, len(padded), 16):
        x = bytes(a ^ b for a, b in zip(padded[i : i + 16], prev))
        prev = enc_block(rk, x)
        out.extend(prev)
    return bytes(out)


def _format_type2(iv: bytes, ct: bytes, mac: bytes) -> str:
    return (
        "2."
        + base64.b64encode(iv).decode()
        + "|"
        + base64.b64encode(ct).decode()
        + "|"
        + base64.b64encode(mac).decode()
    )


def derive_v1_keys(email: str, password: str, iterations: int) -> dict[str, str]:
    salt = email.strip().lower().encode("utf-8")
    master_key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    master_pw_hash = hashlib.pbkdf2_hmac("sha256", master_key, password.encode("utf-8"), 1, dklen=32)
    enc_key = hmac.new(master_key, b"enc\x01", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"mac\x01", hashlib.sha256).digest()
    user_key = os.urandom(64)

    iv = os.urandom(16)
    ct = _aes256_cbc_encrypt_pkcs7(enc_key, iv, user_key)
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()

    priv_iv = os.urandom(16)
    priv_ct = _aes256_cbc_encrypt_pkcs7(user_key[:32], priv_iv, b"freshwarden-interop-test-private-key")
    priv_mac = hmac.new(user_key[32:], priv_iv + priv_ct, hashlib.sha256).digest()

    return {
        "masterPasswordHash": base64.b64encode(master_pw_hash).decode(),
        "userSymmetricKey": _format_type2(iv, ct, mac),
        "publicKey": base64.b64encode(os.urandom(32)).decode(),
        "encryptedPrivateKey": _format_type2(priv_iv, priv_ct, priv_mac),
    }


def _extract_registration_token(raw_resp: dict | list | str, mailpit_url: str, email: str, label: str) -> str:
    if isinstance(raw_resp, dict):
        token = raw_resp.get("token") or raw_resp.get("emailVerificationToken")
        if token:
            return str(token)
    elif isinstance(raw_resp, str):
        stripped = raw_resp.strip()
        if stripped.startswith('"') and stripped.endswith('"'):
            return str(json.loads(stripped))
        if stripped and not stripped.startswith(("{", "[")):
            return stripped
    return extract_token_from_mailpit(mailpit_url, email, label)


def register_with_bundle(
    *,
    label: str,
    base_url: str,
    email: str,
    name: str,
    bundle: dict[str, str],
    mailpit_url: str,
    client_ver: str,
    kdf_iters: int = DEFAULT_KDF_ITERATIONS,
) -> None:
    raw_resp: dict | list | str = ""
    for attempt in range(15):
        try:
            _, raw_resp = req_json(
                "POST",
                f"{base_url}/identity/accounts/register/send-verification-email",
                {"email": email, "name": name, "receiveMarketingEmails": False},
                client_ver=client_ver,
                label=label,
            )
            break
        except RuntimeError as exc:
            if "HTTP 500" in str(exc) and attempt < 14:
                time.sleep(2)
                continue
            raise

    token = _extract_registration_token(raw_resp, mailpit_url, email, label)
    req_json(
        "POST",
        f"{base_url}/identity/accounts/register/finish",
        {
            "email": email,
            "name": name,
            "masterPasswordHash": bundle["masterPasswordHash"],
            "masterPasswordHint": "",
            "userSymmetricKey": bundle["userSymmetricKey"],
            "userAsymmetricKeys": {
                "publicKey": bundle["publicKey"],
                "encryptedPrivateKey": bundle["encryptedPrivateKey"],
            },
            "kdf": 0,
            "kdfIterations": kdf_iters,
            "emailVerificationToken": token,
        },
        client_ver=client_ver,
        label=label,
    )


def login_password_hash(
    *,
    base_url: str,
    email: str,
    master_pw_hash: str,
    device_id: str,
    client_ver: str,
    label: str,
) -> str:
    _, tok = req_json(
        "POST",
        f"{base_url}/identity/connect/token",
        {
            "grant_type": "password",
            "username": email,
            "password": master_pw_hash,
            "scope": "api offline_access",
            "client_id": "desktop",
            "deviceType": "6",
            "deviceIdentifier": device_id,
            "deviceName": "FreshWarden Interop",
        },
        form=True,
        client_ver=client_ver,
        label=label,
    )
    if not isinstance(tok, dict) or "access_token" not in tok:
        raise RuntimeError(f"{label}: unexpected token response: {tok!r}")
    return str(tok["access_token"])


def cmd_register_v1(args: argparse.Namespace) -> None:
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise RuntimeError("password must be provided on stdin")
    client_ver = load_client_version(args.protocol_json)
    bundle = derive_v1_keys(args.email, password, DEFAULT_KDF_ITERATIONS)
    register_with_bundle(
        label=args.label,
        base_url=args.url,
        email=args.email,
        name=f"FreshWarden {args.label}",
        bundle=bundle,
        mailpit_url=args.mailpit,
        client_ver=client_ver,
    )
    print(f"    {args.label}: registered {args.email}")


def cmd_provision_v2_org(args: argparse.Namespace) -> None:
    lines = sys.stdin.read().splitlines()
    if len(lines) < 2 or not lines[0] or not lines[1]:
        raise RuntimeError("owner and member passwords must be provided on stdin (2 lines)")
    owner_password, member_password = lines[0], lines[1]
    protocol_json = os.path.join(args.repo_root, "core", "bitwarden-protocol.json")
    client_ver = load_client_version(protocol_json)

    proc = subprocess.run(
        [
            "cargo", "run", "-p", "fw-core", "--example", "gen_v2_interop_material",
            "--quiet", "--", args.owner_email, str(DEFAULT_KDF_ITERATIONS),
            "--org-key-mode", "cose-encrypt",
            "--member-email", args.member_email,
        ],
        cwd=args.repo_root,
        input=f"{owner_password}\n{member_password}\n",
        text=True,
        capture_output=True,
        check=True,
    )
    mat = json.loads(proc.stdout)

    register_with_bundle(
        label="V2Owner",
        base_url=args.url,
        email=args.owner_email,
        name="FreshWarden V2 Owner",
        bundle=mat,
        mailpit_url=args.mailpit,
        client_ver=client_ver,
    )
    register_with_bundle(
        label="V2Member",
        base_url=args.url,
        email=args.member_email,
        name="FreshWarden V2 Member",
        bundle=mat["member"],
        mailpit_url=args.mailpit,
        client_ver=client_ver,
    )

    owner_token = login_password_hash(
        base_url=args.url,
        email=args.owner_email,
        master_pw_hash=mat["masterPasswordHash"],
        device_id="fw-interop-v2-owner",
        client_ver=client_ver,
        label="V2Owner",
    )
    member_token = login_password_hash(
        base_url=args.url,
        email=args.member_email,
        master_pw_hash=mat["member"]["masterPasswordHash"],
        device_id="fw-interop-v2-member",
        client_ver=client_ver,
        label="V2Member",
    )

    _, org = req_json(
        "POST",
        f"{args.url}/api/organizations",
        {
            "name": "FreshWarden V2 Org",
            "billingEmail": args.owner_email,
            "key": mat["orgKey"],
            "collectionName": mat["writableCollectionName"],
            "planType": 0,
        },
        token=owner_token,
        client_ver=client_ver,
        label="V2Owner",
    )
    org_id = org["id"]

    _, owner_sync = req_json(
        "GET", f"{args.url}/api/sync", token=owner_token, client_ver=client_ver, label="V2Owner"
    )
    writable_cols = [c for c in owner_sync.get("collections", []) if c.get("organizationId") == org_id]
    if not writable_cols:
        raise RuntimeError(f"V2 org {org_id} created without default writable collection")
    writable_col_id = writable_cols[0]["id"]

    _, ro_col = req_json(
        "POST",
        f"{args.url}/api/organizations/{org_id}/collections",
        {"name": mat["readonlyCollectionName"], "groups": [], "users": []},
        token=owner_token,
        client_ver=client_ver,
        label="V2Owner",
    )
    ro_col_id = ro_col["id"]

    req_json(
        "POST",
        f"{args.url}/api/organizations/{org_id}/users/invite",
        {
            "emails": [args.member_email],
            "type": 2,
            "accessAll": False,
            "accessSecretsManager": False,
            "collections": [
                {"id": writable_col_id, "readOnly": False, "hidePasswords": False, "manage": False},
                {"id": ro_col_id, "readOnly": True, "hidePasswords": False, "manage": False},
            ],
            "groups": [],
        },
        token=owner_token,
        client_ver=client_ver,
        label="V2Owner",
    )

    _, members = req_json(
        "GET",
        f"{args.url}/api/organizations/{org_id}/users",
        token=owner_token,
        client_ver=client_ver,
        label="V2Owner",
    )
    member_list = members.get("data", members) if isinstance(members, dict) else members
    member_entry = next(
        (m for m in member_list if (m.get("email") or "").lower() == args.member_email.lower()),
        None,
    )
    if not member_entry:
        raise RuntimeError(f"invited member {args.member_email} missing from org users list: {member_list}")
    org_user_id = member_entry["id"]

    invite_token = extract_token_from_mailpit(args.mailpit, args.member_email, "V2Member")
    req_json(
        "POST",
        f"{args.url}/api/organizations/{org_id}/users/{org_user_id}/accept",
        {"token": invite_token},
        token=member_token,
        client_ver=client_ver,
        label="V2Member",
    )
    req_json(
        "POST",
        f"{args.url}/api/organizations/{org_id}/users/{org_user_id}/confirm",
        {"key": mat["member"]["orgKey"]},
        token=owner_token,
        client_ver=client_ver,
        label="V2Owner",
    )

    _, member_sync = req_json(
        "GET", f"{args.url}/api/sync", token=member_token, client_ver=client_ver, label="V2Member"
    )
    col_flags = {c["id"]: c.get("readOnly") for c in member_sync.get("collections", [])}
    if col_flags.get(writable_col_id) is not False or col_flags.get(ro_col_id) is not True:
        raise RuntimeError(f"unexpected member collection readOnly flags: {col_flags}")

    print(
        json.dumps(
            {
                "orgId": org_id,
                "writableCollectionId": writable_col_id,
                "readonlyCollectionId": ro_col_id,
            }
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision ephemeral interop accounts and V2 orgs.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_v1 = sub.add_parser("register-v1", help="Register a V1 account (password read from stdin).")
    p_v1.add_argument("--label", required=True)
    p_v1.add_argument("--url", required=True)
    p_v1.add_argument("--email", required=True)
    p_v1.add_argument("--mailpit", required=True)
    p_v1.add_argument("--protocol-json", required=True)
    p_v1.set_defaults(func=cmd_register_v1)

    p_v2 = sub.add_parser(
        "provision-v2-org",
        help="Register V2 owner/member and configure V2 org collections (2 password lines on stdin).",
    )
    p_v2.add_argument("--url", required=True)
    p_v2.add_argument("--owner-email", required=True)
    p_v2.add_argument("--member-email", required=True)
    p_v2.add_argument("--mailpit", required=True)
    p_v2.add_argument("--repo-root", required=True)
    p_v2.set_defaults(func=cmd_provision_v2_org)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
