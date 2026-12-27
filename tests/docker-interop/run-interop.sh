#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
PROJECT_NAME="${FW_DOCKER_PROJECT:-freshwarden-interop}"

VW_PORT="${VW_PORT:-18080}"
BW_PORT="${BW_PORT:-18081}"
MAILPIT_PORT="${MAILPIT_PORT:-18025}"

VW_URL="http://127.0.0.1:${VW_PORT}"
BW_URL="http://127.0.0.1:${BW_PORT}"
MAILPIT_URL="http://127.0.0.1:${MAILPIT_PORT}"

export VW_PORT BW_PORT MAILPIT_PORT
export BW_INSTALLATION_ID="${BW_INSTALLATION_ID:-$(python3 -c 'import uuid; print(uuid.uuid4())')}"
export BW_INSTALLATION_KEY="${BW_INSTALLATION_KEY:-fwinterop$(head -c 20 /dev/urandom | od -An -tx1 | tr -d ' \n')}"

DO_PULL="${FW_DOCKER_PULL:-0}"
for arg in "$@"; do
  case "$arg" in
    --pull) DO_PULL=1 ;;
    *)
      echo "Unknown argument: $arg (supported: --pull)" >&2
      exit 2
      ;;
  esac
done

TMP_HOME="$(mktemp -d "${TMPDIR:-/tmp}/fw-interop-home.XXXXXX")"
AGENT_PID=""

cleanup() {
  local rc=$?
  set +e
  if [[ -n "${AGENT_PID}" ]]; then
    kill "${AGENT_PID}" >/dev/null 2>&1 || true
    wait "${AGENT_PID}" >/dev/null 2>&1 || true
  fi
  docker compose -p "${PROJECT_NAME}" -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${TMP_HOME}"
  exit "${rc}"
}
trap cleanup EXIT

if [[ "${DO_PULL}" == "1" ]]; then
  echo "==> Pulling latest Vaultwarden, Bitwarden Lite, and Mailpit images..."
  docker compose -p "${PROJECT_NAME}" -f "${COMPOSE_FILE}" pull
fi

echo "==> Starting Vaultwarden latest + Bitwarden Lite latest simultaneously..."
docker compose -p "${PROJECT_NAME}" -f "${COMPOSE_FILE}" up -d --wait-timeout 90 || \
  docker compose -p "${PROJECT_NAME}" -f "${COMPOSE_FILE}" up -d

wait_for_url() {
  local name="$1"
  local url="$2"
  for _ in $(seq 1 60); do
    if curl -fsS "${url}" >/dev/null 2>&1; then
      echo "    ${name} ready at ${url}"
      return 0
    fi
    sleep 1
  done
  echo "ERROR: ${name} failed to become ready at ${url}" >&2
  docker compose -p "${PROJECT_NAME}" -f "${COMPOSE_FILE}" logs --tail 60 >&2
  exit 1
}

wait_for_url "Vaultwarden" "${VW_URL}/api/config"
wait_for_url "Bitwarden Lite" "${BW_URL}/api/config"
wait_for_url "Mailpit" "${MAILPIT_URL}/api/v1/messages"

# Bitwarden Lite exposes /api/config before its EF Core SQLite migrations finish.
# Wait until /identity/accounts/prelogin returns HTTP 200 so registration never races migrations.
wait_for_prelogin() {
  local name="$1"
  local url="$2"
  for _ in $(seq 1 40); do
    local code
    code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${url}/identity/accounts/prelogin" \
      -H 'Content-Type: application/json' \
      -d '{"email":"readiness-probe@example.com"}' 2>/dev/null || echo "000")
    if [[ "${code}" == "200" ]]; then
      echo "    ${name} identity DB ready"
      return 0
    fi
    sleep 1
  done
  echo "ERROR: ${name} identity DB failed readiness check" >&2
  exit 1
}

wait_for_prelogin "Vaultwarden" "${VW_URL}"
wait_for_prelogin "Bitwarden Lite" "${BW_URL}"
# Extra brief buffer for Organization table ALTER migrations running concurrently in Admin/API.
sleep 3

register_account() {
  local label="$1"
  local base_url="$2"
  local email="$3"
  local password="$4"
  local kdf_iters=600000

  python3 - "$label" "$base_url" "$email" "$password" "$MAILPIT_URL" "$kdf_iters" "${REPO_ROOT}/core/bitwarden-protocol.json" <<'PY'
import base64
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

label, base_url, email, password, mailpit_url, kdf_iters_s, protocol_json_path = sys.argv[1:8]
kdf_iters = int(kdf_iters_s)
with open(protocol_json_path, encoding="utf-8") as fh:
    default_client_ver = json.load(fh)["client_version"]
client_ver = os.environ.get("FW_BITWARDEN_CLIENT_VERSION") or default_client_ver

def post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Bitwarden-Client-Name": "desktop",
            "Bitwarden-Client-Version": client_ver,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{label} POST {url} failed HTTP {exc.code}: {body}")

def _aes256_cbc_encrypt_pkcs7(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Minimal pure-Python FIPS 197 AES-256-CBC + PKCS#7 (zero external deps)."""
    sbox = [
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    ]
    rcon = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]
    def xtime(a): return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1)
    def expand(k):
        w = [list(k[i:i+4]) for i in range(0, 32, 4)]
        for i in range(8, 60):
            t = w[i - 1][:]
            if i % 8 == 0:
                t = [sbox[b] for b in t[1:] + t[:1]]
                t[0] ^= rcon[i // 8 - 1]
            elif i % 8 == 4:
                t = [sbox[b] for b in t]
            w.append([a ^ b for a, b in zip(w[i - 8], t)])
        return [[b for word in w[r*4:(r+1)*4] for b in word] for r in range(15)]
    def enc_block(rk, blk):
        s = [a ^ b for a, b in zip(blk, rk[0])]
        for r in range(1, 15):
            s = [sbox[b] for b in s]
            # ShiftRows (column-major).
            s = [s[0],s[5],s[10],s[15], s[4],s[9],s[14],s[3], s[8],s[13],s[2],s[7], s[12],s[1],s[6],s[11]]
            if r < 14:
                ns = [0] * 16
                for c in range(4):
                    a0, a1, a2, a3 = s[4*c:4*c+4]
                    t = a0 ^ a1 ^ a2 ^ a3
                    ns[4*c+0] = a0 ^ t ^ xtime(a0 ^ a1)
                    ns[4*c+1] = a1 ^ t ^ xtime(a1 ^ a2)
                    ns[4*c+2] = a2 ^ t ^ xtime(a2 ^ a3)
                    ns[4*c+3] = a3 ^ t ^ xtime(a3 ^ a0)
                s = ns
            s = [a ^ b for a, b in zip(s, rk[r])]
        return bytes(s)
    rk = expand(key)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    prev = iv
    out = bytearray()
    for i in range(0, len(padded), 16):
        x = bytes(a ^ b for a, b in zip(padded[i:i+16], prev))
        prev = enc_block(rk, x)
        out.extend(prev)
    return bytes(out)

def derive_keys(email_addr, pw, iterations):
    import hmac
    salt = email_addr.strip().lower().encode("utf-8")
    master_key = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iterations, dklen=32)
    master_pw_hash = hashlib.pbkdf2_hmac("sha256", master_key, pw.encode("utf-8"), 1, dklen=32)
    # HKDF-Expand-SHA256 matching Bitwarden StretchedMasterKey.
    enc_key = hmac.new(master_key, b"enc\x01", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"mac\x01", hashlib.sha256).digest()
    user_key = os.urandom(64)
    iv = os.urandom(16)
    ct = _aes256_cbc_encrypt_pkcs7(enc_key, iv, user_key)
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    enc_sym_key = (
        "2."
        + base64.b64encode(iv).decode()
        + "|"
        + base64.b64encode(ct).decode()
        + "|"
        + base64.b64encode(mac).decode()
    )
    # Encrypt a synthetic PKCS#8 placeholder under user_key (personal lifecycle tests don't use RSA org sharing).
    priv_iv = os.urandom(16)
    priv_ct = _aes256_cbc_encrypt_pkcs7(user_key[:32], priv_iv, b"freshwarden-interop-test-private-key")
    priv_mac = hmac.new(user_key[32:], priv_iv + priv_ct, hashlib.sha256).digest()
    enc_priv_key = (
        "2."
        + base64.b64encode(priv_iv).decode()
        + "|"
        + base64.b64encode(priv_ct).decode()
        + "|"
        + base64.b64encode(priv_mac).decode()
    )
    pub_key_b64 = base64.b64encode(os.urandom(32)).decode()
    return base64.b64encode(master_pw_hash).decode(), enc_sym_key, pub_key_b64, enc_priv_key

def extract_token_from_mailpit(target_email):
    for _ in range(30):
        with urllib.request.urlopen(f"{mailpit_url}/api/v1/messages", timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for msg in data.get("messages", []):
            to_list = [t.get("Address", "").lower() for t in msg.get("To", [])]
            if target_email.lower() not in to_list:
                continue
            mid = msg["ID"]
            with urllib.request.urlopen(f"{mailpit_url}/api/v1/message/{mid}", timeout=10) as mresp:
                body = json.loads(mresp.read().decode("utf-8"))
            text = (body.get("Text") or "") + "\n" + (body.get("HTML") or "")
            m = re.search(r"token=([A-Za-z0-9._\-~%+]+)", text)
            if m:
                return urllib.parse.unquote(m.group(1))
        time.sleep(1)
    raise RuntimeError(f"{label}: verification token not found in Mailpit for {target_email}")

status, raw = None, None
for attempt in range(15):
    try:
        status, raw = post_json(
            f"{base_url}/identity/accounts/register/send-verification-email",
            {
                "email": email,
                "name": f"FreshWarden {label}",
                "receiveMarketingEmails": False,
            },
        )
        break
    except RuntimeError as exc:
        if "HTTP 500" in str(exc) and attempt < 14:
            time.sleep(2)
            continue
        raise
token = None
stripped = raw.strip()
if stripped.startswith('"') and stripped.endswith('"'):
    token = json.loads(stripped)
elif stripped and not stripped.startswith("{") and not stripped.startswith("["):
    # Vaultwarden 2026+ returns a bare text/plain JWT string directly.
    token = stripped
elif stripped:
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, str):
            token = parsed
        elif isinstance(parsed, dict):
            token = parsed.get("token") or parsed.get("emailVerificationToken")
    except json.JSONDecodeError:
        pass
if not token:
    token = extract_token_from_mailpit(email)

pw_hash, enc_key, pub_key_b64, enc_priv_key = derive_keys(email, password, kdf_iters)
post_json(
    f"{base_url}/identity/accounts/register/finish",
    {
        "email": email,
        "name": f"FreshWarden {label}",
        "masterPasswordHash": pw_hash,
        "masterPasswordHint": "",
        "userSymmetricKey": enc_key,
        "userAsymmetricKeys": {
            "publicKey": pub_key_b64,
            "encryptedPrivateKey": enc_priv_key,
        },
        "kdf": 0,
        "kdfIterations": kdf_iters,
        "emailVerificationToken": token,
    },
)
print(f"    {label}: registered {email}")
PY
}

VW_EMAIL="interop-vw-$(date +%s)@example.com"
VW_PASSWORD="FwInteropVW-${RANDOM}!23"
BW_EMAIL="interop-bw-$(date +%s)@example.com"
BW_PASSWORD="FwInteropBW-${RANDOM}!23"

echo "==> Registering fresh ephemeral accounts on both servers..."
register_account "Vaultwarden" "${VW_URL}" "${VW_EMAIL}" "${VW_PASSWORD}"
register_account "BitwardenLite" "${BW_URL}" "${BW_EMAIL}" "${BW_PASSWORD}"

echo "==> Running fw-core interop_v1_v2 against Vaultwarden latest AND Bitwarden Lite latest..."
export FW_TEST_ALLOW_DESTRUCTIVE_ACCOUNT_OPS=1
export FW_TEST_VW_URL="${VW_URL}"
export FW_TEST_VW_EMAIL="${VW_EMAIL}"
export FW_TEST_VW_PASSWORD="${VW_PASSWORD}"
export FW_TEST_BW_URL="${BW_URL}"
export FW_TEST_BW_EMAIL="${BW_EMAIL}"
export FW_TEST_BW_PASSWORD="${BW_PASSWORD}"

(
  cd "${REPO_ROOT}"
  cargo test -p fw-core --test interop_v1_v2 \
    test_vaultwarden_v1_full_crud_and_offline_readonly -- --ignored --nocapture
  cargo test -p fw-core --test interop_v1_v2 \
    test_official_bitwarden_personal_full_lifecycle -- --ignored --nocapture
)

echo "==> Running isolated fw-agent + fw CLI lifecycle smoke test against both servers..."
(
  cd "${REPO_ROOT}"
  cargo build -p fw-agent -p fw-cli --quiet
)
FW_AGENT_BIN="${REPO_ROOT}/target/debug/fw-agent"
FW_BIN="${REPO_ROOT}/target/debug/fw"

run_cli_smoke() {
  local label="$1"
  local url="$2"
  local email="$3"
  local password="$4"
  local new_password="${password}-Rotated!"
  local sock="${TMP_HOME}/fw-${label}.sock"
  local nm_sock="${TMP_HOME}/fw-${label}-nm.sock"
  local db="${TMP_HOME}/fw-${label}.db"
  local export_json="${TMP_HOME}/fw-${label}-export.json"
  local export_enc="${TMP_HOME}/fw-${label}-export.enc.json"

  register_account "${label}-cli" "${url}" "${email}" "${password}"

  local xdg_data="${TMP_HOME}/${label}-xdg-data"
  local xdg_cfg="${TMP_HOME}/${label}-xdg-config"
  local xdg_rt="${TMP_HOME}/${label}-xdg-rt"
  mkdir -p -m 700 "${xdg_data}" "${xdg_cfg}" "${xdg_rt}"

  XDG_DATA_HOME="${xdg_data}" XDG_CONFIG_HOME="${xdg_cfg}" XDG_RUNTIME_DIR="${xdg_rt}" \
    "${FW_AGENT_BIN}" --primary "${sock}" --nm "${nm_sock}" --disable-ssh-agent \
    --db "${db}" --server-url "${url}" \
    >"${TMP_HOME}/${label}-agent.log" 2>&1 &
  AGENT_PID=$!
  for _ in $(seq 1 30); do
    if [[ -S "${sock}" ]]; then break; fi
    sleep 0.1
  done
  if [[ ! -S "${sock}" ]]; then
    echo "ERROR: fw-agent failed to start for ${label}:" >&2
    cat "${TMP_HOME}/${label}-agent.log" >&2 || true
    exit 1
  fi

  printf '%s\n' "${password}" | "${FW_BIN}" --json --socket "${sock}" \
    login --server-url "${url}" --email "${email}" --password-stdin >/dev/null

  "${FW_BIN}" --json --socket "${sock}" \
    add --item-type note --name "cli-interop-${label}" --notes "hello-${label}" >/dev/null

  printf '%s\n' "${password}" | "${FW_BIN}" --json --socket "${sock}" \
    export --format json --output "${export_json}" --password-stdin >/dev/null
  grep -q "cli-interop-${label}" "${export_json}"

  printf '%s\n%s\n' "${password}" "backup-pass-${label}" | "${FW_BIN}" --json --socket "${sock}" \
    export --format encrypted-json --output "${export_enc}" --password-stdin >/dev/null
  grep -q '"passwordProtected": true' "${export_enc}"

  printf '%s\n%s\n' "${password}" "${new_password}" | "${FW_BIN}" --json --socket "${sock}" \
    change-password --hint "cli-hint" --password-stdin >/dev/null

  printf '%s\n' "${new_password}" | "${FW_BIN}" --json --socket "${sock}" \
    login --server-url "${url}" --email "${email}" --password-stdin >/dev/null

  printf '%s\n' "${new_password}" | "${FW_BIN}" --json --socket "${sock}" \
    delete-account --confirm --password-stdin >/dev/null

  "${FW_BIN}" --socket "${sock}" agent stop >/dev/null 2>&1 || true
  wait "${AGENT_PID}" >/dev/null 2>&1 || true
  AGENT_PID=""
  echo "    ${label}: CLI lifecycle smoke test PASSED"
}

run_cli_smoke "vw" "${VW_URL}" "cli-vw-$(date +%s)@example.com" "FwCliVW-${RANDOM}!23"
run_cli_smoke "bw" "${BW_URL}" "cli-bw-$(date +%s)@example.com" "FwCliBW-${RANDOM}!23"

echo "==> Dual-Docker interop suite PASSED (Vaultwarden latest + Bitwarden Lite latest)."
