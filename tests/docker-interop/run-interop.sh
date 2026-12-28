#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
PROVISION_PY="${SCRIPT_DIR}/provision.py"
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
  printf '%s\n' "${password}" | python3 "${PROVISION_PY}" register-v1 \
    --label "${label}" \
    --url "${base_url}" \
    --email "${email}" \
    --mailpit "${MAILPIT_URL}" \
    --protocol-json "${REPO_ROOT}/core/bitwarden-protocol.json"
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
    test_vaultwarden_blob_cipher_roundtrip -- --ignored --nocapture
  cargo test -p fw-core --test interop_v1_v2 \
    test_vaultwarden_v1_full_crud_and_offline_readonly -- --ignored --nocapture
  cargo test -p fw-core --test interop_v1_v2 \
    test_official_bitwarden_personal_full_lifecycle -- --ignored --nocapture
)

echo "==> Provisioning ephemeral V2 owner + member + V2 org/collections on Vaultwarden 1.38+..."
VW_V2_TS="$(date +%s)"
VW_V2_OWNER_EMAIL="interop-vw-v2-owner-${VW_V2_TS}@example.com"
VW_V2_OWNER_PASSWORD="FwInteropVWV2O-${RANDOM}!23"
VW_V2_EMAIL="interop-vw-v2-member-${VW_V2_TS}@example.com"
VW_V2_PASSWORD="FwInteropVWV2M-${RANDOM}!23"
VW_V2_META="$(printf '%s\n%s\n' "${VW_V2_OWNER_PASSWORD}" "${VW_V2_PASSWORD}" | python3 "${PROVISION_PY}" provision-v2-org \
  --url "${VW_URL}" \
  --owner-email "${VW_V2_OWNER_EMAIL}" \
  --member-email "${VW_V2_EMAIL}" \
  --mailpit "${MAILPIT_URL}" \
  --repo-root "${REPO_ROOT}")"
read -r VW_V2_ORG_ID VW_V2_COL_ID VW_V2_RO_COL_ID < <(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["orgId"], d["writableCollectionId"], d["readonlyCollectionId"])' "${VW_V2_META}")
echo "    Vaultwarden V2: registered ${VW_V2_EMAIL} (org=${VW_V2_ORG_ID}, rw=${VW_V2_COL_ID}, ro=${VW_V2_RO_COL_ID})"

(
  cd "${REPO_ROOT}"
  FW_TEST_BW_URL="${VW_URL}" \
  FW_TEST_BW_EMAIL="${VW_V2_EMAIL}" \
  FW_TEST_BW_PASSWORD="${VW_V2_PASSWORD}" \
  FW_TEST_BW_ORG_ID="${VW_V2_ORG_ID}" \
  FW_TEST_BW_COLLECTION_ID="${VW_V2_COL_ID}" \
  FW_TEST_BW_READONLY_COLLECTION_ID="${VW_V2_RO_COL_ID}" \
  cargo test -p fw-core --test interop_v1_v2 \
    test_official_bitwarden_v2_personal_org_per_cipher_key_roundtrip -- --ignored --nocapture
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
