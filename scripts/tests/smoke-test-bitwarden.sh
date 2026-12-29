#!/usr/bin/env bash
# Run on a disposable single-manager Swarm. Only synthetic credentials are used.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(realpath -- "${SCRIPT_DIR}/../..")"
# shellcheck source=smoke-test-helper.sh
source "${SCRIPT_DIR}/smoke-test-helper.sh"

PLUGIN_NAME="swarm-external-secrets:bitwarden-smoke-$$"
STACK_NAME="smoke-bitwarden-$$"
work="$(mktemp -d)"
mock_pid=""
trap '
    set +e
    remove_stack "${STACK_NAME}"
    remove_plugin
    if [[ -n "${mock_pid}" ]]; then
        kill "${mock_pid}"
        wait "${mock_pid}"
    fi
    rm -rf -- "${work}"
' EXIT

# Create a short-lived test root and issue a certificate for the loopback server.
(
    cd "${work}"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Bitwarden Smoke Root' \
        -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.pem 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' -keyout key.pem -out server.csr 2>/dev/null
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -out cert.pem \
        -extfile <(printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n')
)
prepare_plugin_rootfs() {
    cat "${work}/ca.pem" >>"${REPO_ROOT}/plugin/rootfs/etc/ssl/certs/ca-certificates.crt"
}

go build -o "${work}/mock" "${SCRIPT_DIR}/mock-bitwarden-server"
(cd "${work}" && exec ./mock) >"${work}/url" &
mock_pid=$!
for _ in {1..100}; do
    [[ -s "${work}/url" ]] && break
    sleep 0.1
done
[[ -s "${work}/url" ]] || die "TLS mock failed to start"

# Use a private directory for the plugin's read-only host mount.
mkdir -m 700 "${work}/credentials"
write_token() {
    (umask 077 && printf '0.ec2c1d46-6a4b-4751-a310-af9601317f2d.%s:X8vbvA0bduihIDe/qrzIQQ==\n' "$1" >"${work}/credentials/new")
    mv "${work}/credentials/new" "${work}/credentials/token"
}
write_token smoke-one

build_plugin --build-arg BITWARDEN=true
docker plugin set "${PLUGIN_NAME}" \
    "spire-agent-socket.source=${work}/credentials" \
    SECRETS_PROVIDER=bitwarden \
    BITWARDEN_ACCESS_TOKEN_FILE=/run/host/token \
    "BITWARDEN_API_URL=$(cat "${work}/url")/api" \
    "BITWARDEN_IDENTITY_URL=$(cat "${work}/url")/identity" \
    ENABLE_ROTATION=false \
    ENABLE_MONITORING=false
enable_plugin

cat >"${work}/stack.yml" <<YAML
version: '3.8'
services:
  app:
    image: busybox:1.37
    command: ["sleep", "600"]
    secrets:
      - db_password
secrets:
  db_password:
    driver: ${PLUGIN_NAME}
    labels:
      bitwarden_secret_id: "a977304e-7bce-412f-8e91-a50b308c1390"
      secret_reuse: "false"
YAML

# The shared verify_secret strips whitespace and prints values. Compare silently.
check_mount() {
    local container
    container="$(get_running_container_id "${STACK_NAME}" app)"
    docker exec "${container}" cat /run/secrets/db_password | cmp -s - "${work}/expected" ||
        die "Mounted bytes differ from the expected Bitwarden value"
}

deploy_stack "${work}/stack.yml" "${STACK_NAME}" 90
printf '  {"value":"one"}\n' >"${work}/expected"
check_mount
success "Swarm mounted the exact JSON bytes."

write_token smoke-two
timeout 90 docker service update --quiet --detach=false --force "${STACK_NAME}_app"
printf 'two\nsecond line\n' >"${work}/expected"
check_mount
success "A fresh task used the replacement token and received the multiline value."

# A failed read must prevent the next task from starting with a stale value.
write_token smoke-denied
docker service update --detach=true --force "${STACK_NAME}_app"
for _ in {1..60}; do
    if [[ -f "${work}/denied" ]] && docker service ps "${STACK_NAME}_app" \
        --format '{{.CurrentState}}' | grep -E '^(Failed|Rejected) ' >/dev/null; then
        success "Swarm rejected the task after the mock denied the read."
        exit 0
    fi
    sleep 1
done
die "Expected a failed task after the denied read"
