#!/usr/bin/env bash
set -euo pipefail

# Smoke test a candidate cohotfs-baseimages OCI image under rungvx (systrap).
# Verifies rootless systrap execution, /run tmpfs + readonly host bind mount,
# --privileged=false --allow-suid=true, sudo env_keep, dev UID 1000 execution,
# flavor-specific toolchains (non-login and login shells), and /run/cohotfs/ca-bundle.crt HTTPS trust.

RUNGVX_BIN="${RUNGVX_BIN:-rungvx}"
IMAGE_REF=""
FLAVOR=""
CACHE_DIR=""
TIMEOUT_SEC="45"

usage() {
  cat <<'EOF' >&2
Usage: smoke-rungvx.sh --image <oci-ref> --flavor <flavor> [--rungvx <path>] [--cache-dir <dir>] [--timeout <sec>]
Flavors: base | dev-go | dev-rust | dev-web | dev-full | dev-cli | dev-agents
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image)
      [[ $# -ge 2 ]] || usage
      IMAGE_REF="$2"
      shift 2
      ;;
    --flavor)
      [[ $# -ge 2 ]] || usage
      FLAVOR="$2"
      shift 2
      ;;
    --rungvx)
      [[ $# -ge 2 ]] || usage
      RUNGVX_BIN="$2"
      shift 2
      ;;
    --cache-dir)
      [[ $# -ge 2 ]] || usage
      CACHE_DIR="$2"
      shift 2
      ;;
    --timeout)
      [[ $# -ge 2 ]] || usage
      TIMEOUT_SEC="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage
      ;;
  esac
done

if [[ -z "${IMAGE_REF}" || -z "${FLAVOR}" ]]; then
  usage
fi

if [[ ! "${TIMEOUT_SEC}" =~ ^[1-9][0-9]*$ ]]; then
  echo "invalid --timeout (must be a positive integer): ${TIMEOUT_SEC}" >&2
  exit 2
fi

case "${FLAVOR}" in
  base|dev-go|dev-rust|dev-web|dev-full|dev-cli|dev-agents) ;;
  *)
    echo "unsupported flavor: ${FLAVOR}" >&2
    usage
    ;;
esac

for cmd in "${RUNGVX_BIN}" openssl python3; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "missing required host command: ${cmd}" >&2
    exit 1
  fi
done

SLEEP_SEC=$((TIMEOUT_SEC * 4))
if (( SLEEP_SEC < 600 )); then
  SLEEP_SEC=600
fi

WORK_DIR="$(mktemp -d /tmp/cohotfs-smoke.XXXXXX)"
if [[ -z "${CACHE_DIR}" ]]; then
  CACHE_DIR="${WORK_DIR}/cache"
fi
mkdir -p "${CACHE_DIR}"

CTRL_SOCK="${WORK_DIR}/ctrl.sock"
RUNGVX_PID=""
HTTPS_PID=""

terminate_pid() {
  local pid="$1"
  if [[ -z "${pid}" ]] || ! kill -0 "${pid}" 2>/dev/null; then
    return 0
  fi
  kill "${pid}" 2>/dev/null || true
  for _ in $(seq 1 20); do
    if ! kill -0 "${pid}" 2>/dev/null; then
      wait "${pid}" 2>/dev/null || true
      return 0
    fi
    sleep 0.1
  done
  kill -9 "${pid}" 2>/dev/null || true
  wait "${pid}" 2>/dev/null || true
}

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  set +e
  if [[ -S "${CTRL_SOCK}" ]]; then
    if command -v timeout >/dev/null 2>&1; then
      timeout 5 "${RUNGVX_BIN}" stop --control-socket "${CTRL_SOCK}" >/dev/null 2>&1 || true
    else
      "${RUNGVX_BIN}" stop --control-socket "${CTRL_SOCK}" >/dev/null 2>&1 || true
    fi
  fi
  terminate_pid "${RUNGVX_PID}"
  terminate_pid "${HTTPS_PID}"
  if [[ "${rc}" -ne 0 ]]; then
    echo "--- smoke test failed (rc=${rc}) ---" >&2
    if [[ -f "${WORK_DIR}/run.stdout" ]]; then
      echo "--- rungvx stdout ---" >&2
      cat "${WORK_DIR}/run.stdout" >&2 || true
    fi
    if [[ -f "${WORK_DIR}/run.stderr" ]]; then
      echo "--- rungvx stderr ---" >&2
      cat "${WORK_DIR}/run.stderr" >&2 || true
    fi
  fi
  rm -rf "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT INT TERM

log() {
  printf '[smoke:%s] %s\n' "${FLAVOR}" "$*"
}

# 1. Generate ephemeral self-signed CA and leaf certificate for mock HTTPS server.
cat > "${WORK_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = cohotfs-smoke-ephemeral-ca

[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

cat > "${WORK_DIR}/server.ext" <<'EOF'
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:10.0.2.2, IP:127.0.0.1, DNS:localhost
EOF

openssl req -x509 -newkey rsa:2048 -nodes \
  -config "${WORK_DIR}/ca.cnf" \
  -keyout "${WORK_DIR}/ca.key" \
  -out "${WORK_DIR}/profile-ca.crt" \
  -days 1 >/dev/null 2>&1

openssl req -newkey rsa:2048 -nodes \
  -keyout "${WORK_DIR}/server.key" \
  -out "${WORK_DIR}/server.csr" \
  -subj "/CN=10.0.2.2" >/dev/null 2>&1

openssl x509 -req \
  -in "${WORK_DIR}/server.csr" \
  -CA "${WORK_DIR}/profile-ca.crt" \
  -CAkey "${WORK_DIR}/ca.key" \
  -CAcreateserial \
  -out "${WORK_DIR}/server.crt" \
  -days 1 \
  -extfile "${WORK_DIR}/server.ext" >/dev/null 2>&1

chmod 0644 "${WORK_DIR}/profile-ca.crt"
printf 'readonly-smoke-marker\n' > "${WORK_DIR}/readonly-check.txt"
chmod 0644 "${WORK_DIR}/readonly-check.txt"

# 2. Start local ephemeral HTTPS server bound to host loopback (reachable from guest NAT via 10.0.2.2).
cat > "${WORK_DIR}/mock_https.py" <<'EOF'
import http.server
import pathlib
import ssl
import sys

port_file, cert_file, key_file = sys.argv[1], sys.argv[2], sys.argv[3]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"cohotfs-smoke-ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
pathlib.Path(port_file).write_text(str(srv.server_address[1]), encoding="utf-8")
srv.serve_forever()
EOF

python3 "${WORK_DIR}/mock_https.py" \
  "${WORK_DIR}/mock.port" \
  "${WORK_DIR}/server.crt" \
  "${WORK_DIR}/server.key" &
HTTPS_PID=$!

MOCK_PORT=""
for _ in $(seq 1 50); do
  if [[ -s "${WORK_DIR}/mock.port" ]]; then
    MOCK_PORT="$(cat "${WORK_DIR}/mock.port")"
    break
  fi
  if ! kill -0 "${HTTPS_PID}" 2>/dev/null; then
    echo "mock HTTPS server exited unexpectedly" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ -z "${MOCK_PORT}" ]]; then
  echo "timed out waiting for mock HTTPS server port" >&2
  exit 1
fi
log "ephemeral mock HTTPS server listening on 127.0.0.1:${MOCK_PORT}"

# 3. Pull candidate image into cache-dir and boot under rungvx systrap.
if [[ "${IMAGE_REF}" == -* ]]; then
  echo "invalid image reference starting with '-': ${IMAGE_REF}" >&2
  exit 1
fi
log "pulling ${IMAGE_REF}"
"${RUNGVX_BIN}" pull -cache-dir "${CACHE_DIR}" -- "${IMAGE_REF}"

log "starting container with rungvx --backend=systrap (sleep=${SLEEP_SEC}s)"
"${RUNGVX_BIN}" run \
  --backend=systrap \
  -cache-dir "${CACHE_DIR}" \
  --pull=never \
  --control-socket "${CTRL_SOCK}" \
  -u 0:0 \
  --privileged=false \
  --allow-suid=true \
  --tmpfs /run:size=64m \
  --mount "type=bind,src=${WORK_DIR}/profile-ca.crt,dst=/run/cohotfs/profile-ca.crt,readonly" \
  --mount "type=bind,src=${WORK_DIR}/readonly-check.txt,dst=/run/cohotfs/readonly-check.txt,readonly" \
  -net=nat \
  -image "${IMAGE_REF}" \
  -- \
  /bin/sh -c "mkdir -p /run/cohotfs && cat /etc/ssl/certs/ca-certificates.crt /run/cohotfs/profile-ca.crt > /run/cohotfs/ca-bundle.crt && chmod 0644 /run/cohotfs/ca-bundle.crt && echo SMOKE_READY && exec sleep ${SLEEP_SEC}" \
  >"${WORK_DIR}/run.stdout" 2>"${WORK_DIR}/run.stderr" &
RUNGVX_PID=$!

READY=0
for _ in $(seq 1 $((TIMEOUT_SEC * 5))); do
  if ! kill -0 "${RUNGVX_PID}" 2>/dev/null; then
    echo "rungvx exited before becoming ready" >&2
    exit 1
  fi
  if [[ -S "${CTRL_SOCK}" ]] && grep -q "SMOKE_READY" "${WORK_DIR}/run.stdout" 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.2
done
if [[ "${READY}" -ne 1 ]]; then
  echo "timed out waiting for rungvx container readiness (${TIMEOUT_SEC}s)" >&2
  exit 1
fi
log "container ready"

exec_root() {
  "${RUNGVX_BIN}" exec --control-socket "${CTRL_SOCK}" -- "$@"
}

exec_dev() {
  "${RUNGVX_BIN}" exec --control-socket "${CTRL_SOCK}" -u dev -- "$@"
}

# 4. Base OS, PID 1 root, tmpfs /run, readonly bind mount, and hygiene checks.
log "verifying base OS invariants and readonly mount isolation"
exec_root /bin/bash -euo pipefail -c '
  pid1_uid="$(awk "/^Uid:/ {print \$2}" /proc/1/status)"
  test "${pid1_uid}" = "0"
  grep -Eq " /run tmpfs " /proc/mounts
  test -r /run/cohotfs/readonly-check.txt
  if sh -c "echo tamper >> /run/cohotfs/readonly-check.txt" 2>/dev/null; then
    echo "readonly host bind mount accepted a write" >&2
    exit 1
  fi
  if dpkg -s openssh-server >/dev/null 2>&1; then
    echo "openssh-server must not be installed" >&2
    exit 1
  fi
  if ls /etc/ssh/ssh_host_* >/dev/null 2>&1; then
    echo "SSH host keys must not be baked into image" >&2
    exit 1
  fi
  test ! -e /home/dev/.gitconfig
  test ! -e /root/.gitconfig
  if grep -RilE "(Acquire::https?::Proxy|Acquire::https::CaInfo)" /etc/apt/apt.conf.d/ 2>/dev/null; then
    echo "apt.conf.d must not hardcode proxy or CA settings" >&2
    exit 1
  fi
'

# 5. Non-root dev user, sudo, env_keep, base tools, and CA bundle HTTPS trust.
log "verifying dev UID 1000, sudo env_keep, core tools, and mock HTTPS CA trust"
exec_dev /bin/bash -euo pipefail -c '
  MOCK_PORT="$1"
  test "$(id -u)" = "1000"
  test "$(id -g)" = "1000"
  test "$(whoami)" = "dev"
  test -d /home/dev && test -w /home/dev
  test -d /workspace && test -w /workspace
  test -z "${APT_CONFIG:-}"
  sudo -n true

  for var in SSL_CERT_FILE NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GIT_SSL_CAINFO CARGO_HTTP_CAINFO DENO_CERT UV_NATIVE_TLS APT_CONFIG; do
    val="/run/cohotfs/test-${var}"
    got="$(env "${var}=${val}" sudo -n printenv "${var}")"
    test "${got}" = "${val}"
  done

  git --version
  git lfs version
  rg --version
  fdfind --version
  fd --version
  jq --version
  fzf --version
  tmux -V
  curl --version
  zstd --version
  ssh -V
  tar --version >/dev/null
  unzip -v >/dev/null
  ip -V
  dig -v
  command -v lsof >/dev/null
  ps --version
  bash --version >/dev/null
  zsh --version

  # Negative check: self-signed ephemeral CA must fail specifically with curl exit 60 (peer cert verification).
  set +e
  curl -fsS --max-time 5 "https://10.0.2.2:${MOCK_PORT}/healthz" >/dev/null 2>&1
  curl_rc=$?
  set -e
  if [ "${curl_rc}" -ne 60 ]; then
    echo "expected curl exit 60 (peer certificate verification failure), got ${curl_rc}" >&2
    exit 1
  fi

  # Positive check: merged /run/cohotfs/ca-bundle.crt trusts the mock HTTPS server.
  body="$(CURL_CA_BUNDLE=/run/cohotfs/ca-bundle.crt SSL_CERT_FILE=/run/cohotfs/ca-bundle.crt curl -fsS --max-time 5 "https://10.0.2.2:${MOCK_PORT}/healthz")"
  test "${body}" = "cohotfs-smoke-ok"
' _ "${MOCK_PORT}"

# 6. Flavor-specific toolchain checks.
case "${FLAVOR}" in
  dev-go|dev-full|dev-cli|dev-agents)
    log "verifying Go toolchain and go build"
    exec_dev /bin/bash -euo pipefail -c '
      go version
      gopls version
      test "${GOPATH}" = "/home/dev/.cache/go/path"
      test "${GOMODCACHE}" = "/home/dev/.cache/go/pkg/mod"
      test "${GOCACHE}" = "/home/dev/.cache/go/build"
      mkdir -p /tmp/smoke-go
      cat > /tmp/smoke-go/go.mod <<EOF
module smoke

go 1.24
EOF
      cat > /tmp/smoke-go/main.go <<EOF
package main

import "fmt"

func main() {
	fmt.Println("go-smoke-ok")
}
EOF
      cd /tmp/smoke-go
      GOPROXY=off go build -o /tmp/smoke-go/app .
      test "$(/tmp/smoke-go/app)" = "go-smoke-ok"
      rm -rf /tmp/smoke-go
    '
    ;;
esac

case "${FLAVOR}" in
  dev-rust|dev-full|dev-cli|dev-agents)
    log "verifying Rust toolchain and cargo check"
    exec_dev /bin/bash -euo pipefail -c '
      rustc --version
      cargo --version
      rustfmt --version
      cargo clippy --version
      rust-analyzer --version
      test "${CARGO_HOME}" = "/home/dev/.cache/cargo"
      mkdir -p /tmp/smoke-rust/src
      cat > /tmp/smoke-rust/Cargo.toml <<EOF
[package]
name = "smoke"
version = "0.1.0"
edition = "2021"
EOF
      cat > /tmp/smoke-rust/src/main.rs <<EOF
fn main() {
    println!("rust-smoke-ok");
}
EOF
      cd /tmp/smoke-rust
      cargo check --offline
      rm -rf /tmp/smoke-rust
    '
    ;;
esac

case "${FLAVOR}" in
  dev-web|dev-full|dev-cli|dev-agents)
    log "verifying Node.js, uv, and Node CA trust"
    exec_dev /bin/bash -euo pipefail -c '
      MOCK_PORT="$1"
      node -v
      npm -v
      uv --version
      uvx --version
      test "${UV_CACHE_DIR}" = "/home/dev/.cache/uv"
      test "${NPM_CONFIG_CACHE}" = "/home/dev/.cache/npm"
      body="$(MOCK_PORT="${MOCK_PORT}" NODE_EXTRA_CA_CERTS=/run/cohotfs/ca-bundle.crt node -e '\''
        const https = require("https");
        https.get(`https://10.0.2.2:${process.env.MOCK_PORT}/healthz`, (res) => {
          if (res.statusCode !== 200) { process.exit(1); }
          let data = "";
          res.on("data", (c) => data += c);
          res.on("end", () => { process.stdout.write(data.trim()); });
        }).on("error", (err) => { console.error(err); process.exit(1); });
      '\'')"
      test "${body}" = "cohotfs-smoke-ok"
    ' _ "${MOCK_PORT}"
    ;;
esac

case "${FLAVOR}" in
  dev-cli|dev-agents)
    log "verifying gh CLI"
    exec_dev /bin/bash -euo pipefail -c '
      test "$(command -v gh)" = "/opt/toolchains/cli/bin/gh"
      gh --version
    '
    ;;
esac

case "${FLAVOR}" in
  dev-agents)
    log "verifying dev-agents lockfile metadata and installed executables"
    exec_dev /bin/bash -euo pipefail -c '
      LOCK="/opt/toolchains/agents/agents.lock.json"
      test -r "${LOCK}"
      jq -e ".schema == 1 and (.npm | type == \"array\") and (.pypi | type == \"array\") and (.binaries | type == \"array\")" "${LOCK}" >/dev/null
      while IFS= read -r bin_name; do
        test -n "${bin_name}"
        resolved="$(command -v "${bin_name}")"
        test -x "${resolved}"
      done < <(jq -r ".binaries[].name" "${LOCK}")
      if [ "$(jq ".npm | length" "${LOCK}")" -gt 0 ]; then
        test -d /opt/toolchains/agents/npm/bin
        shopt -s nullglob
        for f in /opt/toolchains/agents/npm/bin/*; do
          test -x "${f}"
          command -v "$(basename "${f}")" >/dev/null
        done
      fi
      if [ "$(jq ".pypi | length" "${LOCK}")" -gt 0 ]; then
        test -x /opt/toolchains/agents/venv/bin/python
        while IFS= read -r pkg_name; do
          /opt/toolchains/agents/venv/bin/python -c "import importlib.metadata, sys; importlib.metadata.version(sys.argv[1])" "${pkg_name}"
        done < <(jq -r ".pypi[].name" "${LOCK}")
      fi
    '
    ;;
esac

# 7. Login-shell (/bin/bash -l and /bin/sh -l) toolchain PATH and ENV checks for every flavor.
log "verifying login-shell profile script and toolchain visibility"
exec_root /bin/bash -euo pipefail -c '
  PROFILE_SCRIPT="/etc/profile.d/10-cohotfs-toolchains.sh"
  test -f "${PROFILE_SCRIPT}"
  test "$(stat -c "%u:%g:%a" "${PROFILE_SCRIPT}")" = "0:0:644"
  sh -n "${PROFILE_SCRIPT}"
  bash -n "${PROFILE_SCRIPT}"
  sh -eu -c ". \"${PROFILE_SCRIPT}\""
  bash -euo pipefail -c ". \"${PROFILE_SCRIPT}\""
'

exec_dev /bin/bash -euo pipefail -c '
  PROFILE_SCRIPT="/etc/profile.d/10-cohotfs-toolchains.sh"
  sh -eu -c ". \"${PROFILE_SCRIPT}\""
  bash -euo pipefail -c ". \"${PROFILE_SCRIPT}\""
'

exec_root /bin/bash -l -c '
  set -euo pipefail
  FLAVOR="$1"
  case ":${PATH}:" in
    *":/home/dev/"*)
      echo "root login PATH must not include /home/dev entries: ${PATH}" >&2
      exit 1
      ;;
  esac
  case "${FLAVOR}" in
    dev-go|dev-full|dev-cli|dev-agents)
      test "$(command -v go)" = "/opt/toolchains/go/bin/go"
      ;;
  esac
  case "${FLAVOR}" in
    dev-rust|dev-full|dev-cli|dev-agents)
      test "$(command -v rustc)" = "/opt/toolchains/rust/bin/rustc"
      ;;
  esac
  case "${FLAVOR}" in
    dev-web|dev-full|dev-cli|dev-agents)
      test "$(command -v node)" = "/opt/toolchains/node/bin/node"
      test "$(command -v uv)" = "/opt/toolchains/uv/bin/uv"
      ;;
  esac
  case "${FLAVOR}" in
    dev-cli|dev-agents)
      test "$(command -v gh)" = "/opt/toolchains/cli/bin/gh"
      ;;
  esac
  case "${FLAVOR}" in
    dev-agents)
      case ":${PATH}:" in
        *":/opt/toolchains/agents/bin:"*) ;;
        *) echo "missing /opt/toolchains/agents/bin in root login PATH: ${PATH}" >&2; exit 1 ;;
      esac
      case ":${PATH}:" in
        *":/opt/toolchains/agents/npm/bin:"*) ;;
        *) echo "missing /opt/toolchains/agents/npm/bin in root login PATH: ${PATH}" >&2; exit 1 ;;
      esac
      ;;
  esac
' _ "${FLAVOR}"

LOGIN_CHECK_SCRIPT='
  set -eu
  FLAVOR="$1"

  check_path_clean() {
    p="$1"
    case ":${p}:" in
      *::*)
        echo "empty PATH component detected in: ${p}" >&2
        return 1
        ;;
    esac
    seen=":"
    rest="${p}:"
    while [ -n "${rest}" ]; do
      entry="${rest%%:*}"
      rest="${rest#*:}"
      case "${seen}" in
        *":${entry}:"*)
          echo "duplicate PATH entry ${entry} in: ${p}" >&2
          return 1
          ;;
        *)
          seen="${seen}${entry}:"
          ;;
      esac
    done
  }

  path_before="${PATH}"
  check_path_clean "${path_before}"

  # Re-sourcing our profile snippet under strict set -eu must not duplicate entries.
  . /etc/profile.d/10-cohotfs-toolchains.sh
  check_path_clean "${PATH}"
  test "${PATH}" = "${path_before}"

  # Re-sourcing /etc/profile (which resets PATH) must restore the exact same PATH.
  set +eu
  . /etc/profile
  profile_rc=$?
  set -eu
  test "${profile_rc}" -eq 0
  check_path_clean "${PATH}"
  test "${PATH}" = "${path_before}"

  # Base tools must remain visible in login shells for every flavor.
  for base_cmd in git rg fd jq fzf tmux curl zstd ssh bash zsh; do
    command -v "${base_cmd}" >/dev/null
  done

  case "${FLAVOR}" in
    base)
      case ":${PATH}:" in
        *":/opt/toolchains/"*)
          echo "unexpected /opt/toolchains entry in base login PATH: ${PATH}" >&2
          exit 1
          ;;
      esac
      ;;
  esac

  case "${FLAVOR}" in
    dev-go|dev-full|dev-cli|dev-agents)
      test "$(command -v go)" = "/opt/toolchains/go/bin/go"
      test "$(command -v gopls)" = "/opt/toolchains/go/bin/gopls"
      go version >/dev/null
      gopls version >/dev/null
      case ":${PATH}:" in
        *":/home/dev/.cache/go/path/bin:"*) ;;
        *) echo "missing /home/dev/.cache/go/path/bin in login PATH: ${PATH}" >&2; exit 1 ;;
      esac
      test "${GOROOT}" = "/opt/toolchains/go"
      test "${GOPATH}" = "/home/dev/.cache/go/path"
      test "${GOMODCACHE}" = "/home/dev/.cache/go/pkg/mod"
      test "${GOCACHE}" = "/home/dev/.cache/go/build"
      ;;
  esac

  case "${FLAVOR}" in
    dev-rust|dev-full|dev-cli|dev-agents)
      test "$(command -v rustc)" = "/opt/toolchains/rust/bin/rustc"
      test "$(command -v cargo)" = "/opt/toolchains/rust/bin/cargo"
      test "$(command -v rustfmt)" = "/opt/toolchains/rust/bin/rustfmt"
      test "$(command -v cargo-clippy)" = "/opt/toolchains/rust/bin/cargo-clippy"
      test "$(command -v rust-analyzer)" = "/opt/toolchains/rust/bin/rust-analyzer"
      rustc --version >/dev/null
      cargo --version >/dev/null
      case ":${PATH}:" in
        *":/home/dev/.cache/cargo/bin:"*) ;;
        *) echo "missing /home/dev/.cache/cargo/bin in login PATH: ${PATH}" >&2; exit 1 ;;
      esac
      test "${CARGO_HOME}" = "/home/dev/.cache/cargo"
      ;;
  esac

  case "${FLAVOR}" in
    dev-web|dev-full|dev-cli|dev-agents)
      test "$(command -v node)" = "/opt/toolchains/node/bin/node"
      test "$(command -v npm)" = "/opt/toolchains/node/bin/npm"
      test "$(command -v uv)" = "/opt/toolchains/uv/bin/uv"
      test "$(command -v uvx)" = "/opt/toolchains/uv/bin/uvx"
      node -v >/dev/null
      npm -v >/dev/null
      uv --version >/dev/null
      uvx --version >/dev/null
      case ":${PATH}:" in
        *":/home/dev/.local/bin:"*) ;;
        *) echo "missing /home/dev/.local/bin in login PATH: ${PATH}" >&2; exit 1 ;;
      esac
      test "${UV_CACHE_DIR}" = "/home/dev/.cache/uv"
      test "${UV_PYTHON_INSTALL_DIR}" = "/home/dev/.cache/uv/python"
      test "${NPM_CONFIG_CACHE}" = "/home/dev/.cache/npm"
      ;;
  esac

  case "${FLAVOR}" in
    dev-cli|dev-agents)
      test "$(command -v gh)" = "/opt/toolchains/cli/bin/gh"
      gh --version >/dev/null
      ;;
  esac

  case "${FLAVOR}" in
    dev-agents)
      case ":${PATH}:" in
        *":/opt/toolchains/agents/bin:"*) ;;
        *) echo "missing /opt/toolchains/agents/bin in login PATH: ${PATH}" >&2; exit 1 ;;
      esac
      case ":${PATH}:" in
        *":/opt/toolchains/agents/npm/bin:"*) ;;
        *) echo "missing /opt/toolchains/agents/npm/bin in login PATH: ${PATH}" >&2; exit 1 ;;
      esac
      LOCK="/opt/toolchains/agents/agents.lock.json"
      test -r "${LOCK}"
      bin_names="$(jq -r ".binaries[].name" "${LOCK}")"
      if [ -n "${bin_names}" ]; then
        printf "%s\n" "${bin_names}" | while IFS= read -r bin_name; do
          [ -n "${bin_name}" ] || continue
          resolved="$(command -v "${bin_name}")"
          test -x "${resolved}"
        done
      fi
      for f in /opt/toolchains/agents/bin/*; do
        [ -e "${f}" ] || continue
        test -x "${f}"
        command -v "$(basename "${f}")" >/dev/null
      done
      if [ "$(jq ".npm | length" "${LOCK}")" -gt 0 ]; then
        for f in /opt/toolchains/agents/npm/bin/*; do
          [ -e "${f}" ] || continue
          test -x "${f}"
          command -v "$(basename "${f}")" >/dev/null
        done
      fi
      ;;
  esac
'

# Test standard dev login shells (/bin/bash -l and /bin/sh -l).
exec_dev /bin/bash -l -c "${LOGIN_CHECK_SCRIPT}" _ "${FLAVOR}"
exec_dev /bin/sh -l -c "${LOGIN_CHECK_SCRIPT}" _ "${FLAVOR}"

# Also test login shells with an empty HOME (no ~/.profile, matching a fresh ext4lite /home/dev volume)
# and verify /home/dev/.local/bin is dynamically picked up when present.
exec_dev /bin/bash -euo pipefail -c '
  FLAVOR="$1"
  LOGIN_CHECK_SCRIPT="$2"
  empty_home="$(mktemp -d /tmp/smoke-empty-home.XXXXXX)"
  created_local_bin=0
  cleanup_login_check() {
    rm -rf "${empty_home}"
    if [ "${created_local_bin}" -eq 1 ]; then
      rmdir /home/dev/.local/bin 2>/dev/null || true
      rmdir /home/dev/.local 2>/dev/null || true
    fi
  }
  trap cleanup_login_check EXIT

  HOME="${empty_home}" /bin/bash -l -c "${LOGIN_CHECK_SCRIPT}" _ "${FLAVOR}"
  HOME="${empty_home}" /bin/sh -l -c "${LOGIN_CHECK_SCRIPT}" _ "${FLAVOR}"

  if [ ! -d /home/dev/.local/bin ]; then
    mkdir -p /home/dev/.local/bin
    created_local_bin=1
  fi
  got_path="$(HOME="${empty_home}" /bin/bash -l -c '\''printf %s "${PATH}"'\'')"
  case ":${got_path}:" in
    *":/home/dev/.local/bin:"*) ;;
    *) echo "expected /home/dev/.local/bin in login PATH when directory exists: ${got_path}" >&2; exit 1 ;;
  esac
' _ "${FLAVOR}" "${LOGIN_CHECK_SCRIPT}"

log "all smoke checks passed"
