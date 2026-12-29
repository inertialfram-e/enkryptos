#!/usr/bin/env bash
set -euo pipefail

# Enkryptos Proxmox LXC (Debian 12 / Ubuntu 24.04) installer.
# Creates a dedicated unprivileged `enkryptos` user, installs the single binary,
# starter broker YAMLs, env file, and hardened systemd unit.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

BINARY_PATH=""
REPO_DIR="${DEFAULT_REPO_DIR}"
SKIP_START=0

usage() {
  cat <<'EOF'
Usage: sudo ./deploy/install-lxc.sh [OPTIONS]

Options:
  --binary <PATH>    Install a prebuilt `enkryptos` binary instead of compiling.
  --repo-dir <PATH>  Repository checkout directory (default: parent of deploy/).
  --skip-start       Install and reload systemd without enabling/starting the service.
  -h, --help         Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      [[ $# -ge 2 ]] || { echo "Error: --binary requires a path" >&2; exit 1; }
      BINARY_PATH="$2"
      shift 2
      ;;
    --repo-dir)
      [[ $# -ge 2 ]] || { echo "Error: --repo-dir requires a path" >&2; exit 1; }
      REPO_DIR="$2"
      shift 2
      ;;
    --skip-start)
      SKIP_START=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: run this installer as root (e.g., sudo ./deploy/install-lxc.sh)." >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "Error: this installer targets Debian/Ubuntu LXC containers with apt-get." >&2
  exit 1
fi

echo "==> Installing minimal runtime packages..."
apt-get update -qq
apt-get install -y -qq ca-certificates

if [[ -z "${BINARY_PATH}" ]]; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "==> Rust toolchain not found; installing build-essential, curl, and rustup..."
    apt-get install -y -qq build-essential curl
    curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    # shellcheck disable=SC1091
    source "${HOME}/.cargo/env"
  fi
  echo "==> Building release binary from ${REPO_DIR}..."
  (cd "${REPO_DIR}" && cargo build --release -p enkryptos-cli)
  BINARY_PATH="${REPO_DIR}/target/release/enkryptos"
fi

if [[ ! -f "${BINARY_PATH}" ]]; then
  echo "Error: binary not found at ${BINARY_PATH}" >&2
  exit 1
fi

if ! id -u enkryptos >/dev/null 2>&1; then
  echo "==> Creating system user 'enkryptos'..."
  useradd --system --home-dir /var/lib/enkryptos --shell /usr/sbin/nologin enkryptos
fi

echo "==> Creating directories and installing files..."
install -d -o enkryptos -g enkryptos -m 0700 /var/lib/enkryptos
install -d -o root -g root -m 0755 /usr/local/share/enkryptos/brokers/starter
install -d -o root -g enkryptos -m 0750 /etc/enkryptos

install -o root -g root -m 0755 "${BINARY_PATH}" /usr/local/bin/enkryptos
if [[ -d "${REPO_DIR}/brokers/starter" ]]; then
  install -o root -g root -m 0644 "${REPO_DIR}/brokers/starter/"*.yaml /usr/local/share/enkryptos/brokers/starter/
fi

if [[ ! -f /etc/enkryptos/env ]]; then
  cat <<'EOF' > /etc/enkryptos/env
# Enkryptos runtime configuration
# Bind loopback by default; place behind Tailscale Serve or Caddy HTTPS before exposing to LAN.
ENKRYPTOS_BIND=127.0.0.1:8080
# Set to true when accessed via HTTPS (enables Secure __Host- session cookies).
ENKRYPTOS_SECURE_COOKIES=false
# Background maintenance and IMAP reply polling interval (minutes).
ENKRYPTOS_POLL_INTERVAL_MINS=15
# Keep false until you have reviewed dry-run previews and are ready for automatic live sends.
ENKRYPTOS_AUTO_DISPATCH=false
# Optional local Ollama / OpenAI-compatible fallback classifier (PII scrubbed first):
# ENKRYPTOS_LLM_URL=http://127.0.0.1:11434/v1
# ENKRYPTOS_LLM_MODEL=llama3.2
EOF
  chown root:enkryptos /etc/enkryptos/env
  chmod 0640 /etc/enkryptos/env
fi

install -o root -g root -m 0644 "${REPO_DIR}/deploy/enkryptos.service" /etc/systemd/system/enkryptos.service
systemctl daemon-reload

if [[ "${SKIP_START}" -eq 0 ]]; then
  echo "==> Enabling and starting enkryptos.service..."
  systemctl enable --now enkryptos.service
else
  echo "==> Skipping service enable/start (--skip-start)."
fi

cat <<'EOF'

Enkryptos installed!

Next steps:
  1. Access the local dashboard over SSH tunnel or Tailscale Serve/Caddy HTTPS:
       ssh -L 8080:127.0.0.1:8080 root@<LXC-IP>
     Then open http://127.0.0.1:8080/unlock to initialize or unlock your SQLCipher vault.
  2. When exposing on your home LAN via HTTPS (Tailscale Serve / Caddy), set:
       ENKRYPTOS_SECURE_COOKIES=true
     in /etc/enkryptos/env and restart: systemctl restart enkryptos
  3. Optional unattended reboot unlock for the background scheduler (systemd-creds):
       systemd-ask-password -n | systemd-creds encrypt --name=vault-passphrase - /etc/credstore.encrypted/enkryptos.passphrase
     Then uncomment LoadCredentialEncrypted= in /etc/systemd/system/enkryptos.service,
     run `systemctl daemon-reload && systemctl restart enkryptos`.
EOF
