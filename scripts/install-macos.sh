#!/usr/bin/env bash
set -euo pipefail

LABEL="com.void.dns"
PLIST_PATH="/Library/LaunchDaemons/${LABEL}.plist"
INSTALL_BIN="/usr/local/bin/void"

BINARY=""
DNS_ADDR=":53"
HTTP_ADDR=":8080"
DATA_DIR="/var/lib/void"
LOG_DIR="/var/log/void"
UNINSTALL=0
PURGE=0

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install-macos.sh [options]

Install or uninstall Void as a macOS LaunchDaemon (system service).

Options:
  --binary PATH      Path to compiled void binary (default: ./void or /tmp/void)
  --dns-addr ADDR    DNS listen address (default: :53)
  --http-addr ADDR   Web UI listen address (default: :8080)
  --data-dir DIR     SQLite data directory (default: /var/lib/void)
  --log-dir DIR      Log directory (default: /var/log/void)
  --uninstall        Stop and remove the LaunchDaemon and installed binary
  --purge            With --uninstall, also remove data-dir and log-dir
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      [[ $# -ge 2 ]] || { echo "Error: --binary requires a value" >&2; exit 1; }
      BINARY="$2"
      shift 2
      ;;
    --dns-addr)
      [[ $# -ge 2 ]] || { echo "Error: --dns-addr requires a value" >&2; exit 1; }
      DNS_ADDR="$2"
      shift 2
      ;;
    --http-addr)
      [[ $# -ge 2 ]] || { echo "Error: --http-addr requires a value" >&2; exit 1; }
      HTTP_ADDR="$2"
      shift 2
      ;;
    --data-dir)
      [[ $# -ge 2 ]] || { echo "Error: --data-dir requires a value" >&2; exit 1; }
      DATA_DIR="$2"
      shift 2
      ;;
    --log-dir)
      [[ $# -ge 2 ]] || { echo "Error: --log-dir requires a value" >&2; exit 1; }
      LOG_DIR="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --purge)
      PURGE=1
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

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: this script must be run as root (use sudo)." >&2
    exit 1
  fi
}

xml_escape() {
  local s="$1"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  printf '%s' "$s"
}

detect_lan_ip() {
  local ip=""
  for iface in en0 en1 en2 en3; do
    ip="$(ipconfig getifaddr "$iface" 2>/dev/null || true)"
    if [[ -n "$ip" ]]; then
      printf '%s' "$ip"
      return 0
    fi
  done
  printf '127.0.0.1'
}

extract_port() {
  local addr="$1"
  local fallback="$2"
  if [[ "$addr" == *:* ]]; then
    printf '%s' "${addr##*:}"
  else
    printf '%s' "$fallback"
  fi
}

if [[ "$UNINSTALL" -eq 1 ]]; then
  require_root
  echo "Stopping and removing ${LABEL}..."
  launchctl bootout "system/${LABEL}" 2>/dev/null || true
  rm -f "$PLIST_PATH"
  rm -f "$INSTALL_BIN"
  if [[ "$PURGE" -eq 1 ]]; then
    rm -rf "$DATA_DIR" "$LOG_DIR"
    echo "Removed ${DATA_DIR} and ${LOG_DIR}."
  else
    echo "Preserved data in ${DATA_DIR} (pass --purge to remove)."
  fi
  echo "Void uninstalled."
  exit 0
fi

require_root

if [[ -z "$BINARY" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_VOID="${SCRIPT_DIR}/../void"
  if [[ -x "./void" ]]; then
    BINARY="./void"
  elif [[ -x "$REPO_VOID" ]]; then
    BINARY="$REPO_VOID"
  elif [[ -f "/tmp/void" ]]; then
    BINARY="/tmp/void"
  else
    echo "Error: could not find void binary. Pass --binary PATH." >&2
    exit 1
  fi
fi

if [[ ! -f "$BINARY" ]]; then
  echo "Error: binary not found at ${BINARY}" >&2
  exit 1
fi

echo "Installing binary to ${INSTALL_BIN}..."
mkdir -p "$(dirname "$INSTALL_BIN")" "$DATA_DIR" "$LOG_DIR"
cp "$BINARY" "${INSTALL_BIN}.tmp"
chmod 755 "${INSTALL_BIN}.tmp"
chown root:wheel "${INSTALL_BIN}.tmp"
mv -f "${INSTALL_BIN}.tmp" "$INSTALL_BIN"

ESC_BIN="$(xml_escape "$INSTALL_BIN")"
ESC_DNS="$(xml_escape "$DNS_ADDR")"
ESC_HTTP="$(xml_escape "$HTTP_ADDR")"
ESC_DATA="$(xml_escape "$DATA_DIR")"
ESC_OUT="$(xml_escape "${LOG_DIR}/void.log")"
ESC_ERR="$(xml_escape "${LOG_DIR}/void.err.log")"

echo "Writing ${PLIST_PATH}..."
cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>

  <key>ProgramArguments</key>
  <array>
    <string>${ESC_BIN}</string>
    <string>-dns-addr</string>
    <string>${ESC_DNS}</string>
    <string>-http-addr</string>
    <string>${ESC_HTTP}</string>
    <string>-data-dir</string>
    <string>${ESC_DATA}</string>
  </array>

  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>

  <key>StandardOutPath</key>
  <string>${ESC_OUT}</string>
  <key>StandardErrorPath</key>
  <string>${ESC_ERR}</string>
</dict>
</plist>
EOF

chown root:wheel "$PLIST_PATH"
chmod 644 "$PLIST_PATH"

echo "Reloading LaunchDaemon ${LABEL}..."
launchctl bootout "system/${LABEL}" 2>/dev/null || true
launchctl bootstrap system "$PLIST_PATH"
launchctl kickstart -k "system/${LABEL}"

LAN_IP="$(detect_lan_ip)"
DNS_PORT="$(extract_port "$DNS_ADDR" "53")"
HTTP_PORT="$(extract_port "$HTTP_ADDR" "8080")"

echo ""
echo "Void is installed and running."
echo "  Binary:   ${INSTALL_BIN}"
echo "  Data dir: ${DATA_DIR}"
echo "  Logs:     ${LOG_DIR}/void.log (errors: ${LOG_DIR}/void.err.log)"
echo "  Web UI:   http://${LAN_IP}:${HTTP_PORT}"
if [[ "$DNS_PORT" == "53" ]]; then
  echo "  Test DNS: dig @${LAN_IP} example.com"
else
  echo "  Test DNS: dig @${LAN_IP} -p ${DNS_PORT} example.com"
fi
